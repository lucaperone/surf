import json
import logging
import re
from typing import Any, Dict, List, Literal, Optional, Set, Type, cast

from llama_cpp import ChatCompletionRequestResponseFormat, Llama
from pydantic import Field

from surf.core.exceptions import ConfigError, SurfException
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.fpm.method_ids.cache import MethodIdCache
from surf.fpm.method_ids.extractors.base import Extractor
from surf.fpm.snyk_trace import get_warning_info
from surf.utils.llm import ROLE, create_prompt
from surf.utils.qol import clamp
from surf.utils.typing import MethodID, ProprietaryConfig

logger = logging.getLogger(__name__)

RESPONSE_FORMAT: ChatCompletionRequestResponseFormat = {
    "type": "json_object",
    "schema": {
        "type": "array",
        "items": {
            "type": "object",
            "properties": {
                "module_name": {"type": ["string", "null"]},
                "class_name": {"type": ["string", "null"]},
                "method_name": {"type": ["string", "null"]},
            },
            "required": ["module_name", "class_name", "method_name"],
        },
    },
}


class DescriptionLocalExtractorConfig(ProprietaryConfig):
    """
    Configuration for the DescriptionLocalExtractor.
    """

    mode: Literal["llm", "cache-only"] = Field(
        default="llm",
        description="Operating mode for the trace analysis. 'llm' uses a local model,"
        " 'cache-only' uses cached results only.",
    )
    max_retries: int = Field(default=3, description="Maximum number of retry attempts for failed operations.")
    temperature: float = Field(
        default=0.0,
        description="Initial sampling temperature for the model. Lower values make output more deterministic.",
    )
    temperature_increment: float = Field(
        default=0.1,
        description="Amount to increase temperature by on each retry attempt.",
    )
    max_retry_temperature: float = Field(
        default=0.3,
        description="Maximum temperature to use during retries. "
        "Temperature will be increased during retries to introduce more variability in responses.",
    )
    top_k: int = Field(
        default=40,
        description="Initial top_k parameter for the model. Controls diversity of token selection.",
    )
    top_k_increment: int = Field(
        default=20,
        description="Amount to increase top_k by on each retry attempt.",
    )
    max_retry_top_k: int = Field(
        default=100,
        description="Maximum top_k to use during retries. "
        "top_k will be increased during retries to introduce more diversity in responses.",
    )
    local_model_path: str = Field(default=..., description="Path to the local model files if using 'local' mode.")
    llama_config: Optional[Dict[str, Any]] = Field(
        default=None, description="Additional configuration parameters for the LLama model."
    )


class DescriptionLocalExtractor(Extractor):
    """
    Extracts Method IDs from a given description.
    """

    def __init__(
        self,
        pipeline: PipelineProxy,
        config: DescriptionLocalExtractorConfig,
        cache: MethodIdCache,
        refresh_cache: bool = False,
        cache_empty: bool = True,
    ) -> None:
        self.config: DescriptionLocalExtractorConfig = config
        self.cache: MethodIdCache = cache
        self.refresh_cache: bool = refresh_cache
        self.cache_empty: bool = cache_empty
        self.llm: Optional[Llama] = None
        self.method_ids = None
        self.run_cache: Set[str] = set()

    def _init_llm(self) -> None:
        if self.config.mode == "llm":
            self.llm = Llama(
                model_path=self.config.local_model_path,
                **self.config.llama_config if self.config.llama_config else {},
            )
        elif self.config.mode == "cache-only":
            pass
        else:
            raise ConfigError("Invalid mode. Choose 'local' or 'remote'.")  # pragma: no cover

    def __del__(self, **args: Any) -> None:
        if self.cache:
            self.cache.close()
        if self.llm:
            self.llm.close()

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        return DescriptionLocalExtractorConfig

    def extract(self, warning: SurfWarning) -> List[MethodID]:
        """Extracts method IDs from the description using the LLM."""
        description, id, package, language = get_warning_info(warning)

        logger.debug(f"Extracting method IDs for '{id}'")

        if not self.refresh_cache or id in self.run_cache:
            cache_hit = self.cache.get(id)
            if cache_hit is not None:
                logger.debug(f"Cache hit: {cache_hit}")
                return cache_hit
            elif self.config.mode == "cache-only":
                return []

        if self.llm is None:
            self._init_llm()
            if self.llm is None:
                raise SurfException("Failed to initialize the LLM.")

        prompt = create_prompt(description, package, language)

        for attempt in range(self.config.max_retries):
            logger.debug(f"Attempt {attempt + 1}/{self.config.max_retries}")

            response = self.llm.create_chat_completion(
                messages=[
                    {"role": "system", "content": ROLE},
                    {"role": "user", "content": prompt},
                ],
                response_format=RESPONSE_FORMAT,
                temperature=clamp(
                    self.config.temperature + attempt * self.config.temperature_increment,
                    0.0,
                    self.config.max_retry_temperature,
                ),
                top_k=clamp(
                    self.config.top_k + attempt * self.config.top_k_increment,
                    1,
                    self.config.max_retry_top_k,
                ),
            )

            if not isinstance(response, Dict):
                continue

            try:
                answer = response["choices"][0]["message"]["content"]
                if not answer or answer == "[]":
                    continue

                # Extract the JSON array from the response
                json_search = re.search(r"\[(.*)\]", answer, re.DOTALL)
                if not json_search or not json_search.group(1):
                    continue

                json_string = f"[\n{json_search.group(1)}\n]"
                json_obj = json.loads(json_string)

                # Validate the structure of parsed JSON -> List[MethodID]
                if not (
                    isinstance(json_obj, list)
                    and all(
                        isinstance(item, dict)
                        and set(item.keys()) == {"module_name", "class_name", "method_name"}
                        and all(isinstance(item[key], (str, type(None))) for key in item)
                        for item in json_obj
                    )
                ):
                    continue

                json_obj = cast(List[MethodID], json_obj)

                # Skip responses that don't provide useful information
                if all(
                    (item["module_name"] is None or item["module_name"] == package)
                    and item["class_name"] is None
                    and item["method_name"] is None
                    for item in json_obj
                ):
                    logger.debug("LLM response contains no useful information, skipping.")
                    continue

                # Infer class names from module names when appropriate
                # (When module ends with CamelCase name, it's likely a class)
                for item in json_obj:
                    if item["class_name"] is None and item["module_name"] is not None:
                        parts = item["module_name"].split(".")
                        if parts and len(parts) > 0 and (parts[-1][0].isupper()):
                            logger.debug(f"Class name extracted from module name: {parts[-1]}")
                            item["class_name"] = parts[-1]
                            item["module_name"] = ".".join(parts[:-1])

                self.cache.set(id, json.dumps(json_obj))
                self.run_cache.add(id)
                return json_obj

            except (KeyError, json.JSONDecodeError):
                continue

        if self.cache_empty and (not self.refresh_cache or not self.cache.get(id)):
            self.cache.set(id, "[]")
            self.run_cache.add(id)
        return []
