import json
import logging
import re
from typing import Any, List, Literal, Optional, Set, Type, cast

from google import genai
from google.genai import types
from google.genai.types import Schema
from google.genai.types import Type as GeminiType
from pydantic import Field

from surf.core.exceptions import SurfException
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.fpm.method_ids.cache import MethodIdCache
from surf.fpm.method_ids.extractors.base import Extractor
from surf.fpm.snyk_trace import get_warning_info
from surf.utils.llm import ROLE, create_prompt
from surf.utils.qol import clamp
from surf.utils.typing import MethodID, ProprietaryConfig

logger = logging.getLogger(__name__)

GEMINI_RESPONSE_SCHEMA: Schema = Schema(
    type=GeminiType.ARRAY,
    items=Schema(
        type=GeminiType.OBJECT,
        properties={
            "module_name": Schema(
                type=GeminiType.STRING,
                nullable=True,
            ),
            "class_name": Schema(type=GeminiType.STRING, nullable=True),
            "method_name": Schema(type=GeminiType.STRING, nullable=True),
        },
        required=["module_name", "class_name", "method_name"],
    ),
)


class DescriptionGeminiExtractorConfig(ProprietaryConfig):
    """
    Configuration for the DescriptionGeminiExtractor.
    """

    mode: Literal["llm", "cache-only"] = Field(
        default="llm",
        description="Operating mode for the trace analysis. 'llm' uses a local model,"
        " 'cache-only' uses cached results only.",
    )
    max_retries: int = Field(default=1, description="Maximum number of retry attempts for failed operations.")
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


class DescriptionGeminiExtractor(Extractor):
    """
    Extracts Method IDs from a given description.
    """

    def __init__(
        self,
        pipeline: PipelineProxy,
        config: DescriptionGeminiExtractorConfig,
        cache: MethodIdCache,
        refresh_cache: bool = False,
        cache_empty: bool = True,
    ) -> None:
        self.config: DescriptionGeminiExtractorConfig = config
        self.cache: MethodIdCache = cache
        self.refresh_cache: bool = refresh_cache
        self.cache_empty: bool = cache_empty
        self.client: Optional[genai.Client] = None
        self.method_ids = None
        self.run_cache: Set[str] = set()

    def _init_llm(self) -> None:
        self.client = genai.Client()

    def __del__(self, **args: Any) -> None:
        if self.cache:
            self.cache.close()

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        return DescriptionGeminiExtractorConfig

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

        if self.client is None:
            self._init_llm()
            if self.client is None:
                raise SurfException("Failed to initialize the Gemini client.")

        prompt = create_prompt(description, package, language)

        for attempt in range(self.config.max_retries):
            logger.debug(f"Attempt {attempt + 1}/{self.config.max_retries}")

            response: types.GenerateContentResponse = self.client.models.generate_content(
                model="gemini-2.5-flash",
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_schema=GEMINI_RESPONSE_SCHEMA,
                    system_instruction=ROLE,
                    thinking_config=types.ThinkingConfig(thinking_budget=0),  # Disables thinking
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
                ),
            )

            logger.info(f"Response: {response.text}")

            # if not isinstance(response, Dict):
            #     continue

            try:
                answer = response.text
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
