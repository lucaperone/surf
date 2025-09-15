import logging
from typing import Any, Dict, List, Optional, Tuple, Type

from llama_cpp import ChatCompletionRequestResponseFormat, Llama
from pydantic import Field

from surf.core.exceptions import SurfException
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.modules.fpm.method_ids.extractors.base import Extractor
from surf.utils.llm import ROLE, create_prompt, extract_method_ids_from_response
from surf.utils.qol import clamp
from surf.utils.snyk import get_warning_info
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

    config: DescriptionLocalExtractorConfig
    llm: Optional[Llama] = None

    def __init__(
        self,
        pipeline: PipelineProxy,
        config: DescriptionLocalExtractorConfig,
        cache_path: Optional[str],
        cache_only: bool,
        refresh_cache: bool,
        cache_empty: bool,
    ) -> None:
        super().__init__(
            pipeline=pipeline,
            config=config,
            cache_path=cache_path,
            cache_only=cache_only,
            refresh_cache=refresh_cache,
            cache_empty=cache_empty,
        )
        self.llm: Optional[Llama] = None

    def _init_llm(self) -> None:
        try:
            self.llm = Llama(
                model_path=self.config.local_model_path,
                **self.config.llama_config if self.config.llama_config else {},
            )
        except Exception:
            self.llm = None

    def _close_llm(self) -> None:
        if self.llm:
            self.llm.close()
            self.llm = None

    def __del__(self, **args: Any) -> None:
        super().__del__(**args)
        self._close_llm()

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return DescriptionLocalExtractorConfig

    def _extract(self, warning: SurfWarning) -> Tuple[List[MethodID], int]:
        """Extracts method IDs from the description using the LLM."""
        description, _id, package, language = get_warning_info(warning)

        if self.llm is None:
            self._init_llm()
            if self.llm is None:
                raise SurfException("Failed to initialize the LLM.")

        prompt = create_prompt(description, package, language)
        errors = 0

        for attempt in range(self.config.max_retries):
            logger.debug(f"Attempt {attempt + 1}/{self.config.max_retries}")

            try:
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
            except Exception as e:
                logger.debug(f"LLM request failed: {e}")
                errors += 1
                continue

            if not isinstance(response, Dict):
                continue

            method_ids = (
                extract_method_ids_from_response(response["choices"][0]["message"]["content"], package)
                if response["choices"][0]["message"]["content"]
                else None
            )
            if method_ids is None:
                continue

            return method_ids, attempt + 1 - errors

        return [], attempt + 1 - errors
