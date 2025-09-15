import logging
from typing import Any, List, Literal, Optional, Tuple, Type

from google import genai
from google.genai import types
from google.genai.types import Schema
from google.genai.types import Type as GeminiType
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

    model: Literal["gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.5-flash-lite"] = Field(
        default="gemini-2.5-flash",
        description="The Gemini model to use for extraction.",
    )
    thinking: bool = Field(default=False, description="Whether to enable thinking mode for the model, if applicable.")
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

    config: DescriptionGeminiExtractorConfig
    client: Optional[genai.Client] = None

    def __init__(
        self,
        pipeline: PipelineProxy,
        config: DescriptionGeminiExtractorConfig,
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
        self.client: Optional[genai.Client] = None

    def _init_llm(self) -> None:
        self.client = genai.Client()
        logging.getLogger("google_genai").setLevel(logging.WARNING)
        logging.getLogger("httpcore").setLevel(logging.WARNING)
        logging.getLogger("httpx").setLevel(logging.WARNING)

    def __del__(self, **args: Any) -> None:
        super().__del__(**args)
        if self.client:
            del self.client

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return DescriptionGeminiExtractorConfig

    def _extract(self, warning: SurfWarning) -> Tuple[List[MethodID], int]:
        """Extracts method IDs from the description using the LLM."""
        description, _id, package, language = get_warning_info(warning)

        if self.client is None:
            self._init_llm()
            if self.client is None:
                raise SurfException("Failed to initialize the Gemini client.")

        prompt = create_prompt(description, package, language)
        errors = 0

        for attempt in range(self.config.max_retries):
            logger.debug(f"Attempt {attempt + 1}/{self.config.max_retries}")

            try:
                response: types.GenerateContentResponse = self.client.models.generate_content(
                    model=self.config.model,
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        response_schema=GEMINI_RESPONSE_SCHEMA,
                        system_instruction=ROLE,
                        thinking_config=types.ThinkingConfig(
                            thinking_budget=-1 if self.config.thinking else 0
                        ),  # Disables thinking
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
            except Exception as e:
                logger.debug(f"Gemini request failed: {e}")
                errors += 1
                continue

            method_ids = extract_method_ids_from_response(response.text, package) if response.text else None
            if method_ids is None:
                continue

            return method_ids, attempt + 1 - errors

        return [], attempt + 1 - errors
