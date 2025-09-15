import logging
from typing import Any, List, Optional, Tuple, Type

from anthropic import Anthropic
from anthropic.types import Message, MessageParam, ModelParam, TextBlock
from pydantic import Field

from surf.core.exceptions import SurfException
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.modules.fpm.method_ids.extractors.base import Extractor
from surf.utils.llm import ROLE, create_prompt, extract_method_ids_from_response
from surf.utils.snyk import get_warning_info
from surf.utils.typing import MethodID, ProprietaryConfig

logger = logging.getLogger(__name__)


class DescriptionAnthropicExtractorConfig(ProprietaryConfig):
    """
    Configuration for the DescriptionAnthropicExtractor.
    """

    model: ModelParam = Field(
        default="claude-sonnet-4-20250514",
        description="The Anthropic model to use for extraction.",
    )


class DescriptionAnthropicExtractor(Extractor):
    """
    Extracts Method IDs from a given description.
    """

    config: DescriptionAnthropicExtractorConfig
    client: Optional[Anthropic] = None

    def __init__(
        self,
        pipeline: PipelineProxy,
        config: DescriptionAnthropicExtractorConfig,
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
        self.client: Optional[Anthropic] = None

    def _init_llm(self) -> None:
        self.client = Anthropic()

    def __del__(self, **args: Any) -> None:
        super().__del__(**args)
        if self.client:
            del self.client

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return DescriptionAnthropicExtractorConfig

    def _extract(self, warning: SurfWarning) -> Tuple[List[MethodID], int]:
        """Extracts method IDs from the description using the LLM."""
        description, _id, package, language = get_warning_info(warning)

        if self.client is None:
            self._init_llm()
            if self.client is None:
                raise SurfException("Failed to initialize the Anthropic client.")

        prompt = create_prompt(description, package, language)
        message: MessageParam = {"role": "user", "content": prompt}

        try:
            response: Message = self.client.messages.create(
                model=self.config.model,
                system=ROLE,
                messages=[message],
                max_tokens=1024,
            )
        except Exception as e:
            logger.debug(f"Anthropic request failed: {e}")
            return [], 0

        response_text = ""
        for block in response.content:
            if isinstance(block, TextBlock):
                response_text = block.text
                break

        method_ids = extract_method_ids_from_response(response_text, package) if response_text else None

        if method_ids is None:
            return [], 1

        return method_ids, 1
