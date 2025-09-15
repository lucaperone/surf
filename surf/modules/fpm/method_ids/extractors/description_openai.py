import logging
from typing import Any, List, Optional, Tuple, Type

from openai import OpenAI
from openai.types import ResponsesModel
from openai.types.responses import Response
from pydantic import Field

from surf.core.exceptions import SurfException
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.modules.fpm.method_ids.extractors.base import Extractor
from surf.utils.llm import ROLE, create_prompt, extract_method_ids_from_response
from surf.utils.snyk import get_warning_info
from surf.utils.typing import MethodID, ProprietaryConfig

logger = logging.getLogger(__name__)


class DescriptionOpenaiExtractorConfig(ProprietaryConfig):
    """
    Configuration for the DescriptionOpenaiExtractor.
    """

    model: ResponsesModel = Field(
        default="gpt-5",
        description="The OpenAI model to use for extraction.",
    )


class DescriptionOpenaiExtractor(Extractor):
    """
    Extracts Method IDs from a given description.
    """

    config: DescriptionOpenaiExtractorConfig
    client: Optional[OpenAI] = None

    def __init__(
        self,
        pipeline: PipelineProxy,
        config: DescriptionOpenaiExtractorConfig,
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
        self.client: Optional[OpenAI] = None

    def _init_llm(self) -> None:
        self.client = OpenAI()

    def __del__(self, **args: Any) -> None:
        super().__del__(**args)
        if self.client:
            del self.client

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return DescriptionOpenaiExtractorConfig

    def _extract(self, warning: SurfWarning) -> Tuple[List[MethodID], int]:
        """Extracts method IDs from the description using the LLM."""
        description, _id, package, language = get_warning_info(warning)

        if self.client is None:
            self._init_llm()
            if self.client is None:
                raise SurfException("Failed to initialize the OpenAI client.")

        prompt = create_prompt(description, package, language)

        try:
            response: Response = self.client.responses.create(
                model=self.config.model,
                instructions=ROLE,
                input=prompt,
            )
        except Exception as e:
            logger.debug(f"OpenAI request failed: {e}")
            return [], 0

        method_ids = extract_method_ids_from_response(response.output_text, package) if response.output_text else None

        if method_ids is None:
            return [], 1

        return method_ids, 1
