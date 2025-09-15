import logging
import os
from typing import List, Type

from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import CategoryTags, SurfWarning
from surf.modules.processors.taggers.base import Tagger
from surf.utils.typing import ProprietaryConfig

logger = logging.getLogger(__name__)


class FileTypeTaggerConfig(ProprietaryConfig):
    """Configuration for filetype tagger."""

    category: str = "filetype"


class FileTypeTagger(Tagger):
    """File type tagger."""

    config: FileTypeTaggerConfig

    def __init__(self, pipeline: PipelineProxy, config: FileTypeTaggerConfig) -> None:
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return FileTypeTaggerConfig

    def tag_warning(self, warning: SurfWarning) -> List[CategoryTags]:
        """Return a Tags object with a filetype tag for a warning."""
        if not warning.file_path:
            return [CategoryTags(category=self.config.category, tags=[""])]
        _, file_extension = os.path.splitext(warning.file_path)
        return [CategoryTags(category=self.config.category, tags=[file_extension])]
