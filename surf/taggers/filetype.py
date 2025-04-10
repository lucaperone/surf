import logging
import os
from typing import List, Optional, Type

from surf.accessors.base import Accessor
from surf.core.module import ProprietaryConfig
from surf.core.report import CategoryTags, SurfReport, SurfWarning
from surf.taggers.base import Tagger

logger = logging.getLogger(__name__)


class FileTypeTaggerConfig(ProprietaryConfig):
    """Configuration for filetype tagger."""

    category: str = "filetype"


class FileTypeTagger(Tagger):
    """File type tagger."""

    config: FileTypeTaggerConfig

    def __init__(self, config: FileTypeTaggerConfig) -> None:
        super().__init__(config=config)

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        return FileTypeTaggerConfig

    def tag_warning(
        self, warning: SurfWarning, report: SurfReport, accessor: Optional[Accessor] = None
    ) -> List[CategoryTags]:
        """Return a Tags object with a filetype tag for a warning."""
        if not warning.file_path:
            return [CategoryTags(category=self.config.category, tags=[""])]
        _, file_extension = os.path.splitext(warning.file_path)
        return [CategoryTags(category=self.config.category, tags=[file_extension])]
