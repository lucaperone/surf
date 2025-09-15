from abc import abstractmethod
from typing import List, Type

from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import CategoryTags, SurfWarning
from surf.modules.processors.base import Processor
from surf.utils.typing import ProprietaryConfig


class Tagger(Processor):
    """Base class for warning taggers."""

    def __init__(self, pipeline: PipelineProxy, config: ProprietaryConfig):
        """Initializes the tagger with a configuration."""
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    @abstractmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        """Returns the tagger's configuration model."""

    @abstractmethod
    def tag_warning(self, warning: SurfWarning) -> List[CategoryTags]:
        """Return a Tags object for a warning."""

    def process_warning(self, warning: SurfWarning) -> None:
        """Tags the warning."""
        self.tag_warning(warning)
