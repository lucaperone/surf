from abc import abstractmethod
from typing import Type

from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.modules.processors.base import Processor
from surf.utils.typing import ProprietaryConfig


class Filter(Processor):
    """Base class for warning filters."""

    def __init__(self, pipeline: PipelineProxy, config: ProprietaryConfig):
        """Initializes the filter with a configuration."""
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    @abstractmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        """Returns the filter's configuration model."""

    @abstractmethod
    def filter_warning(self, warning: SurfWarning) -> bool:
        """Returns True if the warning needs to be kept, False if it should be filtered out."""

    def process_warning(self, warning: SurfWarning) -> None:
        """Filters the warning."""
        if not self.filter_warning(warning):
            warning.mark_for_deletion()
