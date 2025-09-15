from abc import abstractmethod
from typing import Type

from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.modules.processors.base import Processor
from surf.utils.typing import ProprietaryConfig


class Sorter(Processor):
    """Base class for warning sorters."""

    def __init__(self, pipeline: PipelineProxy, config: ProprietaryConfig):
        """Initializes the sorter with a configuration."""
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    @abstractmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        """Returns the sorter's configuration model."""

    @abstractmethod
    def sort_key(self, warning: SurfWarning) -> int:
        """Returns a key to sort warnings in a SurfReport."""

    def process_warning(self, warning: SurfWarning) -> None:
        """Sets the sort key for the warning."""
        warning.set_sort_key(self.sort_key(warning))
