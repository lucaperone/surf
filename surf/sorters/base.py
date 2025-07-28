from abc import abstractmethod
from typing import Type

from surf.core.module import SurfModule
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.utils.typing import ProprietaryConfig, SorterConfig, SurfModuleConfig


class Sorter(SurfModule):
    """Base class for warning sorters."""

    def __init__(self, pipeline: PipelineProxy, config: ProprietaryConfig):
        """Initializes the sorter with a configuration."""
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    def get_module_config() -> Type[SurfModuleConfig]:
        return SorterConfig

    @staticmethod
    @abstractmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        """Returns the sorter's configuration model."""

    @abstractmethod
    def sort_key(self, warning: SurfWarning) -> int:
        """Returns a key to sort warnings in a SurfReport."""
