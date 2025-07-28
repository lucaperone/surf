from abc import abstractmethod
from typing import Type

from surf.core.module import SurfModule
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.utils.typing import FilterConfig, ProprietaryConfig, SurfModuleConfig


class Filter(SurfModule):
    """Base class for warning filters."""

    def __init__(self, pipeline: PipelineProxy, config: ProprietaryConfig):
        """Initializes the filter with a configuration."""
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    def get_module_config() -> Type[SurfModuleConfig]:
        return FilterConfig

    @staticmethod
    @abstractmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        """Returns the filter's configuration model."""

    @abstractmethod
    def filter_warning(self, warning: SurfWarning) -> bool:
        """Returns True if the warning needs to be filtered."""
