from abc import ABC, abstractmethod
from typing import Type

from surf.core.pipeline_proxy import PipelineProxy
from surf.utils.typing import ProprietaryConfig, SurfModuleConfig


class SurfModule(ABC):
    """Abstract base class for modules."""

    def __init__(self, pipeline: PipelineProxy, config: ProprietaryConfig) -> None:
        """Initializes the module with a configuration and pipeline."""
        self.config = config
        self.pipeline = pipeline

    @staticmethod
    @abstractmethod
    def get_module_config() -> Type[SurfModuleConfig]:
        """Returns the module's configuration model."""

    @staticmethod
    @abstractmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        """Returns the module's proprietary configuration type."""
