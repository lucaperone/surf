from abc import abstractmethod
from typing import Type

from pydantic import Field

from surf.core.module import SurfModule
from surf.core.pipeline_proxy import PipelineProxy
from surf.utils.typing import AccessorConfig, ProprietaryConfig, SurfModuleConfig


class Accessor(SurfModule):
    """Base class for project accessors."""

    target_app_path: str = Field(..., description="Absolute path to the root of the target Java application.")

    def __init__(self, pipeline: PipelineProxy, config: ProprietaryConfig, target_app_path: str) -> None:
        """Initializes the accessor with a configuration."""
        super().__init__(pipeline=pipeline, config=config)
        self.target_app_path = target_app_path

    @staticmethod
    def get_module_config() -> Type[SurfModuleConfig]:
        return AccessorConfig

    @staticmethod
    @abstractmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        """Returns the accessor's configuration model."""
