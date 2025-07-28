from abc import abstractmethod
from typing import Optional, Type

from surf.core.module import SurfModule
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.utils.typing import FpmConfig, ProprietaryConfig, SurfModuleConfig


class FPM(SurfModule):
    """Base class for false-positive mitigation modules."""

    name: str
    weight: float

    def __init__(self, pipeline: PipelineProxy, config: ProprietaryConfig, name: str, weight: float) -> None:
        super().__init__(pipeline, config)
        self.name = name
        self.weight = weight

    @staticmethod
    def get_module_config() -> Type[SurfModuleConfig]:
        return FpmConfig

    @staticmethod
    @abstractmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        """Returns the FPM module's configuration model."""

    @abstractmethod
    def predict(self, warning: SurfWarning) -> Optional[float]:
        """
        Predicts a false positive score for a SurfWarning,
        0 is definitely not a false positive, 1 is definitely a false positive.
        """
