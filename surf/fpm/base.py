from abc import abstractmethod
from typing import Optional, Type

from surf.accessors.base import Accessor
from surf.core.module import ProprietaryConfig, SurfModule
from surf.core.report import SurfReport, SurfWarning


class FPM(SurfModule):
    """Base class for false-positive mitigation modules."""

    name: str
    weight: float

    @staticmethod
    @abstractmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        """Returns the FPM module's configuration model."""

    @abstractmethod
    def predict(self, warning: SurfWarning, report: SurfReport, accessor: Optional[Accessor] = None) -> float:
        """
        Predicts a false positive score for a SurfWarning,
        0 is definitely not a false positive, 1 is definitely a false positive.
        """
