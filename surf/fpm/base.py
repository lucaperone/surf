from abc import abstractmethod
from typing import Type

from surf.core.module import Module, ProprietaryConfig
from surf.core.report import SurfReport


class FPM(Module):
    """Base class for false-positive mitigation modules."""

    def __init__(self, config: ProprietaryConfig):
        """Initializes the fpm module with a configuration."""
        super().__init__(config)

    @staticmethod
    @abstractmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        """Returns the FPM module's configuration model."""

    @abstractmethod
    def predict(self, report: SurfReport) -> SurfReport:
        """Predicts false positives in a SurfReport and returns the modified report."""
