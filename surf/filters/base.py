from abc import abstractmethod
from typing import Type

from surf.core.module import Module, ProprietaryConfig
from surf.core.report import SurfReport


class Filter(Module):
    """Base class for warning filters."""

    def __init__(self, config: ProprietaryConfig):
        """Initializes the filter with a configuration."""
        super().__init__(config)

    @staticmethod
    @abstractmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        """Returns the filter's configuration model."""

    @abstractmethod
    def filter(self, report: SurfReport) -> SurfReport:
        """Filters warnings in a SurfReport and returns the modified report."""
