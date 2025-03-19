from abc import abstractmethod
from typing import Type

from surf.core.module import Module, ProprietaryConfig
from surf.core.report import SurfReport


class Tagger(Module):
    """Base class for warning taggers."""

    def __init__(self, config: ProprietaryConfig):
        """Initializes the tagger with a configuration."""
        super().__init__(config)

    @staticmethod
    @abstractmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        """Returns the tagger's configuration model."""

    @abstractmethod
    def tag(self, report: SurfReport) -> SurfReport:
        """Tags warnings in a SurfReport and returns the modified report."""
