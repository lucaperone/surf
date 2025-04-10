from abc import abstractmethod
from typing import Optional, Type

from surf.accessors.base import Accessor
from surf.core.module import ProprietaryConfig, SurfModule
from surf.core.report import SurfReport


class Importer(SurfModule):
    """Base class for SAST report importers."""

    def __init__(self, config: ProprietaryConfig):
        """Initializes the importer with a configuration."""
        super().__init__(config=config)

    @staticmethod
    @abstractmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        """Returns the importer's configuration model."""

    @abstractmethod
    def import_report(self, accessor: Optional[Accessor] = None) -> SurfReport:
        """Imports a SAST report and returns a SurfReport object."""
