from abc import abstractmethod
from typing import Optional, Type

from surf.accessors.base import Accessor
from surf.core.module import ProprietaryConfig, SurfModule
from surf.core.report import SurfReport


class Exporter(SurfModule):
    """Base class for SAST report exporters."""

    def __init__(self, config: ProprietaryConfig):
        """Initializes the exporter with a configuration."""
        super().__init__(config)

    @staticmethod
    @abstractmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        """Returns the exporter's configuration model."""

    @abstractmethod
    def export_report(self, report: SurfReport, accessor: Optional[Accessor] = None) -> None:
        """Exports a SurfReport to a specific format."""
