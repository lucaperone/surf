from abc import ABC, abstractmethod

from surf.core.report import SurfReport


class Importer(ABC):
    """Base class for SAST report importers."""

    @abstractmethod
    def import_report(self) -> SurfReport:
        """Imports a SAST report and returns a SurfReport object."""
        pass
