from abc import abstractmethod

from surf.core.module import Module
from surf.core.report import SurfReport


class Importer(Module):
    """Base class for SAST report importers."""

    @abstractmethod
    def import_report(self) -> SurfReport:
        """Imports a SAST report and returns a SurfReport object."""
        pass
