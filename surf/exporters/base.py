from abc import abstractmethod

from surf.core.module import Module
from surf.core.report import SurfReport


class Exporter(Module):
    """Base class for SAST report exporters."""

    @abstractmethod
    def export_report(self, report: SurfReport) -> None:
        """Exports a SurfReport to a specific format."""
        pass
