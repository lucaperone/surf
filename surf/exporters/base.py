from abc import ABC, abstractmethod

from surf.core.report import SurfReport


class Exporter(ABC):
    """Base class for SAST report exporters."""

    @abstractmethod
    def export_report(self, report: SurfReport) -> None:
        """Exports a SurfReport to a specific format."""
        pass
