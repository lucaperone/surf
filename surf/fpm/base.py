from abc import ABC, abstractmethod

from surf.core.report import SurfReport


class FPM(ABC):
    """Base class for false-positive mitigation modules."""

    @abstractmethod
    def predict(self, report: SurfReport) -> SurfReport:
        """Predicts false positives in a SurfReport and returns the modified report."""
        pass
