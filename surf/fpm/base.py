from abc import abstractmethod

from surf.core.module import Module
from surf.core.report import SurfReport


class FPM(Module):
    """Base class for false-positive mitigation modules."""

    @abstractmethod
    def predict(self, report: SurfReport) -> SurfReport:
        """Predicts false positives in a SurfReport and returns the modified report."""
        pass
