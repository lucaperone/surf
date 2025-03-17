from abc import ABC, abstractmethod

from surf.core.report import SurfReport


class Tagger(ABC):
    """Base class for warning taggers."""

    @abstractmethod
    def tag(self, report: SurfReport) -> SurfReport:
        """Tags warnings in a SurfReport and returns the modified report."""
        pass
