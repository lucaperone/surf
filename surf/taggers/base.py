from abc import abstractmethod

from surf.core.module import Module
from surf.core.report import SurfReport


class Tagger(Module):
    """Base class for warning taggers."""

    @abstractmethod
    def tag(self, report: SurfReport) -> SurfReport:
        """Tags warnings in a SurfReport and returns the modified report."""
        pass
