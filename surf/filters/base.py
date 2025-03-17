from abc import abstractmethod

from surf.core.module import Module
from surf.core.report import SurfReport


class Filter(Module):
    """Base class for warning filters."""

    @abstractmethod
    def filter(self, report: SurfReport) -> SurfReport:
        """Filters warnings in a SurfReport and returns the modified report."""
        pass
