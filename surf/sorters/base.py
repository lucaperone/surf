from abc import abstractmethod

from surf.core.module import Module
from surf.core.report import SurfReport


class Sorter(Module):
    """Base class for warning sorters."""

    @abstractmethod
    def sort(self, report: SurfReport) -> SurfReport:
        """Sorts warnings in a SurfReport and returns the modified report."""
        pass
