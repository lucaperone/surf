from abc import abstractmethod
from typing import List, Set

from surf.modules.accessors.base import Accessor


class TraceAccessor(Accessor):
    """Abstract class for trace accessors."""

    @abstractmethod
    def get_trace(self, filters: Set[str]) -> List[str]:
        """Runs the target application's test suite and returns the list of methods called."""
