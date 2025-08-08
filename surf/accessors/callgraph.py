from abc import abstractmethod
from typing import List, Set

from surf.accessors.base import Accessor


class CallGraphAccessor(Accessor):
    """Abstract class for trace accessors."""

    @abstractmethod
    def get_callgraph(self, filters: Set[str]) -> List[str]:
        """Runs the target application's test suite and returns the list of methods called."""
