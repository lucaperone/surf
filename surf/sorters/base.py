from abc import abstractmethod
from typing import Optional, Type

from surf.accessors.base import Accessor
from surf.core.module import ProprietaryConfig, SurfModule
from surf.core.report import SurfReport, SurfWarning


class Sorter(SurfModule):
    """Base class for warning sorters."""

    def __init__(self, config: ProprietaryConfig):
        """Initializes the sorter with a configuration."""
        super().__init__(config)

    @staticmethod
    @abstractmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        """Returns the sorter's configuration model."""

    @abstractmethod
    def sort_key(self, warning: SurfWarning, report: SurfReport, accessor: Optional[Accessor] = None) -> int:
        """Returns a key to sort warnings in a SurfReport."""
