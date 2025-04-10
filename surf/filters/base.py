from abc import abstractmethod
from typing import Optional, Type

from surf.accessors.base import Accessor
from surf.core.module import ProprietaryConfig, SurfModule
from surf.core.report import SurfReport, SurfWarning


class Filter(SurfModule):
    """Base class for warning filters."""

    def __init__(self, config: ProprietaryConfig):
        """Initializes the filter with a configuration."""
        super().__init__(config)

    @staticmethod
    @abstractmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        """Returns the filter's configuration model."""

    @abstractmethod
    def filter_warning(self, warning: SurfWarning, report: SurfReport, accessor: Optional[Accessor] = None) -> bool:
        """Returns True if the warning needs to be filtered."""
