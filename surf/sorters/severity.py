import logging
from typing import Literal, Optional, Type

from surf.accessors.base import Accessor
from surf.core.module import ProprietaryConfig
from surf.core.report import SurfReport, SurfWarning
from surf.sorters.base import Sorter
from surf.utils.conversions import convert_severity_int

logger = logging.getLogger(__name__)


class SeveritySorterConfig(ProprietaryConfig):
    """Configuration for severity sorter."""

    order: Literal["asc", "desc"] = "desc"
    none_position: Literal["first", "last"] = "last"


class SeveritySorter(Sorter):
    """Severity sorter."""

    config: SeveritySorterConfig

    def __init__(self, config: SeveritySorterConfig) -> None:
        super().__init__(config=config)

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        return SeveritySorterConfig

    def sort_key(self, warning: SurfWarning, report: SurfReport, accessor: Optional[Accessor] = None) -> int:
        """Returns True if the warning is above (or below) the threshold (included)."""
        if not warning.severity:
            return -100 if self.config.none_position == "first" else 100

        return (
            convert_severity_int(warning.severity)
            if self.config.order == "asc"
            else -convert_severity_int(warning.severity)
        )
