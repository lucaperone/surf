import logging
from typing import Literal, Type

from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.sorters.base import Sorter
from surf.utils.conversions import convert_severity_int
from surf.utils.typing import ProprietaryConfig

logger = logging.getLogger(__name__)


class SeveritySorterConfig(ProprietaryConfig):
    """Configuration for severity sorter."""

    order: Literal["asc", "desc"] = "desc"
    none_position: Literal["first", "last"] = "last"


class SeveritySorter(Sorter):
    """Severity sorter."""

    config: SeveritySorterConfig

    def __init__(self, pipeline: PipelineProxy, config: SeveritySorterConfig) -> None:
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return SeveritySorterConfig

    def sort_key(self, warning: SurfWarning) -> int:
        """Returns True if the warning is above (or below) the threshold (included)."""
        if not warning.severity:
            return -100 if self.config.none_position == "first" else 100

        return (
            convert_severity_int(warning.severity)
            if self.config.order == "asc"
            else -convert_severity_int(warning.severity)
        )
