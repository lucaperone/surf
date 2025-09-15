import logging
from typing import Literal, Type

from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.modules.processors.sorters.base import Sorter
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

        return warning.severity.to_int() if self.config.order == "asc" else -warning.severity.to_int()
