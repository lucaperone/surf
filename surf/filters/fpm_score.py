import logging
from typing import Literal, Optional, Type

from surf.accessors.base import Accessor
from surf.core.module import ProprietaryConfig
from surf.core.report import SurfReport, SurfWarning
from surf.filters.base import Filter

logger = logging.getLogger(__name__)


class FpmScoreFilterConfig(ProprietaryConfig):
    """Configuration for severity filter."""

    threshold: float = 0.5
    keep: Literal["above", "below"] = "below"
    keep_none: bool = False


class FpmScoreFilter(Filter):
    """FPM Score filter."""

    config: FpmScoreFilterConfig

    def __init__(self, config: FpmScoreFilterConfig) -> None:
        super().__init__(config=config)

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        return FpmScoreFilterConfig

    def filter_warning(self, warning: SurfWarning, report: SurfReport, accessor: Optional[Accessor] = None) -> bool:
        """Returns True if the warning is above (or below) the threshold (included)."""
        if not warning.fpm_score and warning.fpm_score != 0.0:
            return self.config.keep_none

        return (
            warning.fpm_score >= self.config.threshold
            if self.config.keep == "above"
            else warning.fpm_score <= self.config.threshold
        )
