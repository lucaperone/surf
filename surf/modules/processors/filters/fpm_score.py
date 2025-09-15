import logging
from typing import Literal, Type

from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.modules.processors.filters.base import Filter
from surf.utils.typing import ProprietaryConfig

logger = logging.getLogger(__name__)


class FpmScoreFilterConfig(ProprietaryConfig):
    """Configuration for severity filter."""

    threshold: float = 0.5
    keep: Literal["gt", "ge", "lt", "le", "eq"] = "le"
    keep_none: bool = False


class FpmScoreFilter(Filter):
    """FPM Score filter."""

    config: FpmScoreFilterConfig

    def __init__(self, pipeline: PipelineProxy, config: FpmScoreFilterConfig) -> None:
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return FpmScoreFilterConfig

    def filter_warning(self, warning: SurfWarning) -> bool:
        """Returns True if the warning's score (gt, ge, lt, le, eq) the threshold."""
        if warning.fpm_score is None:
            return self.config.keep_none

        if self.config.keep == "gt":
            return warning.fpm_score > self.config.threshold
        elif self.config.keep == "ge":
            return warning.fpm_score >= self.config.threshold
        elif self.config.keep == "lt":
            return warning.fpm_score < self.config.threshold
        elif self.config.keep == "le":
            return warning.fpm_score <= self.config.threshold
        elif self.config.keep == "eq":
            return warning.fpm_score == self.config.threshold
        return False  # pragma: no cover
