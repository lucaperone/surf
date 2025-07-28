import logging
from typing import Literal, Type

from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.filters.base import Filter
from surf.utils.typing import ProprietaryConfig

logger = logging.getLogger(__name__)


class FpmScoreFilterConfig(ProprietaryConfig):
    """Configuration for severity filter."""

    threshold: float = 0.5
    keep: Literal["above", "below"] = "below"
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
        """Returns True if the warning is above (or below) the threshold (included)."""
        if not warning.fpm_score and warning.fpm_score != 0.0:
            return self.config.keep_none

        return (
            warning.fpm_score >= self.config.threshold
            if self.config.keep == "above"
            else warning.fpm_score <= self.config.threshold
        )
