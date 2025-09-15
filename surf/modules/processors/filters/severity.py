import logging
from typing import List, Literal, Type

from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.modules.processors.filters.base import Filter
from surf.utils.severity import Severity
from surf.utils.typing import ProprietaryConfig

logger = logging.getLogger(__name__)


class SeverityFilterConfig(ProprietaryConfig):
    """Configuration for severity filter."""

    threshold: Severity = Severity.MEDIUM
    keep: Literal["gt", "ge", "lt", "le", "eq", "matches"] = "ge"
    keep_none: bool = False
    match: List[Severity] = []


class SeverityFilter(Filter):
    """Severity filter."""

    config: SeverityFilterConfig

    def __init__(self, pipeline: PipelineProxy, config: SeverityFilterConfig) -> None:
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return SeverityFilterConfig

    def filter_warning(self, warning: SurfWarning) -> bool:
        """Returns True if the warning's severity (gt, ge, lt, le, eq) the threshold,
        or if it matches the specified severities."""
        if not warning.severity:
            return self.config.keep_none

        if self.config.keep == "matches":
            return warning.severity in self.config.match

        if self.config.keep == "gt":
            return warning.severity > self.config.threshold
        elif self.config.keep == "ge":
            return warning.severity >= self.config.threshold
        elif self.config.keep == "lt":
            return warning.severity < self.config.threshold
        elif self.config.keep == "le":
            return warning.severity <= self.config.threshold
        elif self.config.keep == "eq":
            return warning.severity == self.config.threshold
        return False  # pragma: no cover
