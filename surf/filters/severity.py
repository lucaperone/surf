import logging
from typing import List, Literal, Type

from surf.core.module import ProprietaryConfig
from surf.core.report import Severity, SurfReport, SurfWarning
from surf.filters.base import Filter
from surf.utils.conversions import convert_severity_int

logger = logging.getLogger(__name__)


class SeverityFilterConfig(ProprietaryConfig):
    """Configuration for severity filter."""

    threshold: Severity = Severity.MEDIUM
    keep: Literal["above", "below", "matches"] = "above"
    keep_none: bool = False
    match: List[Severity] = []


class SeverityFilter(Filter):
    """Severity filter."""

    config: SeverityFilterConfig

    def __init__(self, config: SeverityFilterConfig) -> None:
        super().__init__(config=config)

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        return SeverityFilterConfig

    def filter_warning(self, warning: SurfWarning, report: SurfReport) -> bool:
        """Returns True if the warning is above (or below) the threshold (included)."""
        if not warning.severity:
            return not self.config.keep_none

        if self.config.keep == "matches":
            return warning.severity not in self.config.match

        return (
            convert_severity_int(warning.severity) < convert_severity_int(self.config.threshold)
            if self.config.keep == "above"
            else convert_severity_int(warning.severity) > convert_severity_int(self.config.threshold)
        )
