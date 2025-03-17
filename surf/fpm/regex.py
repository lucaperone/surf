import re
from typing import Any, Dict, List

from surf.core.report import SurfReport
from surf.fpm.base import FPM


class RegexFPM(FPM):
    """False-positive mitigation module based on regular expressions."""

    def __init__(self, rules: List[Dict[str, Any]]):
        """Initializes the FPM module with a list of regex rules."""
        self.rules = rules

    def predict(self, report: SurfReport) -> SurfReport:
        """Applies regex rules to predict false positives and assigns scores."""
        for warning in report.warnings.values():
            for rule in self.rules:
                if re.search(rule["pattern"], warning.message, re.IGNORECASE):
                    if warning.fpm_score is None:
                        warning.fpm_score = rule["score"]
                    else:
                        warning.fpm_score = (warning.fpm_score + rule["score"]) / 2
        return report
