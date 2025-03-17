from surf.core.report import SurfReport
from surf.taggers.base import Tagger


class SeverityTagger(Tagger):
    """Tags warnings with their severity."""

    def tag(self, report: SurfReport) -> SurfReport:
        """Adds severity tags to warnings based on their severity attribute."""
        for warning in report.warnings.values():
            if warning.severity:
                warning.tags.append(f"severity:{warning.severity.lower()}")
        return report
