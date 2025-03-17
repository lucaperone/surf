import json

from surf.core.report import SurfReport, Warning
from surf.importers.base import Importer


class BanditImporter(Importer):
    """Imports Bandit SAST reports in JSON format."""

    def __init__(self, file_path: str):
        """Initializes the importer with the path to the Bandit JSON report."""
        self.file_path = file_path

    def import_report(self) -> SurfReport:
        """Imports the Bandit report and returns a SurfReport object."""
        with open(self.file_path, "r") as f:
            data = json.load(f)["results"]
        warnings = [
            Warning(
                file=w["filename"],
                line=w["line_number"],
                message=w["issue_text"],
                tool="bandit",
                severity=w["issue_severity"],
                extra=w,
            )
            for w in data
        ]
        return SurfReport(warnings=warnings)
