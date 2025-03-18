import json
from typing import Type

from surf.core.module import ModuleConfig
from surf.core.report import SurfReport, Warning
from surf.importers.base import Importer


class SemgrepImporterConfig(ModuleConfig):
    """Configuration model for the Semgrep importer."""

    file_path: str


class SemgrepImporter(Importer):
    """Imports Semgrep SAST reports in JSON format."""

    def __init__(self, file_path: str):
        """Initializes the importer with the path to the Semgrep JSON report."""
        self.file_path = file_path

    @staticmethod
    def get_config_model() -> Type[ModuleConfig]:
        """Returns the module's configuration model."""
        return SemgrepImporterConfig

    def import_report(self) -> SurfReport:
        """Imports the Semgrep report and returns a SurfReport object."""
        with open(self.file_path, "r") as f:
            data = json.load(f)["results"]
        warnings = [
            Warning(
                file=w["path"],
                line=w["start"]["line"],
                message=w["check_id"],
                tool="semgrep",
                severity=w.get("extra", {}).get("severity"),
                extra=w,
            )
            for w in data
        ]
        return SurfReport(warnings=warnings)
