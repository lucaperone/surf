import logging
from datetime import datetime
from typing import Optional, Type

from pydantic import Field

from surf.accessors.base import Accessor
from surf.core.exceptions import EmptyReportError
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfReport, SurfWarning
from surf.importers.base import Importer
from surf.utils.conversions import convert_import_severity
from surf.utils.file_handlers import get_filename, load_json
from surf.utils.typing import ProprietaryConfig

logger = logging.getLogger(__name__)


class SonarQubeJsonImporterConfig(ProprietaryConfig):
    """Configuration for SonarQube importer."""

    file: str = Field(..., description="Path to the SonarQube JSON report file.")


class SonarQubeJsonImporter(Importer):
    """Importer for SonarQube JSON reports."""

    config: SonarQubeJsonImporterConfig

    def __init__(self, pipeline: PipelineProxy, config: SonarQubeJsonImporterConfig) -> None:
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return SonarQubeJsonImporterConfig

    def import_report(self, accessor: Optional[Accessor] = None) -> SurfReport:
        """Imports a SonarQube JSON report and returns a SurfReport."""
        report_json = load_json(self.config.file)
        filename = get_filename(self.config.file)
        if not report_json:
            raise EmptyReportError(f"Report file '{filename}' is empty or invalid JSON.")

        report_json = report_json if isinstance(report_json, dict) else report_json[0]

        if "issues" not in report_json:
            raise EmptyReportError(f"Invalid SonarQube report format: missing 'issues' key.  File: {filename}")

        warnings = []
        for issue in report_json["issues"]:
            # Extract common fields.  Handle missing values gracefully.
            title = issue.get("message", "No title provided")  # Use description as title
            file_path = issue.get("component", "No file path")  # Component is file path

            warning = SurfWarning(
                title=title,
                file_path=file_path,
                line_number=issue.get("line", 0),  # Provide a default line number
                scanner="SonarQube",  # Hard-code the scanner name.
                description=issue.get("message", ""),  # Description and message seem to be the same
                severity=convert_import_severity(issue.get("severity", "INFO")),  # Default to INFO
                # Store all SonarQube specific attributes in extra.
                extra={
                    "key": issue.get("key", ""),
                    "rule": issue.get("rule", ""),
                    "component": issue.get("component", ""),
                    "project": issue.get("project", ""),
                    "hash": issue.get("hash", ""),
                    "status": issue.get("status", ""),
                    "effort": issue.get("effort", ""),
                    "debt": issue.get("debt", ""),
                    "tags": issue.get("tags", []),  # Default to empty list
                    "creationDate": issue.get("creationDate", ""),
                    "updateDate": issue.get("updateDate", ""),
                    "type": issue.get("type", ""),
                    "scope": issue.get("scope", ""),
                    "quickFixAvailable": issue.get("quickFixAvailable", False),
                    "messageFormattings": issue.get("messageFormattings", []),
                    "codeVariants": issue.get("codeVariants", []),
                    "cleanCodeAttribute": issue.get("cleanCodeAttribute", ""),
                    "cleanCodeAttributeCategory": issue.get("cleanCodeAttributeCategory", ""),
                    "impacts": issue.get("impacts", []),
                    "issueStatus": issue.get("issueStatus", ""),
                    "prioritizedRule": issue.get("prioritizedRule", ""),
                    "snoarqubeSeverity": issue.get("severity", ""),
                    "author": issue.get("author", ""),
                    "textRange": issue.get("textRange"),
                    "flows": issue.get("flows"),
                },
            )

            warnings.append(warning)

        if not warnings:
            raise EmptyReportError(f"No warnings found in SonarQube report: {filename}")

        return SurfReport(title=f"sonarqube_json-{datetime.now().isoformat()}", warnings=warnings)
