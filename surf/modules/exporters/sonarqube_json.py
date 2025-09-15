import json
from typing import Any, Dict, List, Type

from pydantic import Field

from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfReport
from surf.modules.exporters.base import Exporter
from surf.utils.typing import ProprietaryConfig


class SonarQubeJsonExporterConfig(ProprietaryConfig):
    """Configuration for SonarQube JSON exporter."""

    output_file: str = Field(..., description="Path to the output JSON file.")


class SonarQubeJsonExporter(Exporter):
    """Exports a SurfReport to a SonarQube-compatible JSON format."""

    config: SonarQubeJsonExporterConfig

    def __init__(self, pipeline: PipelineProxy, config: SonarQubeJsonExporterConfig):
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return SonarQubeJsonExporterConfig

    def export_report(self, report: SurfReport) -> None:
        issues: List[Dict[str, Any]] = []
        for warning in report.warnings:
            issue: Dict[str, Any] = {
                "key": str(warning.unique_id),  # SonarQube uses string UUIDs
                "component": warning.extra.get("component"),  # component, project
                "project": warning.extra.get("project"),
                "line": warning.line_number,
                "hash": warning.extra.get("hash"),  # Sonarqube keeps track of the issues with hash
                "message": warning.description,
                "severity": warning.severity.upper() if warning.severity else None,  # Sonarqube expect BLOCKER, ...
                "type": warning.extra.get("type"),  # Sonarqube type, like CODE_SMELL
            }
            # SonarQube expects specific fields in textRange and flows.
            if warning.extra.get("textRange"):
                issue["textRange"] = warning.extra.get("textRange")
            if warning.extra.get("flows"):
                issue["flows"] = warning.extra.get("flows")

            # Add optional fields, only if they are present and not empty.
            if warning.extra.get("rule"):
                issue["rule"] = warning.extra.get("rule")
            if warning.extra.get("status"):
                issue["status"] = warning.extra.get("status")
            if warning.extra.get("effort"):
                issue["effort"] = warning.extra.get("effort")
            if warning.extra.get("debt"):
                issue["debt"] = warning.extra.get("debt")
            if warning.extra.get("tags"):
                issue["tags"] = warning.extra.get("tags")
            if warning.extra.get("creationDate"):
                issue["creationDate"] = warning.extra.get("creationDate")
            if warning.extra.get("updateDate"):
                issue["updateDate"] = warning.extra.get("updateDate")

            if warning.extra.get("author"):
                issue["author"] = warning.extra.get("author")
            if warning.extra.get("scope"):
                issue["scope"] = warning.extra.get("scope")

            # Handle additional SonarQube specific attributes in extra.
            for key in [
                "quickFixAvailable",
                "messageFormattings",
                "codeVariants",
                "cleanCodeAttribute",
                "cleanCodeAttributeCategory",
                "impacts",
                "issueStatus",
                "prioritizedRule",
            ]:
                if warning.extra.get(key) is not None:
                    issue[key] = warning.extra.get(key)
            # Sonarqube expects impacts to have the form [{'softwareQuality': 'MAINTAINABILITY', 'severity': 'HIGH'}]
            # Remove any None value and empty lists
            issue = {k: v for k, v in issue.items() if v is not None and v != []}
            issues.append(issue)

        output_data = {"issues": issues}  # "total", "p", "ps", "paging" are not needed.

        with open(self.config.output_file, "w", encoding="utf-8") as f:
            json.dump(output_data, f, indent=2)
