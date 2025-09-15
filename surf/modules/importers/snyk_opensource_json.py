import logging
from datetime import datetime
from typing import Any, Dict, List, Optional, Type

from pydantic import Field

from surf.core.exceptions import EmptyReportError
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfReport, SurfWarning
from surf.modules.importers.base import Importer
from surf.utils.file_handlers import get_filename, load_json
from surf.utils.severity import Severity
from surf.utils.typing import ProprietaryConfig

logger = logging.getLogger(__name__)


class SnykOpenSourceJsonImporterConfig(ProprietaryConfig):
    """Configuration for Snyk JSON importer."""

    files: List[str] = Field(..., description="Paths to the Snyk Open-Source JSON report files.")


class SnykOpenSourceJsonImporter(Importer):
    """Importer for Snyk Open-Source JSON reports."""

    config: SnykOpenSourceJsonImporterConfig

    def __init__(self, pipeline: PipelineProxy, config: SnykOpenSourceJsonImporterConfig) -> None:
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return SnykOpenSourceJsonImporterConfig

    def import_report(self) -> SurfReport:
        """Imports a Snyk Open-Source JSON report and returns a SurfReport."""

        surf_warnings: List[SurfWarning] = []

        for file in self.config.files:
            report_json = load_json(file)
            filename = get_filename(file)
            if not report_json:
                logger.warning(f"Report file '{filename}' is empty or invalid JSON.")

            # Handle both single project (object) and multiple projects (array)
            if isinstance(report_json, list):
                for project_data in report_json:
                    surf_warnings += self._process_project_data(project_data, filename)
            elif isinstance(report_json, dict):
                if "vulnerabilities" not in report_json:
                    logger.warning(
                        f"Invalid Snyk Open-Source JSON report format: missing 'vulnerabilities' key.  File: {filename}"
                    )
                surf_warnings += self._process_project_data(report_json, filename)

        if not surf_warnings:
            raise EmptyReportError(f"No warnings found in Snyk Open-Source JSON report: {filename}")

        logger.debug(f"Imported {len(surf_warnings)} warnings from Snyk Open-Source JSON report(s).")
        severity_counts: Dict[str, int] = {}
        project_counts: Dict[str, int] = {}
        for warning in surf_warnings:
            project_counts[warning.extra.get("project", "Unknown Project")] = (
                project_counts.get(warning.extra.get("project", "Unknown Project"), 0) + 1
            )
            if warning.severity:
                severity_counts[warning.severity.value] = severity_counts.get(warning.severity.value, 0) + 1
            else:
                logger.debug(f"Warning without severity: {warning.title}")
        for severity, count in severity_counts.items():
            logger.debug(f" - {count} warnings with severity '{severity}'")

        logger.debug("Warnings per project:")
        for project, count in project_counts.items():
            logger.debug(f" - {count} warnings found in project '{project}'")

        return SurfReport(title=f"snyk_opensource_json-{datetime.now().isoformat()}", warnings=surf_warnings)

    def _process_project_data(self, project_data: Dict[str, Any], filename: str) -> List[SurfWarning]:
        """Processes the vulnerabilities from a single project's data."""

        surf_warnings: List[SurfWarning] = []
        vulnerabilities = project_data.get("vulnerabilities", [])
        project_name = project_data.get("projectName", "Unknown Project")
        for vuln in vulnerabilities:
            if vuln.get("type") and vuln["type"] == "license":
                continue
            date_str = vuln.get("creationTime")
            date: Optional[datetime] = datetime.fromisoformat(date_str) if date_str else None

            name = vuln.get("name")
            version = vuln.get("version")

            extra: Dict[str, Any] = {
                "vuln_id_from_tool": vuln.get("id"),
                "cvssv3": vuln.get("CVSSv3"),
                "language": vuln.get("language"),
                "name": name,
                "version": version,
                "cvss_score": vuln.get("cvssScore"),
                "is_upgradable": vuln.get("isUpgradable"),
                "is_patchable": vuln.get("isPatchable"),
                "packageName": vuln.get("packageName"),
                "project": project_data.get("projectName"),
                "functions": vuln.get("functions", []),
                "functions_new": vuln.get("functions_new", []),
                "key": f"{project_name}-{vuln.get('id', 'unknown')}",
                "from_file": filename,
            }

            surf_warning = SurfWarning(
                title=vuln.get("title", "No Title"),
                file_path=project_data.get("path"),
                line_number=None,
                severity=Severity.from_string(vuln.get("severity")),
                cwe=vuln.get("identifiers", {}).get("CWE", []),
                cve=vuln.get("identifiers", {}).get("CVE", []),
                description=vuln.get("description", ""),
                scanner="Snyk Open-Source",
                date=date,
                references=vuln.get("references"),
                component_name=name,
                component_version=version,
                extra=extra,
            )

            surf_warnings.append(surf_warning)
        return surf_warnings
