import json
import logging
from typing import Any, Dict, List, Type

from pydantic import Field

from surf.core.exceptions import EmptyReportError
from surf.core.pipeline_proxy import PipelineProxy
from surf.exporters.base import Exporter
from surf.exporters.surf_json import SurfJsonExporter, SurfJsonExporterConfig
from surf.utils.file_handlers import get_filename, load_json
from surf.utils.typing import ProprietaryConfig

logger = logging.getLogger(__name__)


class SnykOpenSourceJsonExporterConfig(ProprietaryConfig):
    """Configuration for Snyk Open-Source JSON exporter."""

    original_report: str = Field(..., description="Path to the original report file.")
    output_file: str = Field(..., description="Path to the output JSON file.")


class SnykOpenSourceJsonExporter(Exporter):
    """Exports a SurfReport to a Snyk Open-Source compatible JSON format."""

    config: SnykOpenSourceJsonExporterConfig

    def __init__(self, pipeline: PipelineProxy, config: SnykOpenSourceJsonExporterConfig):
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return SnykOpenSourceJsonExporterConfig

    def export_report(self) -> None:
        # TODO: Filter vulnerabilities in the original report according to the warnings still present in SurfReport
        # Also according to their FPM score if needed
        # The merging/grouping strategy could be implemented here.
        # Need to add a key to warnings during import to identify them in the original report. Snyk ID is not enough.

        if "snyk" not in self.pipeline.report.title:
            logger.error(
                "The report doesn't seem to have been imported from Snyk, defaulting to the SURF JSON exporter."
            )
            SurfJsonExporter(
                pipeline=self.pipeline, config=SurfJsonExporterConfig(output_file=self.config.output_file)
            ).export_report()
            return

        report_json = load_json(self.config.original_report)
        filename = get_filename(self.config.original_report)
        if not report_json:
            raise EmptyReportError(f"Report file '{filename}' is empty or invalid JSON.")

        # Handle both single project (object) and multiple projects (array)
        if isinstance(report_json, list):
            for project_data in report_json:
                processed_vulnerabilities = self._process_project_data(project_data.get("vulnerabilities", []))
                project_data["vulnerabilities"] = processed_vulnerabilities
        elif isinstance(report_json, dict):
            if "vulnerabilities" not in report_json:
                raise EmptyReportError(
                    f"Invalid Snyk Open-Source JSON report format: missing 'vulnerabilities' key.  File: {filename}"
                )
            processed_vulnerabilities = self._process_project_data(report_json.get("vulnerabilities", []))
            report_json["vulnerabilities"] = processed_vulnerabilities

        json.dump(report_json, open(self.config.output_file, "w"), indent=2)

    def _process_project_data(self, vulnerabilities: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return vulnerabilities
