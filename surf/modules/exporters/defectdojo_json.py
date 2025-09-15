import json
from typing import List, Type

from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfReport
from surf.modules.exporters.base import Exporter
from surf.utils.typing import (
    DefectDojoFinding,
    DefectDojoGenericFindingsImport,
    ProprietaryConfig,
)


class DefectDojoJsonExporterConfig(ProprietaryConfig):
    """Configuration for DefectDojo JSON exporter."""

    output_file: str
    date_format: str = "%Y-%m-%d"


class DefectDojoJsonExporter(Exporter):
    """Exports a SurfReport to a DefectDojo-compatible JSON format."""

    config: DefectDojoJsonExporterConfig

    def __init__(self, pipeline: PipelineProxy, config: DefectDojoJsonExporterConfig):
        """Initializes the exporter with a configuration."""
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return DefectDojoJsonExporterConfig

    def export_report(self, report: SurfReport) -> None:
        config: DefectDojoJsonExporterConfig = self.config
        findings: List[DefectDojoFinding] = []

        # Allowed keys available here:
        # https://github.com/DefectDojo/django-DefectDojo/blob/master/dojo/tools/generic/json_parser.py
        for warning in report.warnings:
            finding = DefectDojoFinding(
                title=warning.title,
                description=warning.description,
                severity=warning.severity.value if warning.severity else "Info",
                # "date": warning.date.strftime(config.date_format) if warning.date else None,
                # "cwe": warning.cwe,
                # "cvssv3": warning.extra.get("cvssv3"),
                # "mitigation": warning.extra.get("mitigation"),
                # "impact": warning.extra.get("impact"),
                # "active": warning.extra.get("active"),
                # "verified": warning.extra.get("verified"),
                # "false_positive": warning.extra.get("false_positive"),
                # "duplicate": warning.extra.get("duplicate"),
                # "file_path": warning.file_path,
                # "line": warning.line_number,
                # "out_of_scope": warning.extra.get("out_of_scope"),
                # "static_finding": warning.extra.get("static_finding"),
                # "dynamic_finding": warning.extra.get("dynamic_finding"),
                # "vuln_id_from_tool": warning.extra.get("vuln_id_from_tool"),
                # "unique_id_from_tool": str(warning.unique_id),
                # "tags": warning.extra.get("tags"),
                # "endpoints": warning.extra.get("endpoints"),
                # "vulnerability_ids": warning.extra.get("vulnerability_ids"),
                # "surf_tags": warning.tags,
                # "surf_fpm_score": warning.fpm_score,
                # "surf_fpm_individual_scores": {
                #     name: {"weight": score["weight"], "score": score["score"]}
                #     for name, score in warning.fpm_individual_scores.items()
                # },
                # "scanner": warning.scanner,
            )

            # Remove keys with None values and empty lists for cleaner output
            # finding = {k: v for k, v in finding.items() if v is not None and v != []}
            findings.append(finding)

        output_data = DefectDojoGenericFindingsImport(
            name=self.pipeline.report.title,
            findings=findings,
        )

        with open(config.output_file, "w", encoding="utf-8") as f:
            json.dump(output_data, f, indent=2)
