import csv
from typing import Type

from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfReport
from surf.modules.exporters.base import Exporter
from surf.utils.conversions import convert_csv_boolean
from surf.utils.typing import ProprietaryConfig


class DefectDojoCsvExporterConfig(ProprietaryConfig):
    """Configuration for DefectDojo CSV exporter."""

    output_file: str
    date_format: str = "%m/%d/%Y"


class DefectDojoCsvExporter(Exporter):
    """Exports a SurfReport to a DefectDojo-compatible CSV format."""

    config: DefectDojoCsvExporterConfig

    def __init__(self, pipeline: PipelineProxy, config: DefectDojoCsvExporterConfig):
        """Initializes the exporter with a configuration."""
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return DefectDojoCsvExporterConfig

    def export_report(self, report: SurfReport) -> None:
        config: DefectDojoCsvExporterConfig = self.config
        with open(config.output_file, "w", newline="", encoding="utf-8") as csvfile:
            fieldnames = [
                "Date",
                "Title",
                "CweId",
                "epss_score",
                "epss_percentile",
                "Url",
                "Severity",
                "Description",
                "Mitigation",
                "Impact",
                "References",
                "Active",
                "Verified",
                "FalsePositive",
                "Duplicate",
            ]

            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()

            for warning in report.warnings:
                writer.writerow(
                    {
                        "Date": warning.date.strftime(config.date_format) if warning.date else None,
                        "Title": warning.title,
                        "CweId": warning.cwe,
                        "epss_score": warning.extra.get("epss_score"),
                        "epss_percentile": warning.extra.get("epss_percentile"),
                        "Url": warning.extra.get("url"),
                        "Severity": warning.severity if warning.severity else None,
                        "Description": warning.description,
                        "Mitigation": warning.extra.get("mitigation"),
                        "Impact": warning.extra.get("impact"),
                        "References": warning.extra.get("references"),
                        "Active": convert_csv_boolean(warning.extra.get("active")),
                        "Verified": convert_csv_boolean(warning.extra.get("verified")),
                        "FalsePositive": convert_csv_boolean(warning.extra.get("false_positive")),
                        "Duplicate": convert_csv_boolean(warning.extra.get("duplicate")),
                    }
                )
