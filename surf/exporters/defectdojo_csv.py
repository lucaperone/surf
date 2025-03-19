import csv
from typing import Type

from pydantic import Field

from surf.core.module import ProprietaryConfig
from surf.core.report import SurfReport
from surf.exporters.base import Exporter


class DefectDojoCsvExporterConfig(ProprietaryConfig):
    """Configuration for DefectDojo CSV exporter."""

    output_file: str = Field(..., description="Path to the output CSV file.")
    date_format: str = Field("%m/%d/%Y", description="Date format for the CSV (mm/dd/yyyy).")


class DefectDojoCsvExporter(Exporter):
    """Exports a SurfReport to a DefectDojo-compatible CSV format."""

    config: DefectDojoCsvExporterConfig

    def __init__(self, config: DefectDojoCsvExporterConfig):
        """Initializes the exporter with a configuration."""
        super().__init__(config)

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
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
                        "Mitigation": warning.mitigation,
                        "Impact": warning.impact,
                        "References": warning.extra.get("references"),
                        "Active": "TRUE" if warning.active else "FALSE" if warning.active is not None else None,
                        "Verified": "TRUE" if warning.verified else "FALSE" if warning.verified is not None else None,
                        "FalsePositive": (
                            "TRUE"
                            if warning.false_positive
                            else "FALSE" if warning.false_positive is not None else None
                        ),
                        "Duplicate": (
                            "TRUE" if warning.duplicate else "FALSE" if warning.duplicate is not None else None
                        ),
                    }
                )
