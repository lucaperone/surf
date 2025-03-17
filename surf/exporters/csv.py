import csv

from surf.core.report import SurfReport
from surf.exporters.base import Exporter


class CSVExporter(Exporter):
    """Exports a SurfReport to CSV format."""

    def __init__(self, output_path: str):
        """Initializes the exporter with the output file path."""
        self.output_path = output_path

    def export_report(self, report: SurfReport) -> None:
        """Exports the SurfReport to a CSV file."""
        if not report.warnings:
            return  # do nothing if there are no warnings.
        with open(self.output_path, "w", newline="") as f:
            first_warning = next(iter(report.warnings.values()))
            writer = csv.DictWriter(f, fieldnames=first_warning.model_dump().keys())
            writer.writeheader()
            for warning in report.warnings.values():
                writer.writerow(warning.model_dump())
