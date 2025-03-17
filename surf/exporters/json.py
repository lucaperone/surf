import json

from surf.core.report import SurfReport
from surf.exporters.base import Exporter


class JSONExporter(Exporter):
    """Exports a SurfReport to JSON format."""

    def __init__(self, output_path: str):
        """Initializes the exporter with the output file path."""
        self.output_path = output_path

    def export_report(self, report: SurfReport) -> None:
        """Exports the SurfReport to a JSON file."""
        with open(self.output_path, "w") as f:
            json.dump(report.dict(), f, indent=4)
