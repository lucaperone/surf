import json

from surf.core.module import ModuleConfig
from surf.core.report import SurfReport
from surf.exporters.base import Exporter


class JSONExporterConfig(ModuleConfig):
    """Configuration for the JSONExporter."""

    output_path: str


class JSONExporter(Exporter):
    """Exports a SurfReport to JSON format."""

    def __init__(self, output_path: str):
        """Initializes the exporter with the output file path."""
        self.output_path = output_path

    @staticmethod
    def get_config_model() -> type[ModuleConfig]:
        """Returns the configuration model for the JSONExporter."""
        return JSONExporterConfig

    def export_report(self, report: SurfReport) -> None:
        """Exports the SurfReport to a JSON file."""
        with open(self.output_path, "w") as f:
            json.dump(report.model_dump(), f, indent=4)
