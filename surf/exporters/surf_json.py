from typing import Optional, Type

from pydantic import Field

from surf.accessors.base import Accessor
from surf.core.module import ProprietaryConfig
from surf.core.report import SurfReport
from surf.exporters.base import Exporter


class SurfJsonExporterConfig(ProprietaryConfig):
    """Configuration for Surf JSON exporter."""

    output_file: str = Field(..., description="Path to the output JSON file.")


class SurfJsonExporter(Exporter):
    """Exports a SurfReport to a Surf-compatible JSON format."""

    config: SurfJsonExporterConfig

    def __init__(self, config: SurfJsonExporterConfig):
        super().__init__(config)

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        return SurfJsonExporterConfig

    def export_report(self, report: SurfReport, accessor: Optional[Accessor] = None) -> None:
        with open(self.config.output_file, "w", encoding="utf-8") as f:
            f.write(report.model_dump_json(indent=2))
