from typing import Type

from pydantic import Field

from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfReport
from surf.modules.exporters.base import Exporter
from surf.utils.typing import ProprietaryConfig


class SurfJsonExporterConfig(ProprietaryConfig):
    """Configuration for Surf JSON exporter."""

    output_file: str = Field(..., description="Path to the output JSON file.")


class SurfJsonExporter(Exporter):
    """Exports a SurfReport to a Surf-compatible JSON format."""

    config: SurfJsonExporterConfig

    def __init__(self, pipeline: PipelineProxy, config: SurfJsonExporterConfig):
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return SurfJsonExporterConfig

    def export_report(self, report: SurfReport) -> None:
        with open(self.config.output_file, "w", encoding="utf-8") as f:
            f.write(report.model_dump_json(indent=2))
