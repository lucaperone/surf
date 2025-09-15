from abc import abstractmethod
from typing import Type

from surf.core.module import SurfModule
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfReport
from surf.utils.typing import ProprietaryConfig


class Exporter(SurfModule):
    """Base class for SAST report exporters."""

    def __init__(self, pipeline: PipelineProxy, config: ProprietaryConfig):
        """Initializes the exporter with a configuration."""
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    @abstractmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        """Returns the exporter's configuration model."""

    def export_pipeline_report(self) -> None:
        """Exports the SurfReport of the exporter's pipeline to a specific format."""
        self.export_report(self.pipeline.report)

    @abstractmethod
    def export_report(self, report: SurfReport) -> None:
        """Exports a SurfReport to a specific format."""
