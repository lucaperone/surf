from abc import abstractmethod
from typing import Type

from surf.core.module import SurfModule
from surf.core.pipeline_proxy import PipelineProxy
from surf.utils.typing import ExporterConfig, ProprietaryConfig, SurfModuleConfig


class Exporter(SurfModule):
    """Base class for SAST report exporters."""

    def __init__(self, pipeline: PipelineProxy, config: ProprietaryConfig):
        """Initializes the exporter with a configuration."""
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    def get_module_config() -> Type[SurfModuleConfig]:
        return ExporterConfig

    @staticmethod
    @abstractmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        """Returns the exporter's configuration model."""

    @abstractmethod
    def export_report(self) -> None:
        """Exports a SurfReport to a specific format."""
