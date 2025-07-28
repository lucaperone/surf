from abc import abstractmethod
from typing import Optional, Type

from surf.accessors.base import Accessor
from surf.core.module import SurfModule
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfReport
from surf.utils.typing import ImporterConfig, ProprietaryConfig, SurfModuleConfig


class Importer(SurfModule):
    """Base class for SAST report importers."""

    def __init__(self, pipeline: PipelineProxy, config: ProprietaryConfig):
        """Initializes the importer with a configuration."""
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    def get_module_config() -> Type[SurfModuleConfig]:
        return ImporterConfig

    @staticmethod
    @abstractmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        """Returns the importer's configuration model."""

    @abstractmethod
    def import_report(self, accessor: Optional[Accessor] = None) -> SurfReport:
        """Imports a SAST report and returns a SurfReport object."""
