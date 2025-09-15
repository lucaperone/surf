from abc import abstractmethod
from typing import Type

from surf.core.module import SurfModule
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.utils.typing import ProprietaryConfig


class Processor(SurfModule):
    """Base class for warning processors."""

    def __init__(self, pipeline: PipelineProxy, config: ProprietaryConfig):
        """Initializes the processor with a configuration."""
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    @abstractmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        """Returns the processor's configuration model."""

    @abstractmethod
    def process_warning(self, warning: SurfWarning) -> None:
        """Processes the warning."""
