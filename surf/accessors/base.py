from abc import abstractmethod
from typing import Type

from surf.core.module import SurfModule
from surf.core.pipeline_proxy import PipelineProxy
from surf.utils.typing import ProprietaryConfig


class Accessor(SurfModule):
    """Base class for source code accessors."""

    def __init__(self, pipeline: PipelineProxy, config: ProprietaryConfig):
        """Initializes the accessor with a configuration."""
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    @abstractmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        """Returns the accessor's configuration model."""

    # TODO: Complete with methods to access source code
