from abc import abstractmethod
from typing import Type

from surf.core.module import ProprietaryConfig, SurfModule


class Accessor(SurfModule):
    """Base class for source code accessors."""

    def __init__(self, config: ProprietaryConfig):
        """Initializes the accessor with a configuration."""
        super().__init__(config=config)

    @staticmethod
    @abstractmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        """Returns the accessor's configuration model."""

    # TODO: Complete with methods to access source code
