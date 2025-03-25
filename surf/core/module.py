from abc import ABC, abstractmethod
from typing import Type

from pydantic import BaseModel, Field


class ProprietaryConfig(BaseModel):
    """Specific module configuration. Needs to be inherited to define each module's config."""


class SurfModuleConfig(BaseModel):
    """Base configuration model for modules."""

    module: str = Field(..., description="The name of the module to load.")
    config: ProprietaryConfig = Field(..., description="The specific configuration for the module.")


class SurfModule(ABC):
    """Abstract base class for modules."""

    def __init__(self, config: ProprietaryConfig):
        """Initializes the module with a configuration."""
        self.config = config

    @staticmethod
    @abstractmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        """Returns the module's configuration model."""
