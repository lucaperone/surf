from abc import ABC, abstractmethod
from typing import Type

from pydantic import BaseModel


class ModuleConfig(BaseModel):
    """Specific module configuration. Needs to be inherited to define each modules config."""



class Module(ABC):
    """Abstract base class for modules."""

    @staticmethod
    @abstractmethod
    def get_config_model() -> Type[ModuleConfig]:
        """Returns the module's configuration model."""
