from abc import ABC, abstractmethod
from typing import Type
from config import ModuleConfig


class Module(ABC):
    """Abstract base class for modules."""

    @staticmethod
    @abstractmethod
    def get_config_model() -> Type[ModuleConfig]:
        """Returns the module's configuration model."""
        pass
