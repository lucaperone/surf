from typing import Type

from pydantic import Field

from surf.accessors.base import Accessor
from surf.core.module import ProprietaryConfig


class FileSystemAccessorConfig(ProprietaryConfig):
    """Configuration for SonarQube accessor."""

    root_path: str = Field(..., description="Path to the source code's root.")


class FileSystemAccessor(Accessor):
    """Accessor for SonarQube JSON reports."""

    config: FileSystemAccessorConfig

    def __init__(self, config: FileSystemAccessorConfig) -> None:
        super().__init__(config=config)

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        return FileSystemAccessorConfig
