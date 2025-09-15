from typing import Type

from surf.core.pipeline_proxy import PipelineProxy
from surf.modules.accessors.base import Accessor
from surf.utils.typing import ProprietaryConfig


class FileSystemAccessorConfig(ProprietaryConfig):
    """Configuration for filesystem accessor."""


class FileSystemAccessor(Accessor):
    """Useless example accessor class."""

    config: FileSystemAccessorConfig

    def __init__(self, pipeline: PipelineProxy, config: FileSystemAccessorConfig, target_app_path: str) -> None:
        super().__init__(pipeline=pipeline, config=config, target_app_path=target_app_path)

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return FileSystemAccessorConfig
