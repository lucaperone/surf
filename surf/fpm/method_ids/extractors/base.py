from abc import abstractmethod
from typing import List, Type

from surf.core.module import SurfModule
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.fpm.method_ids.cache import MethodIdCache
from surf.utils.typing import MethodID, ProprietaryConfig


class Extractor(SurfModule):
    """Base class for warning extractors."""

    def __init__(
        self,
        pipeline: PipelineProxy,
        config: ProprietaryConfig,
        cache: MethodIdCache,
        refresh_cache: bool = False,
        cache_empty: bool = True,
    ):
        """Initializes the extractor with a configuration."""
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    @abstractmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        """Returns the extractor's configuration model."""

    @abstractmethod
    def extract(self, warning: SurfWarning) -> List[MethodID]:
        """Extracts method_ids from a warning."""
