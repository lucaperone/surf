import json
import logging
from abc import abstractmethod
from typing import Any, Dict, List, Optional, Type

from surf.core.exceptions import ConfigError
from surf.core.module import SurfModule
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.fpm.method_ids.cache import MethodIdCache
from surf.utils.snyk import get_warning_info
from surf.utils.typing import (
    ExtractorConfig,
    MethodID,
    ProprietaryConfig,
    SurfModuleConfig,
)

logger = logging.getLogger(__name__)


class Extractor(SurfModule):
    """Base class for warning extractors."""

    cache: Optional[MethodIdCache]
    cache_only: bool
    refresh_cache: bool
    cache_empty: bool
    run_cache: Dict[str, List[MethodID]] = {}

    def __init__(
        self,
        pipeline: PipelineProxy,
        config: ProprietaryConfig,
        cache_path: Optional[str],
        cache_only: bool,
        refresh_cache: bool,
        cache_empty: bool,
    ):
        """Initializes the extractor with a configuration."""
        super().__init__(pipeline=pipeline, config=config)
        self.cache = MethodIdCache(cache_path) if cache_path else None
        self.cache_only = cache_only
        if cache_only and self.cache is None:
            raise ConfigError("Cache must be provided when cache_only is True.")
        self.refresh_cache = refresh_cache
        self.cache_empty = cache_empty

    def __del__(self, **args: Any) -> None:
        if self.cache:
            self.cache.close()

    @staticmethod
    def get_module_config() -> Type[SurfModuleConfig]:
        return ExtractorConfig

    @staticmethod
    @abstractmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        """Returns the extractor's configuration model."""

    def extract(self, warning: SurfWarning) -> List[MethodID]:
        """Extracts method_ids from a warning."""

        description, id, _package, _language = get_warning_info(warning)

        logger.debug(f"Extracting method IDs for '{id}'")

        if id in self.run_cache.keys():
            logger.debug("Already processed, skipping extraction.")
            return self.run_cache[id]

        if not self.refresh_cache and self.cache is not None:
            cache_hit = self.cache.get(id)
            if cache_hit is not None:
                logger.debug(f"Cache hit: {cache_hit}")
                self.run_cache[id] = cache_hit
                return cache_hit

            if self.cache_only:
                logger.debug("Cache only mode, no cache hit, returning empty list.")
                return []

        method_ids = self._extract(warning)
        self.run_cache[id] = method_ids

        if self.cache is not None:
            if method_ids:
                logger.debug(f"Method IDs extracted: {method_ids}")
                self.cache.set(id, json.dumps(method_ids), description=description)
            elif self.cache_empty and (self.refresh_cache or self.cache.get(id) is None):
                # If cache_empty is True and not refreshing, we overwrite with empty
                # only if the cache does not already contain an entry for this ID.
                # This prevents overwriting existing entries with empty results.
                self.cache.set(id, "[]", description=description)
        return method_ids

    @abstractmethod
    def _extract(self, warning: SurfWarning) -> List[MethodID]:
        """Extracts method IDs from the warning description using the LLM or other means."""
