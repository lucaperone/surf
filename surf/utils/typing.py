import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, TypedDict

from pydantic import BaseModel, Field, field_validator, model_validator

from surf.core.exceptions import ConfigError

logger = logging.getLogger(__name__)


class RawBaseConfig(BaseModel):
    module: str
    config: Dict[str, Any] = {}
    model_config = {"extra": "allow"}


class RawConfigModel(BaseModel):
    accessor: Optional[RawBaseConfig] = None
    importer: RawBaseConfig
    taggers: Optional[List[RawBaseConfig]] = []
    fpm: Optional[List[RawBaseConfig]] = []
    filters: Optional[List[RawBaseConfig]] = []
    sorter: Optional[RawBaseConfig] = None
    exporters: Optional[List[RawBaseConfig]] = []


class ProprietaryConfig(BaseModel):
    """Specific module configuration. Needs to be inherited to define each module's config."""

    model_config = {"frozen": True, "extra": "forbid"}


class SurfModuleConfig(BaseModel):
    """Base configuration model for modules."""

    module: str = Field(..., description="The name of the module to load.")
    config: ProprietaryConfig = Field(..., description="The specific configuration for the module.")


class AccessorConfig(SurfModuleConfig):
    """Configuration for project accessors."""

    model_config = {"frozen": True}

    target_app_path: str

    @field_validator("target_app_path", mode="before")
    @classmethod
    def resolve_paths(cls, v: str) -> str:
        """Ensures specified paths are resolved to absolute paths."""
        if isinstance(v, str):
            try:
                return str(Path(v).resolve())
            except Exception as e:
                raise ConfigError(f"Invalid path provided: {v}") from e
        else:
            raise ConfigError(f"Invalid path type provided: {type(v)}. Expected string.")


class ImporterConfig(SurfModuleConfig):
    pass


class TaggerConfig(SurfModuleConfig):
    pass


class FpmConfig(SurfModuleConfig):
    """Configuration for false-positive mitigation modules."""

    model_config = {"frozen": True}

    name: str = Field(default="")
    weight: float = Field(default=1.0, ge=0.0)  # Ensures weight > 0.0

    @model_validator(mode="before")
    @classmethod
    def set_default_name(cls, data: Any) -> Any:
        """Sets the default name based on module if name is not provided."""
        if isinstance(data, dict):
            if not data.get("name"):
                module_name = data.get("module")
                if module_name:
                    data["name"] = module_name
        return data


class FilterConfig(SurfModuleConfig):
    pass


class SorterConfig(SurfModuleConfig):
    pass


class ExporterConfig(SurfModuleConfig):
    pass


# == FPM types ==


class ExtractorConfig(SurfModuleConfig):
    """Configuration for method ID extractors."""

    model_config = {"frozen": True}

    cache_path: Optional[Path] = Field(
        default=None, description="Path to the cache file for method IDs. If not provided, no caching will be used."
    )
    cache_only: bool = Field(
        default=False, description="If True, only uses cached results and does not perform extraction."
    )
    refresh_cache: bool = Field(default=False, description="Whether to refresh the cache.")
    cache_empty: bool = Field(default=True, description="Whether to cache empty results.")


class Filter(TypedDict):
    package_pattern: Optional[re.Pattern[str]]
    module_pattern: Optional[re.Pattern[str]]
    class_pattern: Optional[re.Pattern[str]]
    method_pattern: Optional[re.Pattern[str]]


class Matches(TypedDict):
    package_pattern: int
    module_pattern: int
    class_pattern: int
    method_pattern: int


def empty_filter() -> Filter:
    return {
        "package_pattern": None,
        "module_pattern": None,
        "class_pattern": None,
        "method_pattern": None,
    }


class MethodID(TypedDict):
    module_name: Optional[str]
    class_name: Optional[str]
    method_name: Optional[str]
