import logging
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator

from surf.core.exceptions import ConfigError

logger = logging.getLogger(__name__)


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
