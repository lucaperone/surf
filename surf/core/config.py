import importlib
import logging
from typing import Any, Dict, List, Optional, Type, TypeVar

import yaml
from pydantic import BaseModel, Field, ValidationError

from surf.core.exceptions import ConfigError
from surf.core.module import SurfModule
from surf.utils.typing import (
    AccessorConfig,
    ExporterConfig,
    FilterConfig,
    FpmConfig,
    ImporterConfig,
    ProprietaryConfig,
    SorterConfig,
    SurfModuleConfig,
    TaggerConfig,
)

logger = logging.getLogger(__name__)


class ConfigModel(BaseModel):
    """Main configuration model for SURF."""

    accessor: Optional[AccessorConfig] = Field(default=None, description="Accessor configuration.")
    importer: ImporterConfig = Field(..., description="Importer configuration.")
    taggers: Optional[List[TaggerConfig]] = Field(default=[], description="List of tagger configurations.")
    fpm: Optional[List[FpmConfig]] = Field(default=[], description="List of FPM configurations.")
    filters: Optional[List[FilterConfig]] = Field(default=[], description="List of filter configurations.")
    sorter: Optional[SorterConfig] = Field(default=None, description="Sorter configuration.")
    exporters: Optional[List[ExporterConfig]] = Field(default=[], description="List of exporter configurations.")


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


T = TypeVar("T", bound=SurfModuleConfig)


def process_module(module_config: RawBaseConfig, config_type: Type[T]) -> T:
    """Processes a single module configuration."""
    module_name = module_config.module

    try:
        module_parts = module_name.rsplit(".", 1)
        module_path = ".".join(module_parts[:-1])
        class_name = module_parts[-1]
        module = importlib.import_module(module_path)
        module_class_any = getattr(module, class_name)

    except (ImportError, AttributeError):
        raise ConfigError(f"SurfModule class '{module_name}' not found.")

    if not issubclass(module_class_any, SurfModule):
        raise ConfigError(f"SurfModule class '{module_name}' is not a subclass of SurfModule.")
    module_class: Type[SurfModule] = module_class_any  # Safe downcast

    if "get_config_model" not in module_class.__dict__:
        raise ConfigError(f"SurfModule class '{module_name}' does not define the 'get_config_model' method.")

    module_config_model_class = module_class.get_config_model()
    if module_config_model_class is None:
        raise ConfigError(f"SurfModule class '{module_name}' does not have a config model.")

    if not issubclass(module_config_model_class, ProprietaryConfig):
        raise ConfigError(f"Proprietary config model for '{module_name}' is not a subclass of ProprietaryConfig.")

    config_data = module_config.config
    try:
        module_config_model = module_config_model_class(**config_data)

    except ValidationError as e:
        logger.error(f"Invalid configuration format for '{module_name}'.")
        for error in e.errors():
            logger.error(f"    {error['loc']}: {error['msg']}")
        raise e

    args = module_config.model_dump()
    args.pop("config", None)
    return config_type(**args, config=module_config_model)


def process_modules(module_configs: List[RawBaseConfig], config_type: Type[T]) -> List[T]:
    """Processes a list of module configurations."""
    processed_configs: List[T] = []
    for module_config in module_configs:
        processed_configs.append(process_module(module_config, config_type))

    return processed_configs


def load_config(config_path: str) -> ConfigModel:
    """Loads and validates the configuration from the given YAML file."""
    logger.info(f"Loading configuration from: {config_path}")

    try:
        with open(config_path, "r") as f:
            data = yaml.safe_load(f)

        if data is None or data == {}:
            raise ConfigError(f"Configuration file {config_path} is empty.")

        raw_config_model = RawConfigModel(**data)

        config_model = ConfigModel(
            accessor=process_module(raw_config_model.accessor, AccessorConfig) if raw_config_model.accessor else None,
            importer=process_module(raw_config_model.importer, ImporterConfig),
            taggers=process_modules(raw_config_model.taggers or [], TaggerConfig),
            fpm=process_modules(raw_config_model.fpm or [], FpmConfig),
            filters=process_modules(raw_config_model.filters or [], FilterConfig),
            sorter=process_module(raw_config_model.sorter, SorterConfig) if raw_config_model.sorter else None,
            exporters=process_modules(raw_config_model.exporters or [], ExporterConfig),
        )

        return config_model

    except FileNotFoundError as e:
        logger.error(f"Configuration file not found: {config_path}. Error: {e}", stacklevel=2)
        raise e

    except yaml.YAMLError as e:
        logger.error(f"Error parsing YAML configuration file: {config_path}. Error: {e}", stacklevel=2)
        raise e

    except ConfigError as e:
        raise e

    except ValidationError as e:
        logger.error(f"Invalid configuration format: {config_path}.", stacklevel=2)
        for error in e.errors():
            logger.error(f"    {error['loc']}: {error['msg']}", stacklevel=2)
        raise ConfigError(f"Invalid configuration format: {config_path}. {e}")

    except Exception as e:
        logger.exception(f"An unexpected error occurred while loading configuration: {config_path}", stacklevel=2)
        raise e
