import importlib
import logging
from typing import Any, Dict, List, Optional, Type, TypeVar

import yaml
from pydantic import BaseModel, ValidationError

from surf.core.exceptions import ConfigError
from surf.core.module import Module, ModuleConfig

logger = logging.getLogger(__name__)


class BaseConfig(BaseModel):
    """Base configuration model for modules."""

    module: str
    config: ModuleConfig


class ImporterConfig(BaseConfig):
    pass


class MergeConfig(BaseModel):
    remove_duplicates: Optional[bool] = False


class TaggerConfig(BaseConfig):
    pass


class FpmConfig(BaseConfig):
    weight: Optional[float] = 1.0


class FilterConfig(BaseConfig):
    pass


class SorterConfig(BaseConfig):
    pass


class ExporterConfig(BaseConfig):
    pass


class ConfigModel(BaseModel):
    importers: List[ImporterConfig]
    merge: MergeConfig = MergeConfig()
    taggers: Optional[List[TaggerConfig]] = []
    fpm: Optional[List[FpmConfig]] = []
    filters: Optional[List[FilterConfig]] = []
    sorter: Optional[SorterConfig] = None
    exporters: Optional[List[ExporterConfig]] = []


class RawBaseConfig(BaseModel):
    """Base configuration model for modules."""

    module: str
    config: Dict[str, Any] = {}


class RawConfigModel(BaseModel):
    importers: List[RawBaseConfig]
    merge: Optional[MergeConfig] = MergeConfig()
    taggers: Optional[List[RawBaseConfig]] = []
    fpm: Optional[List[RawBaseConfig]] = []
    filters: Optional[List[RawBaseConfig]] = []
    sorter: Optional[RawBaseConfig] = None
    exporters: Optional[List[RawBaseConfig]] = []


def config_error(error_msg: str) -> None:
    """Logs an error message and raises a ConfigError."""
    logger.error(error_msg)
    raise ConfigError(error_msg)


T = TypeVar("T", bound=BaseConfig)


def process_modules(module_configs: List[RawBaseConfig], config_type: Type[T]) -> List[T]:
    """Processes a list of module configurations."""
    processed_configs: List[T] = []
    for module_config in module_configs:
        module_name = module_config.module

        try:
            module_parts = module_name.rsplit(".", 1)
            module_path = ".".join(module_parts[:-1])
            class_name = module_parts[-1]
            module = importlib.import_module(module_path)
            module_class_any = getattr(module, class_name)

        except (ImportError, AttributeError):
            config_error(f"Module class '{module_name}' not found.")

        if not issubclass(module_class_any, Module):
            config_error(f"Module class '{module_name}' is not a subclass of Module.")
        module_class: Type[Module] = module_class_any  # Safe downcast

        if "get_config_model" not in module_class.__dict__:
            config_error(f"Module class '{module_name}' does not define the 'get_config_model' method.")

        module_config_model_class = module_class.get_config_model()
        if module_config_model_class is None:
            config_error(f"Module class '{module_name}' does not have a config model.")

        if not issubclass(module_config_model_class, ModuleConfig):
            config_error(f"Module config model for '{module_name}' is not a subclass of ModuleConfig.")

        config_data = module_config.config
        try:
            module_config_model = module_config_model_class(**config_data)

        except ValidationError as e:
            logger.error(f"Invalid configuration format for {module_name}.")
            for error in e.errors():
                logger.error(f"    {error['loc']}: {error['msg']}")
            raise e

        processed_configs.append(config_type(module=module_config.module, config=module_config_model))

    return processed_configs


def load_config(config_path: str) -> ConfigModel:
    """Loads and validates the configuration from the given YAML file."""
    logger.info(f"Loading configuration from: {config_path}")

    try:
        with open(config_path, "r") as f:
            data = yaml.safe_load(f)

        if data is None or data == {}:
            config_error(f"Configuration file {config_path} is empty.")

        raw_config_model = RawConfigModel(**data)

        config_model = ConfigModel(
            importers=process_modules(raw_config_model.importers, ImporterConfig),
            merge=raw_config_model.merge or MergeConfig(),
            taggers=process_modules(raw_config_model.taggers or [], TaggerConfig),
            fpm=process_modules(raw_config_model.fpm or [], FpmConfig),
            filters=process_modules(raw_config_model.filters or [], FilterConfig),
            sorter=process_modules([raw_config_model.sorter], SorterConfig)[0] if raw_config_model.sorter else None,
            exporters=process_modules(raw_config_model.exporters or [], ExporterConfig),
        )

        return config_model

    except FileNotFoundError as e:
        logger.error(f"Configuration file not found: {config_path}. Error: {e}")
        raise e

    except yaml.YAMLError as e:
        logger.error(f"Error parsing YAML configuration file: {config_path}. Error: {e}")  # NOTE:
        raise e

    except ValidationError as e:
        logger.error(f"Invalid configuration format: {config_path}.")
        for error in e.errors():
            logger.error(f"    {error['loc']}: {error['msg']}")
        raise ConfigError(f"Invalid configuration format: {config_path}. {e}")

    except Exception as e:
        logger.exception(f"An unexpected error occurred while loading configuration: {config_path}")
        raise e
