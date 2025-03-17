import logging
import os
from typing import Any, Dict, List, Optional, Type, TypeVar
import pathlib

import yaml
from pydantic import BaseModel, ValidationError

from surf.core.exceptions import ConfigError
from surf.core.module import Module

logger = logging.getLogger(__name__)


class ModuleConfig(BaseModel):
    """Specific module configuration. Needs to be inherited to define each modules config."""

    pass


class BaseConfig(BaseModel):
    """Base configuration model for modules."""

    class_: str
    config: Optional[Type[ModuleConfig]] = None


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


T = TypeVar("T", bound=BaseConfig)


def process_modules(module_configs: List[T]) -> List[T]:
    """Processes a list of module configurations."""
    processed_configs: List[T] = []
    for module_config in module_configs:
        try:
            module_class = globals().get(module_config.class_)
            if not module_class:
                logger.error(f"├── Module class '{module_config.class_}' not found.")
                raise ConfigError(f"Module class '{module_config.class_}' not found.")

            if not issubclass(module_class, Module):
                logger.error(f"├── Module class '{module_config.class_}' is not a subclass of Module.")
                raise ConfigError(f"Module class '{module_config.class_}' is not a subclass of Module.")

            if not hasattr(module_class, "get_config_model"):
                logger.error(f"├── Module class '{module_config.class_}' does not have 'get_config_model' method.")
                raise ConfigError(f"Module class '{module_config.class_}' does not have 'get_config_model' method.")

            if module_config.config is not None:
                module_config.config = module_class.get_config_model()(**module_config.config)
            processed_configs.append(module_config)

        except Exception as e:
            logger.exception(f"├── Error processing module '{module_config.class_}': {e}")
            raise ConfigError(f"Error processing module '{module_config.class_}': {e}")

    return processed_configs


def load_config(config_path: str) -> ConfigModel:
    """Loads and validates the configuration from the given YAML file."""
    logger.info(f"Loading configuration from: {config_path}")

    config_file = pathlib.Path(config_path)
    if not config_file.exists():
        logger.error(f"├── Configuration file not found: {config_path}")
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    try:
        with open(config_path, "r") as f:
            data = yaml.safe_load(f)
        if data is None:
            logger.warning(f"├── Configuration file {config_path} is empty.")
            return ConfigModel(importers=[], exporters=[])
        config_model = ConfigModel(**data)

        config_model.importers = process_modules(config_model.importers)
        config_model.taggers = process_modules(config_model.taggers or [])
        config_model.fpm = process_modules(config_model.fpm or [])
        config_model.filters = process_modules(config_model.filters or [])
        if config_model.sorter:
            config_model.sorter = process_modules([config_model.sorter])[0]
        config_model.exporters = process_modules(config_model.exporters or [])

        return config_model

    except FileNotFoundError as e:  # Redundant, but kept for clarity
        logger.error(f"├── Configuration file not found: {config_path}. Error: {e}")
        raise FileNotFoundError(f"Configuration file not found: {config_path}. Error: {e}")

    except PermissionError as e:
        logger.error(f"├── Permission error accessing configuration file: {config_path}. Error: {e}")
        raise PermissionError(f"Permission error accessing configuration file: {config_path}. Error: {e}")

    except yaml.YAMLError as e:
        logger.error(f"├── Error parsing YAML configuration file: {config_path}. Error: {e}")
        raise yaml.YAMLError(f"Error parsing YAML configuration file: {config_path}. Error: {e}")

    except ValidationError as e:
        logger.error(f"├── Invalid configuration format: {config_path}.")
        for error in e.errors():
            logger.error(f"│   ├── {error['loc']}: {error['msg']}")
        raise ValidationError(f"Invalid configuration format: {config_path}. Error: {e}")

    except Exception as e:
        logger.exception(f"An unexpected error occurred while loading configuration: {config_path}")
        raise Exception(f"An unexpected error occurred while loading configuration: {config_path}. Error: {e}")
