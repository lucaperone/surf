from pydantic import ValidationError
import yaml
import logging
from typing import Dict, Any
import os

logger = logging.getLogger(__name__)


import yaml
import logging
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, ValidationError
import os

logger = logging.getLogger(__name__)


class ImporterConfig(BaseModel):
    class_: str
    config: Optional[Dict[str, Any]] = {}


class MergerConfig(BaseModel):
    remove_duplicates: Optional[bool] = False


class TaggerConfig(BaseModel):
    class_: str
    config: Optional[Dict[str, Any]] = {}


class FpmConfig(BaseModel):
    class_: str
    config: Optional[Dict[str, Any]] = {}
    weight: Optional[float] = 1.0


class ExporterConfig(BaseModel):
    class_: str
    config: Optional[Dict[str, Any]] = {}


class ConfigModel(BaseModel):
    importers: List[ImporterConfig]
    merge: Optional[MergerConfig] = MergerConfig()
    taggers: Optional[List[TaggerConfig]] = []
    fpm: Optional[List[FpmConfig]] = []
    exporters: List[ExporterConfig]


def load_config(config_path: str) -> ConfigModel:
    """Loads and validates the configuration from the given YAML file."""
    if not os.path.exists(config_path):
        logger.error(f"Configuration file not found: {config_path}")
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    try:
        with open(config_path, "r") as f:
            data = yaml.safe_load(f)
        if data is None:
            logger.warning(f"Configuration file {config_path} is empty.")
            return ConfigModel(importers=[])  # Return a default ConfigModel instance.
        return ConfigModel(**data)
    except yaml.YAMLError as e:
        logger.error(f"Error parsing YAML configuration file: {config_path}. Error: {e}")
        raise yaml.YAMLError(f"Error parsing YAML configuration file: {config_path}. Error: {e}")
    except ValidationError as e:
        logger.error(f"Invalid configuration format: {config_path}. Error: {e}")
        raise ValidationError(f"Invalid configuration format: {config_path}. Error: {e}")
    except Exception as e:
        logger.exception(f"An unexpected error occurred while loading configuration: {config_path}")
        raise Exception(f"An unexpected error occurred while loading configuration: {config_path}. Error: {e}")
