import os
from pathlib import Path
from typing import Any

import yaml


def create_temp_file(content: str, tmp_path: str, filename: str) -> str:
    """Creates a temporary file with the given content."""
    path = os.path.join(tmp_path, filename)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    return path


def create_temp_config(config_data: Any, tmp_path: str) -> str:
    """Utility to create a temporary config file."""
    config_file = os.path.join(tmp_path, "config.yaml")
    with open(config_file, "w") as f:
        yaml.dump(config_data, f)
    return str(config_file)


def resolve_path(path: str) -> str:
    """Utility to resolve a path."""
    if isinstance(path, str):
        try:
            return str(Path(path).resolve())
        except Exception as e:
            raise ValueError(f"Invalid path provided: {path}") from e
    return path
