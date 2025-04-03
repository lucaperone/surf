import json
import logging
from pathlib import Path
from typing import IO, Any, Dict, Optional

logger = logging.getLogger(__name__)


def load_json(filepath: str) -> Optional[Dict[str, Any]]:
    """Loads a JSON file and handles errors gracefully."""
    path = Path(filepath)
    if not path.exists():
        logger.error(f"File not found: {filepath}")
        return None
    if not path.is_file():
        logger.error(f"Not a file: {filepath}")
        return None
    if path.stat().st_size == 0:
        logger.error(f"File is empty: {filepath}")
        return None

    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) or isinstance(data, list) else None
    except json.JSONDecodeError as e:
        logger.error(f"Failed to decode JSON in {filepath}: {e}")
        return None
    except OSError as e:
        logger.error(f"Error opening or reading {filepath}: {e}")
        return None


def get_filename(filepath: str) -> str:
    """Extracts the filename from a filepath.
    For example /some/path/here/file.txt returns file.txt
    """
    path = Path(filepath)
    return path.name


# def open_file(filepath: str, mode: str = "r", encoding: str = "utf-8") -> IO[Any]:
#     """Opens a file and handles errors gracefully."""
#     path = Path(filepath)
#     if not path.exists() and mode == "r":
#         error_msg = f"File not found: {filepath}"
#         logger.error(error_msg)
#         raise FileNotFoundError(error_msg)
#     if not path.is_file() and mode == "r":
#         error_msg = f"Not a file: {filepath}"
#         logger.error(error_msg)
#         raise ValueError(error_msg)

#     try:
#         file_handler = open(filepath, mode, encoding=encoding)
#         return file_handler
#     except OSError as e:
#         error_msg = f"Error opening or reading {filepath}: {e}"
#         logger.error(error_msg)
#         raise OSError(error_msg)
