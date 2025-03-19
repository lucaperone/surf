import json
import logging
from pathlib import Path
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)


def load_json(filepath: str) -> Optional[Dict[str, Any]]:
    """Loads a JSON file and handles errors gracefully.

    Args:
        filepath: The path to the JSON file.

    Returns:
        The parsed JSON data as a dictionary, or None if an error occurred.
    """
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
            return json.load(f)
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
