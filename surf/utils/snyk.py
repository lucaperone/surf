import hashlib
from typing import Optional, Tuple

from surf.core.report import SurfWarning


def get_warning_info(warning: SurfWarning) -> Tuple[str, str, str, Optional[str]]:
    """
    Extracts warning information for method ID extraction.

    Args:
        warning (SurfWarning): The warning to extract information from.

    Returns:
        tuple: A tuple containing the warning description, vulnerability ID, package name, and language.
    """
    description: Optional[str] = warning.description.split("\n## Remediation")[0]
    if not description:
        return "", "", "", None

    id: str = warning.extra.get("vuln_id_from_tool", hashlib.sha256(description.encode()).hexdigest())
    language: Optional[str] = warning.extra.get("language")
    package: str = warning.extra.get("packageName", "").split(":")[0]

    return description, id, package, language
