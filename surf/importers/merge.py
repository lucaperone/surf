import uuid
from typing import Dict, List

from surf.core.config import MergeConfig
from surf.core.report import SurfReport, Warning


def merge_reports(reports: List[SurfReport], config: MergeConfig) -> SurfReport:
    """Merges multiple SurfReports into a single SurfReport."""
    merged_warnings: Dict[uuid.UUID, Warning] = {}
    for report in reports:
        merged_warnings = {**merged_warnings, **report.warnings}

    if config.remove_duplicates:
        pass  # TODO: Implement duplicate removal logic here (vulnerability mapping).

        # Base
        unique_warnings: Dict[str, Warning] = {}
        for warning in merged_warnings.values():
            key = f"{warning.file}:{warning.line}:{warning.message}:{warning.tool}"
            unique_warnings[key] = warning
        warnings: Dict[uuid.UUID, Warning] = {}
        for warning in unique_warnings.values():
            warnings[warning.id] = warning
        return SurfReport(warnings=list(warnings.values()))

    return SurfReport(warnings=list(merged_warnings.values()))
