from typing import List, Dict, Any
from surf.core.report import SurfReport, Warning

def merge_reports(reports: List[SurfReport], config: Dict[str, Any]) -> SurfReport:
    """Merges multiple SurfReports into a single SurfReport."""
    merged_warnings: List[Warning] = []
    for report in reports:
        merged_warnings.extend(report.warnings)

    if config.get("remove_duplicates", False):
        pass # TODO: Implement duplicate removal logic here (vulnerability mapping).
    
        # Base
        unique_warnings: Dict[str, Warning] = {}
        for warning in merged_warnings:
            key = f"{warning.file}:{warning.line}:{warning.message}:{warning.tool}"
            unique_warnings[key] = warning
        merged_warnings = list(unique_warnings.values())

    return SurfReport(warnings=merged_warnings)