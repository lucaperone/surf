from typing import List, float, Dict
import uuid
from surf.core.report import SurfReport, Warning


def merge_fpm_scores(reports: List[SurfReport], weights: List[float]) -> SurfReport:
    """Merges FPM scores from multiple reports using a weighted average."""
    if not reports:
        return SurfReport(warnings=[])

    merged_report = reports[0].model_copy(deep=True)

    # Create a dictionary for each report, mapping warning IDs to warnings.
    report_warning_dicts: List[Dict[uuid.UUID, Warning]] = [
        {warning.id: warning for warning in report.warnings} for report in reports
    ]

    for warning in merged_report.warnings:
        weighted_sum = 0.0
        total_weight = 0.0

        for i, warning_dict in enumerate(report_warning_dicts):
            other_warning = warning_dict.get(warning.id)
            if other_warning and other_warning.fpm_score is not None:
                weighted_sum += other_warning.fpm_score * weights[i]
                total_weight += weights[i]

        if total_weight > 0:
            warning.fpm_score = weighted_sum / total_weight
        else:
            warning.fpm_score = None

    return merged_report
