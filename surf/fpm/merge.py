from typing import List

from surf.core.report import SurfReport
from surf.utils.typing import ReportPrediction


def merge_fpm_scores(base_report: SurfReport, predictions: List[ReportPrediction]) -> SurfReport:
    """Merges FPM scores from multiple reports using a weighted average."""
    # logger = logging.getLogger(__name__)

    # if not predictions:
    #     logger.warning("No reports to merge")
    #     return base_report

    # for id, base_warning in base_report.warnings.items():
    #     weighted_sum = 0.0
    #     total_weight = 0.0
    #     for prediction in predictions:
    #         predicted_report = prediction["report"]
    #         predicted_warning = predicted_report.warnings.get(id)
    #         if predicted_warning and predicted_warning.fpm_score is not None:
    #             weighted_sum += prediction["weight"] * predicted_warning.fpm_score
    #             total_weight += prediction["weight"]
    #             base_warning.fpm_individual_scores.append(
    #                 {"name": prediction["name"], "weight": prediction["weight"], "score": predicted_warning.fpm_score}
    #             )
    #     if total_weight <= 0:
    #         raise ValueError("Total FPM Module weight must be greater than 0")

    #     base_warning.fpm_score = weighted_sum / total_weight

    return base_report
