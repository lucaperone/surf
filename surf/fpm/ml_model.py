import pickle
from typing import Any

from surf.core.report import SurfReport
from surf.fpm.base import FPM


class MLModelFPM(FPM):
    """False-positive mitigation module based on a machine learning model."""

    def __init__(self, model_path: str, weight: float = 1.0):
        """Initializes the FPM module with the path to the ML model and its weight."""
        with open(model_path, "rb") as f:
            self.model: Any = pickle.load(f)
        self.weight = weight

    def predict(self, report: SurfReport) -> SurfReport:
        """Uses the ML model to predict false positives and assigns scores."""
        for warning in report.warnings.values():
            # Assuming the model takes the warning message as input
            prediction = self.model.predict([warning.message])[0]
            if warning.fpm_score is None:
                warning.fpm_score = prediction * self.weight
            else:
                warning.fpm_score = (warning.fpm_score + prediction * self.weight) / 2
        return report
