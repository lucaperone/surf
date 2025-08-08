import logging
import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, TypedDict

from pydantic import BaseModel, ConfigDict

from surf.utils.conversions import convert_severity_int

logger = logging.getLogger(__name__)


class Severity(str, Enum):
    INFO = "Info"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

    def __gt__(self, value: str) -> bool:
        return convert_severity_int(self) > convert_severity_int(Severity(value))

    def __lt__(self, value: str) -> bool:
        return convert_severity_int(self) < convert_severity_int(Severity(value))


class SurfWarningPrediction(TypedDict):
    weight: float
    score: Optional[float]


class CategoryTags(TypedDict):
    category: str
    tags: List[str]


class SurfWarning(BaseModel):
    model_config = ConfigDict(frozen=True)
    """Represents a single warning from a SAST tool, closely aligned with DefectDojo."""

    unique_id: uuid.UUID

    title: str
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    severity: Optional[Severity] = None
    cwe: List[str] = []
    cve: List[str] = []
    description: str
    scanner: str
    date: Optional[datetime] = None
    tags: Dict[str, List[str]] = {}
    fpm_score: Optional[float] = None
    fpm_individual_scores: Dict[str, SurfWarningPrediction] = {}
    references: Optional[List[Dict[str, str]]] = None
    component_name: Optional[str] = None
    component_version: Optional[str] = None
    extra: Dict[str, Any] = {}

    def __init__(self, **kwargs: Any) -> None:
        if "unique_id" not in kwargs:
            kwargs["unique_id"] = uuid.uuid4()
        if "fpm_score" in kwargs:
            kwargs["fpm_score"] = self.validate_fpm_score(kwargs["fpm_score"])
        if "fpm_individual_scores" in kwargs:
            for name, score in kwargs["fpm_individual_scores"].items():
                if "weight" not in score or "score" not in score:
                    raise ValueError(f"Invalid fpm_individual_scores entry for '{name}'.")
                kwargs["fpm_individual_scores"][name] = {
                    "weight": score["weight"],
                    "score": self.validate_fpm_score(score["score"]),
                }
        super().__init__(**kwargs)
        self._initialized = True

    def validate_fpm_score(self, value: float) -> float:
        if value is not None and (value < 0 or value > 1):
            raise ValueError("fpm_score must be between 0 and 1.")
        return value

    @property
    def categories(self) -> List[str]:
        return list(self.tags.keys())

    @property
    def flattened_tags(self) -> List[str]:
        return [f"{cat}_{tag}" for cat_tags in self.tags.items() for cat, tag in cat_tags]

    def tag(self, categories_tags: List[CategoryTags]) -> None:
        for category_tags in categories_tags:
            if category_tags["category"] in self.tags:
                logger.warning(
                    f"Tag category '{category_tags['category']}' already exists in warning {self.unique_id}, skipping."
                )
                continue
            self.tags[category_tags["category"]] = category_tags["tags"]

    def score(self, name: str, weight: float, score: Optional[float]) -> None:
        if weight <= 0:
            logger.warning(f"Skipping '{name}' because weight is 0 or negative")
            return

        logger.debug(f"Adding FPM score for '{name}' with weight {weight} and score {score}.")

        if self.fpm_individual_scores.get(name):
            logger.debug(f"Scores : {self.fpm_individual_scores}")
            logger.warning(
                f"Warning '{self.unique_id}' already has an FPM score for module name '{name}', overwriting."
            )
        self.fpm_individual_scores[name] = {"weight": weight, "score": score}

    def compute_fpm_score(self) -> None:
        if not self.fpm_individual_scores:
            logger.warning(f"Warning '{self.unique_id}' has no FPM scores to compute.")
            return

        weighted_sum: float = 0.0
        total_weight: float = 0.0
        for score in self.fpm_individual_scores.values():
            if score["score"] is None:
                continue
            weighted_sum += score["weight"] * score["score"]
            total_weight += score["weight"]

        if total_weight > 0:
            self.model_config["frozen"] = False
            self.fpm_score = self.validate_fpm_score(weighted_sum / total_weight)
            logger.debug(
                f"Computed FPM score for '{self.unique_id}': {self.fpm_score}"
                f"(weighted sum: {weighted_sum}, total weight: {total_weight})"
            )
            self.model_config["frozen"] = True
        else:
            logger.warning(f"Warning '{self.unique_id}' has no valid weights or scores to compute FPM score.")


class SurfReport(BaseModel):
    model_config = ConfigDict(frozen=True)
    """Represents a collection of warnings from one or more SAST tools."""

    title: str
    warnings: List[SurfWarning] = []

    def __init__(self, title: str, warnings: List[SurfWarning] = []) -> None:
        super().__init__(title=title, warnings=warnings if warnings else [])

    def remove_warnings(self, warnings_to_remove: List[SurfWarning]) -> None:
        """Removes warnings from the report."""
        self.model_config["frozen"] = False
        self.warnings = [warning for warning in self.warnings if warning not in warnings_to_remove]
        self.model_config["frozen"] = True
