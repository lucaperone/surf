import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, TypedDict

from pydantic import BaseModel, field_validator


class Severity(str, Enum):
    INFO = "Info"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class WarningPrediction(TypedDict):
    name: str
    weight: float
    score: float


class Warning(BaseModel):
    """Represents a single warning from a SAST tool, closely aligned with DefectDojo."""

    unique_id: uuid.UUID

    title: str
    cwe: Optional[int] = None
    file_path: str
    line_number: int
    severity: Optional[Severity] = None
    description: str
    scanner: str
    date: Optional[datetime] = None
    component: Optional[str] = None
    component_version: Optional[str] = None
    static_finding: Optional[bool] = True
    dynamic_finding: Optional[bool] = False
    active: Optional[bool] = True
    verified: Optional[bool] = False
    false_positive: Optional[bool] = False
    duplicate: Optional[bool] = False
    out_of_scope: Optional[bool] = False
    mitigation: Optional[str] = None
    impact: Optional[str] = None
    tags: List[str] = []

    fpm_score: Optional[float] = None
    fpm_individual_scores: List[WarningPrediction] = []

    extra: Dict[str, Any] = {}

    def __init__(self, **kwargs: Any) -> None:
        if "unique_id" not in kwargs:
            kwargs["unique_id"] = uuid.uuid4()
        super().__init__(**kwargs)
        self._initialized = True

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "unique_id" and hasattr(self, "unique_id") and hasattr(self, "_initialized"):
            raise AttributeError("Cannot change the 'unique_id' attribute.")
        if name == "fpm_score" and value is not None and (value < 0 or value > 1):
            raise ValueError("fpm_score must be between 0 and 1.")
        super().__setattr__(name, value)

    @field_validator("fpm_score")
    def validate_fpm_score(cls, value: Optional[float]) -> Optional[float]:
        if value is not None and (value < 0 or value > 1):
            raise ValueError("fpm_score must be between 0 and 1.")
        return value


class SurfReport(BaseModel):
    """Represents a collection of warnings from one or more SAST tools."""

    title: str
    warnings: List[Warning] = []

    def __init__(self, title: str, warnings: List[Warning] = []) -> None:
        super().__init__(title=title, warnings=warnings if warnings else [])

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "warnings" and hasattr(self, "warnings"):
            raise AttributeError("Cannot change the 'warnings' attribute.")
        super().__setattr__(name, value)
