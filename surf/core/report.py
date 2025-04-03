import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, TypedDict

from pydantic import BaseModel


class Severity(str, Enum):
    INFO = "Info"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class SurfWarningPrediction(TypedDict):
    weight: float
    score: float


class CategoryTags(TypedDict):
    category: str
    tags: List[str]


class SurfWarning(BaseModel):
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
        super().__init__(**kwargs)
        self._initialized = True

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "unique_id" and hasattr(self, "unique_id") and hasattr(self, "_initialized"):
            raise AttributeError("Cannot change the 'unique_id' attribute.")
        if name == "fpm_score":
            value = self.validate_fpm_score(value)
        super().__setattr__(name, value)

    def validate_fpm_score(self, value: float) -> float:
        if value is not None and (value < 0 or value > 1):
            raise ValueError("fpm_score must be between 0 and 1.")
        return value

    @property
    def categories(self) -> List[str]:
        return list(self.tags.keys())


class SurfReport(BaseModel):
    """Represents a collection of warnings from one or more SAST tools."""

    title: str
    warnings: List[SurfWarning] = []

    def __init__(self, title: str, warnings: List[SurfWarning] = []) -> None:
        super().__init__(title=title, warnings=warnings if warnings else [])

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "warnings" and hasattr(self, "warnings"):
            raise AttributeError("Cannot change the 'warnings' attribute.")
        super().__setattr__(name, value)
