import uuid
from typing import Any, Dict, List, Optional, TypedDict

from pydantic import BaseModel


class WarningPrediction(TypedDict):
    name: str
    weight: float
    score: float


class Warning(BaseModel):
    """Represents a single warning from a SAST tool."""

    # TODO: make relevant attributes immutable

    id: uuid.UUID
    file: str
    line: int
    message: str
    tool: str
    severity: Optional[str] = None
    tags: List[str] = []

    _fpm_score: Optional[float] = None

    @property
    def fpm_score(self) -> Optional[float]:
        return self._fpm_score

    @fpm_score.setter
    def fpm_score(self, value: Optional[float]) -> None:
        if value is not None and (value < 0 or value > 1):
            raise ValueError("fpm_score must be between 0 and 1")
        self._fpm_score = value

    fpm_individual_scores: List[WarningPrediction] = []

    extra: Dict[str, Any] = {}

    def __init__(self, **kwargs: Any) -> None:
        if "id" not in kwargs:
            kwargs["id"] = uuid.uuid4()
        super().__init__(**kwargs)
        self._initialized = True

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "id" and hasattr(self, "id") and hasattr(self, "_initialized"):
            raise AttributeError("Cannot change the 'id' attribute.")
        super().__setattr__(name, value)


class SurfReport(BaseModel):
    """Represents a collection of warnings from one or more SAST tools."""

    _warnings: Dict[uuid.UUID, Warning] = {}

    @property
    def warnings(self) -> Dict[uuid.UUID, Warning]:
        return self._warnings

    @warnings.setter
    def warnings(self, value: List[Warning]) -> None:
        self._warnings = {warning.id: warning for warning in value}

    def __init__(self, warnings: List[Warning] = []) -> None:
        super().__init__()
        self._warnings = {warning.id: warning for warning in warnings}
