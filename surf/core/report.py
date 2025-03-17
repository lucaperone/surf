import uuid
from typing import List, Dict, Optional, Any, TypedDict
from pydantic import BaseModel
from typing import overload, Union


class WarningPrediction(TypedDict):
    name: str
    weight: float
    score: float


class Warning(BaseModel):
    """Represents a single warning from a SAST tool."""

    id: uuid.UUID = uuid.uuid4()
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

    __slots__ = (
        "id",
        "file",
        "line",
        "message",
        "tool",
        "severity",
        "tags",
        "_fpm_score",
        "fpm_individual_scores",
        "extra",
    )

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.id = uuid.uuid4()

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "id" and hasattr(self, "id"):
            raise AttributeError("Cannot change the 'id' attribute.")
        super().__setattr__(name, value)


class SurfReport(BaseModel):
    """Represents a collection of warnings from one or more SAST tools."""

    _warnings: Dict[uuid.UUID, Warning] = {}

    @property
    def warnings(self) -> Dict[uuid.UUID, Warning]:
        return self._warnings

    @warnings.setter
    def warnings(self, value: Union[Dict[uuid.UUID, Warning], List[Warning]]) -> None:
        if isinstance(value, list):
            self._warnings = {warning.id: warning for warning in value}
        else:
            self._warnings = value

    def __init__(self, warnings: Union[Dict[uuid.UUID, Warning], List[Warning]] = {}) -> None:
        super().__init__()
        if isinstance(warnings, list):
            self.warnings = {warning.id: warning for warning in warnings}
        else:
            self.warnings = warnings


class ReportPrediction(TypedDict):
    name: str
    weight: float
    report: SurfReport
