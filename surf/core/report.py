import uuid
from typing import List, Dict, Optional, Any
from pydantic import BaseModel


class Warning(BaseModel):
    """Represents a single warning from a SAST tool."""

    id: uuid.UUID = uuid.uuid4()
    file: str
    line: int
    message: str
    tool: str
    severity: Optional[str] = None
    tags: List[str] = []

    fpm_score: Optional[float] = None
    _fpm_score: Optional[float] = None

    @property
    def fpm_score(self) -> Optional[float]:
        return self._fpm_score

    @fpm_score.setter
    def fpm_score(self, value: Optional[float]) -> None:
        if value is not None and (value < 0 or value > 1):
            raise ValueError("fpm_score must be between 0 and 1")
        self._fpm_score = value

    fpm_individual_scores: Dict[str, float] = {}
    extra: Dict[str, Any] = {}


class SurfReport(BaseModel):
    """Represents a collection of warnings from one or more SAST tools."""

    warnings: List[Warning]
