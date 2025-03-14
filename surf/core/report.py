import uuid
from typing import List, Dict, Optional, Any
from pydantic import BaseModel

class Warning(BaseModel):
    """Represents a single warning from a SAST tool."""
    id: uuid.UUID = uuid.uuid4() # Add a unique ID.
    file: str
    line: int
    message: str
    tool: str
    severity: Optional[str] = None
    tags: List[str] = []
    fpm_score: Optional[float] = None
    extra: Dict[str, Any] = {}

class SurfReport(BaseModel):
    """Represents a collection of warnings from one or more SAST tools."""
    warnings: List[Warning]  # List of Warning objects.