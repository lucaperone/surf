import logging
from typing import Optional, TypedDict

from pydantic import Field, field_validator

from surf.core.exceptions import ConfigError
from surf.core.module import ModuleConfig
from surf.core.report import SurfReport

logger = logging.getLogger(__name__)


class ReportPrediction(TypedDict):
    """
    Represents a prediction for a SurfReport.

    Attributes:
        name (str): The name of the FPM Module that was use to predict.
        weight (float): The weight of the prediction.
        report (SurfReport): The SurfReport associated with the prediction.
    """

    name: str
    weight: float
    report: SurfReport


class ImporterConfig(ModuleConfig):
    pass


class TaggerConfig(ModuleConfig):
    pass


class FpmConfig(ModuleConfig):
    """Configuration for false-positive mitigation modules."""

    weight: Optional[float] = Field(1.0, ge=0, description="Weight for the FPM module's prediction.")

    @field_validator("weight")
    def validate_weight(cls, value: Optional[float]) -> Optional[float]:
        if value is not None and value < 0:
            raise ConfigError("Weight must be greater than or equal to 0.")
        return value


class FilterConfig(ModuleConfig):
    pass


class SorterConfig(ModuleConfig):
    pass


class ExporterConfig(ModuleConfig):
    pass
