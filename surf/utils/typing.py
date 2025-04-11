import logging
from typing import TypedDict

from pydantic import BaseModel, Field

from surf.core.exceptions import ConfigError
from surf.core.report import SurfReport

logger = logging.getLogger(__name__)


class ProprietaryConfig(BaseModel):
    """Specific module configuration. Needs to be inherited to define each module's config."""


class SurfModuleConfig(BaseModel):
    """Base configuration model for modules."""

    module: str = Field(..., description="The name of the module to load.")
    config: ProprietaryConfig = Field(..., description="The specific configuration for the module.")


class AccessorConfig(SurfModuleConfig):
    pass


class ImporterConfig(SurfModuleConfig):
    pass


class TaggerConfig(SurfModuleConfig):
    pass


class FpmConfig(SurfModuleConfig):
    """Configuration for false-positive mitigation modules."""

    name: str = ""
    weight: float = 1.0

    def __init__(self, module: str, config: ProprietaryConfig, name: str = "", weight: float = 1.0) -> None:
        super().__init__(module=module, config=config)
        self.name = name if name is not None and name != "" else module
        self.weight = self.validate_weight(weight)

    def __setattr__(self, name: str, value: float) -> None:
        if name == "weight":
            self.validate_weight(value)
        super().__setattr__(name, value)

    def validate_weight(self, value: float) -> float:
        if value is not None and value < 0.0:
            raise ConfigError(f"Invalid weight value '{value}' for FPM module '{self.module}'.")
        return value


class FilterConfig(SurfModuleConfig):
    pass


class SorterConfig(SurfModuleConfig):
    pass


class ExporterConfig(SurfModuleConfig):
    pass


class ReportPrediction(TypedDict):
    """
    Represents a prediction for a SurfReport.

    Attributes:
        name (str): The name of the FPM SurfModule that was use to predict.
        weight (float): The weight of the prediction.
        report (SurfReport): The SurfReport associated with the prediction.
    """

    name: str
    weight: float
    report: SurfReport
