import logging
from typing import TypedDict

from surf.core.exceptions import ConfigError
from surf.core.module import ModuleConfig, ProprietaryConfig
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


class AccessorConfig(ModuleConfig):
    pass


class ImporterConfig(ModuleConfig):
    pass


class TaggerConfig(ModuleConfig):
    pass


class FpmConfig(ModuleConfig):
    """Configuration for false-positive mitigation modules."""

    name: str = ""
    weight: float = 1.0

    def __init__(self, module: str, config: ProprietaryConfig, name: str = "", weight: float = 1.0) -> None:
        super().__init__(module=module, config=config)
        self.name = name if name is not None and name != "" else module
        self.weight = self.validate_weight(weight)

    def validate_weight(self, value: float) -> float:
        if value is not None and value < 0.0:
            raise ConfigError(f"Invalid weight value '{value}' for FPM module '{self.module}'.")
        return value


class FilterConfig(ModuleConfig):
    pass


class SorterConfig(ModuleConfig):
    pass


class ExporterConfig(ModuleConfig):
    pass
