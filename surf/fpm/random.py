from random import Random
from typing import Type

from surf.core.module import ProprietaryConfig
from surf.core.report import SurfReport, SurfWarning
from surf.fpm.base import FPM


class RandomFpmConfig(ProprietaryConfig):
    """Configuration for Random FPM."""

    seed: str = "SURFisCool"


class RandomFpm(FPM):
    """Randomly scores warnings."""

    config: RandomFpmConfig
    rng: Random

    def __init__(self, config: RandomFpmConfig) -> None:
        super().__init__(config=config)
        self.rng = Random(config.seed)

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        return RandomFpmConfig

    def predict(self, warning: SurfWarning, report: SurfReport) -> float:
        return self.rng.random()
