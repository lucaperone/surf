from random import Random
from typing import Optional, Type

from surf.accessors.base import Accessor
from surf.core.module import ProprietaryConfig
from surf.core.report import SurfReport, SurfWarning
from surf.fpm.base import FPM


class RandomScorerFpmConfig(ProprietaryConfig):
    """Configuration for Random FPM."""

    seed: str = "SURFisCool"


class RandomScorerFpm(FPM):
    """Randomly scores warnings."""

    config: RandomScorerFpmConfig
    rng: Random

    def __init__(self, config: RandomScorerFpmConfig) -> None:
        super().__init__(config=config)
        self.rng = Random(config.seed)

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        return RandomScorerFpmConfig

    def predict(self, warning: SurfWarning, report: SurfReport, accessor: Optional[Accessor] = None) -> float:
        return self.rng.random()
