from random import Random
from typing import Optional, Type

from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.fpm.base import FPM
from surf.utils.typing import ProprietaryConfig


class RandomScorerFpmConfig(ProprietaryConfig):
    """Configuration for Random FPM."""

    seed: str = "SURFisCool"


class RandomScorerFpm(FPM):
    """Randomly scores warnings."""

    config: RandomScorerFpmConfig
    rng: Random

    def __init__(self, pipeline: PipelineProxy, config: RandomScorerFpmConfig) -> None:
        super().__init__(pipeline=pipeline, config=config)
        self.rng = Random(config.seed)

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        return RandomScorerFpmConfig

    def predict(self, warning: SurfWarning) -> Optional[float]:
        return self.rng.random()
