from random import Random
from typing import Optional, Type

from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.modules.fpm.base import FPM
from surf.utils.typing import ProprietaryConfig


class RandomScorerFpmConfig(ProprietaryConfig):
    """Configuration for Random FPM."""

    seed: str = "SURFisCool"


class RandomScorerFpm(FPM):
    """Randomly scores warnings."""

    config: RandomScorerFpmConfig
    rng: Random

    def __init__(self, pipeline: PipelineProxy, config: RandomScorerFpmConfig, name: str, weight: float) -> None:
        super().__init__(pipeline=pipeline, config=config, name=name, weight=weight)
        self.rng = Random(config.seed)

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return RandomScorerFpmConfig

    def predict(self, warning: SurfWarning) -> Optional[float]:
        return self.rng.random()
