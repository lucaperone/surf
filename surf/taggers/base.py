from abc import abstractmethod
from typing import List, Optional, Type

from surf.accessors.base import Accessor
from surf.core.module import ProprietaryConfig, SurfModule
from surf.core.report import CategoryTags, SurfReport, SurfWarning


class Tagger(SurfModule):
    """Base class for warning taggers."""

    def __init__(self, config: ProprietaryConfig):
        """Initializes the tagger with a configuration."""
        super().__init__(config)

    @staticmethod
    @abstractmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        """Returns the tagger's configuration model."""

    @abstractmethod
    def tag_warning(
        self, warning: SurfWarning, report: SurfReport, accessor: Optional[Accessor] = None
    ) -> List[CategoryTags]:
        """Return a Tags object for a warning."""
