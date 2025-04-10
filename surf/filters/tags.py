import logging
from typing import Literal, Optional, Type

from surf.accessors.base import Accessor
from surf.core.module import ProprietaryConfig
from surf.core.report import SurfReport, SurfWarning
from surf.filters.base import Filter

logger = logging.getLogger(__name__)


class TagsFilterConfig(ProprietaryConfig):
    """Configuration for tags filter."""

    category: str
    tags: list[str]
    action: Literal["keep", "delete"] = "keep"
    match: Literal["any", "all"] = "any"
    case_sensitive: bool = False


class TagsFilter(Filter):
    """Tags filter."""

    config: TagsFilterConfig

    def __init__(self, config: TagsFilterConfig) -> None:
        super().__init__(config=config)

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        return TagsFilterConfig

    def filter_warning(self, warning: SurfWarning, report: SurfReport, accessor: Optional[Accessor] = None) -> bool:
        """Returns True if the warning contains (or not) any (or all) the tags."""
        if (
            not warning.tags
            or warning.tags == {}
            or self.config.category not in warning.categories
            or warning.tags[self.config.category] == []
        ):
            return self.config.action == "delete"

        warning_tags = warning.tags[self.config.category]

        if not self.config.case_sensitive:
            warning_tags = [tag.lower() for tag in warning_tags]
            self.config.tags = [tag.lower() for tag in self.config.tags]

        map = [tag in warning_tags for tag in self.config.tags]
        flagged = any(map) if self.config.match == "any" else all(map)
        return flagged == (self.config.action == "keep")
