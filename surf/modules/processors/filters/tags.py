import logging
from typing import Literal, Type

from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.modules.processors.filters.base import Filter
from surf.utils.typing import ProprietaryConfig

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

    def __init__(self, pipeline: PipelineProxy, config: TagsFilterConfig) -> None:
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return TagsFilterConfig

    def filter_warning(self, warning: SurfWarning) -> bool:
        """Returns True if the warning contains (or not) any (or all) the tags."""
        if (
            not warning.tags
            or warning.tags == {}
            or self.config.category not in warning.categories
            or warning.tags[self.config.category] == []
        ):
            return self.config.action == "delete"

        warning_tags = warning.tags[self.config.category]

        tags = self.config.tags
        if not self.config.case_sensitive:
            warning_tags = [tag.lower() for tag in warning_tags]
            tags = [tag.lower() for tag in tags]

        map = [tag in warning_tags for tag in tags]
        flagged = any(map) if self.config.match == "any" else all(map)
        return flagged == (self.config.action == "keep")
