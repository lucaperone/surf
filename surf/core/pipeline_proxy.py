from typing import TYPE_CHECKING, Optional, cast

if TYPE_CHECKING:  # pragma: no cover
    from surf.modules.accessors.base import Accessor
    from surf.core.pipeline import Pipeline
    from surf.core.config import ConfigModel

from surf.core.report import SurfReport


class PipelineProxy:
    """Proxy class for the pipeline."""

    def __init__(self, pipeline: "Pipeline") -> None:
        self.pipeline = pipeline

    @property
    def config(self) -> "ConfigModel":
        """Returns the current configuration."""
        return self.pipeline.config

    @property
    def report(self) -> SurfReport:
        """Returns the current report."""
        return self.pipeline.report

    @property
    def accessor(self) -> Optional["Accessor"]:
        """Returns the current accessor."""
        return self.pipeline.accessor


class FakePipeline:
    config: "ConfigModel" = cast("ConfigModel", {})
    report: SurfReport = SurfReport(title="Fake Report", warnings=[])
    accessor: Optional["Accessor"] = None


class FakePipelineProxy(PipelineProxy):
    """
    A fake pipeline that is used to create a SurfModuleConfig object without a real pipeline.
    """

    def __init__(self) -> None:
        self.pipeline: Pipeline = cast("Pipeline", FakePipeline())

    @property
    def config(self) -> "ConfigModel":
        """Returns the current configuration."""
        return self.pipeline.config

    @config.setter
    def config(self, config: "ConfigModel") -> None:
        """Sets the current configuration."""
        self.pipeline.config = config

    @property
    def report(self) -> SurfReport:
        """Returns the current report."""
        return self.pipeline.report

    @report.setter
    def report(self, report: SurfReport) -> None:
        """Sets the current report."""
        self.pipeline.report = report

    @property
    def accessor(self) -> Optional["Accessor"]:
        """Returns the current accessor."""
        return self.pipeline.accessor

    @accessor.setter
    def accessor(self, accessor: Optional["Accessor"]) -> None:
        """Sets the current accessor."""
        self.pipeline.accessor = accessor
