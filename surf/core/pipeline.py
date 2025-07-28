import logging
from typing import List

from surf.accessors.base import Accessor
from surf.core.config import ConfigModel
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfReport
from surf.exporters.base import Exporter
from surf.filters.base import Filter
from surf.fpm.base import FPM
from surf.importers.base import Importer
from surf.sorters.base import Sorter
from surf.taggers.base import Tagger
from surf.utils.modules import init_module


class Pipeline:
    """Orchestrates the SAST report processing pipeline."""

    def __init__(self, config: "ConfigModel") -> None:
        """Initializes the pipeline with the given configuration."""
        self.config: "ConfigModel" = config
        self.logger: logging.Logger = logging.getLogger(__name__)
        self.report: SurfReport = SurfReport("temp", [])
        self.proxy: PipelineProxy = PipelineProxy(self)

        if self.config.accessor is None:
            self.accessor: Accessor | None = None
            return

        self.logger.info(f"Initializing accessor '{self.config.accessor.module}'")
        self.accessor = init_module(Accessor, self.proxy, self.config.accessor)

    def _import(self) -> SurfReport:
        self.logger.info("==| Import phase |==")
        self.logger.info(f"Importing report with '{self.config.importer.module}'")
        importer: Importer = init_module(Importer, self.proxy, self.config.importer)
        return importer.import_report()

    def _tag(self, report: SurfReport) -> SurfReport:
        self.logger.info("==| Tagging phase |==")
        taggers_config = self.config.taggers
        if not taggers_config or len(taggers_config) == 0:
            self.logger.warning("No taggers specified in the configuration file, skipping tagging phase.")
            return report

        for tagger_config in taggers_config:
            self.logger.info(f"Tagging report with '{tagger_config.module}'")
            tagger: Tagger = init_module(Tagger, self.proxy, tagger_config)
            for warning in report.warnings:
                warning.tag(tagger.tag_warning(warning))

        return report

    def _fpm(self, report: SurfReport) -> SurfReport:
        self.logger.info("==| False-positive mitigation phase |==")
        fpms_config = self.config.fpm
        if not fpms_config or len(fpms_config) == 0:
            self.logger.warning("No FPM modules specified in the configuration file, skipping FPM phase.")
            return report

        fpm_modules: List[FPM] = []

        for fpm_config in fpms_config:
            weight = fpm_config.weight
            self.logger.info(f"Initializing FPM module '{fpm_config.name}' with weight {weight}")
            if weight is None or weight <= 0:
                self.logger.warning(f"Skipping '{fpm_config.name}' because weight is 0 or negative")
                continue

            fpm_modules.append(init_module(FPM, self.proxy, fpm_config))

        for warning in report.warnings:
            for fpm in fpm_modules:
                score = fpm.predict(warning)
                warning.score(fpm.name, fpm.weight, score)
            warning.compute_fpm_score()

        return report

    def _filter(self, report: SurfReport) -> SurfReport:
        self.logger.info("==| Filtering phase |==")
        filters_config = self.config.filters
        if not filters_config or len(filters_config) == 0:
            self.logger.warning("No filters specified in the configuration file, skipping filtering phase.")
            return report

        for filter_config in filters_config:
            self.logger.info(f"Filtering report with '{filter_config.module}'")
            filter: Filter = init_module(Filter, self.proxy, filter_config)
            warnings_to_remove = []
            for warning in report.warnings:
                if not filter.filter_warning(warning):
                    warnings_to_remove.append(warning)
            for warning in warnings_to_remove:
                report.warnings.remove(warning)
            report.remove_warnings(warnings_to_remove)

        return report

    def _sort(self, report: SurfReport) -> SurfReport:
        self.logger.info("==| Sorting phase |==")
        sorter_config = self.config.sorter
        if not sorter_config:
            self.logger.warning("No sorters specified in the configuration file, skipping sorting phase.")
            return report

        self.logger.info(f"Sorting report with '{sorter_config.module}'")
        sorter: Sorter = init_module(Sorter, self.proxy, sorter_config)
        report.warnings.sort(key=lambda warning: sorter.sort_key(warning))

        return report

    def _export(self) -> None:
        self.logger.info("==| Export phase |==")
        exporters_config = self.config.exporters
        if not exporters_config or len(exporters_config) == 0:
            self._default_export()
            return

        for exporter_config in exporters_config:
            self.logger.info(f"Exporting report with '{exporter_config.module}'")
            exporter: Exporter = init_module(Exporter, self.proxy, exporter_config)
            exporter.export_report()

    def _default_export(self) -> None:
        from surf.exporters.surf_json import SurfJsonExporter, SurfJsonExporterConfig

        self.logger.warning("No exporters specified in the configuration file, defaulting to SurfJsonExporter.")
        self.logger.info("Exporting report with 'surf.exporters.surf_json.SurfJsonExporter'")

        config = SurfJsonExporterConfig(output_file="surf_report.json")
        exporter = SurfJsonExporter(self.proxy, config)
        exporter.export_report()

    def run(self) -> None:
        """Executes the pipeline and returns the processed SurfReport."""
        print()

        # Import phase
        self.report = self._import()
        print()

        # Tagging phase
        self.report = self._tag(self.report.model_copy())
        print()

        # False-positive mitigation phase
        self.report = self._fpm(self.report.model_copy())
        print()

        # Filtering phase
        self.report = self._filter(self.report.model_copy())
        print()

        # Sorting phase
        self.report = self._sort(self.report.model_copy())
        print()

        # Export phase
        self._export()
        print()
