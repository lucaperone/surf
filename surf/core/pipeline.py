import importlib
import logging
from typing import TYPE_CHECKING, List, Type

from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfReport

if TYPE_CHECKING:  # pragma: no cover
    from surf.accessors.base import Accessor
    from surf.core.config import ConfigModel
    from surf.exporters.base import Exporter
    from surf.filters.base import Filter
    from surf.fpm.base import FPM
    from surf.importers.base import Importer
    from surf.sorters.base import Sorter
    from surf.taggers.base import Tagger


class Pipeline:
    """Orchestrates the SAST report processing pipeline."""

    def __init__(self, config: "ConfigModel") -> None:
        """Initializes the pipeline with the given configuration."""
        self.config: "ConfigModel" = config
        self.logger: logging.Logger = logging.getLogger(__name__)
        self.report: SurfReport = SurfReport("temp", [])
        self.proxy: PipelineProxy = PipelineProxy(self)

        if self.config.accessor is None:
            self.accessor = None
            return

        self.logger.info(f"Initializing accessor '{self.config.accessor.module}'")
        module_name, class_name = self.config.accessor.module.rsplit(".", 1)
        module = importlib.import_module(module_name)
        accessor_class: Type[Accessor] = getattr(module, class_name)
        self.accessor = accessor_class(self.proxy, self.config.accessor.config, self.config.accessor.target_app_path)

    def _import(self) -> SurfReport:
        self.logger.info("==| Import phase |==")
        self.logger.info(f"Importing report with '{self.config.importer.module}'")
        module_name, class_name = self.config.importer.module.rsplit(".", 1)
        module = importlib.import_module(module_name)
        importer_class: Type[Importer] = getattr(module, class_name)
        importer = importer_class(self.proxy, self.config.importer.config)
        return importer.import_report()

    def _tag(self, report: SurfReport) -> SurfReport:
        self.logger.info("==| Tagging phase |==")
        taggers_config = self.config.taggers
        if not taggers_config or len(taggers_config) == 0:
            self.logger.warning("No taggers specified in the configuration file, skipping tagging phase.")
            return report

        for tagger_config in taggers_config:
            self.logger.info(f"Tagging report with '{tagger_config.module}'")
            module_name, class_name = tagger_config.module.rsplit(".", 1)
            module = importlib.import_module(module_name)
            tagger_class: Type[Tagger] = getattr(module, class_name)
            tagger = tagger_class(self.proxy, tagger_config.config)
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

            module_name, class_name = fpm_config.module.rsplit(".", 1)
            module = importlib.import_module(module_name)
            fpm_class: Type[FPM] = getattr(module, class_name)
            fpm_modules.append(fpm_class(self.proxy, fpm_config.config, fpm_config.name, fpm_config.weight))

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
            module_name, class_name = filter_config.module.rsplit(".", 1)
            module = importlib.import_module(module_name)
            filter_class: Type[Filter] = getattr(module, class_name)
            filter = filter_class(self.proxy, filter_config.config)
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
        module_name, class_name = sorter_config.module.rsplit(".", 1)
        module = importlib.import_module(module_name)
        sorter_class: Type[Sorter] = getattr(module, class_name)
        sorter = sorter_class(self.proxy, sorter_config.config)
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
            module_name, class_name = exporter_config.module.rsplit(".", 1)
            module = importlib.import_module(module_name)
            exporter_class: Type[Exporter] = getattr(module, class_name)
            exporter = exporter_class(self.proxy, exporter_config.config)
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
        self.report = self._tag(self.report)
        print()

        # False-positive mitigation phase
        self.report = self._fpm(self.report)
        print()

        # Filtering phase
        self.report = self._filter(self.report)
        print()

        # Sorting phase
        self.report = self._sort(self.report)
        print()

        # Export phase
        self._export()
        print()
