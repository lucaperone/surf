import importlib
import logging
from typing import List, Type

from surf.accessors.base import Accessor
from surf.core.config import ConfigModel
from surf.core.report import SurfReport
from surf.exporters.base import Exporter
from surf.exporters.surf_json import SurfJsonExporterConfig
from surf.filters.base import Filter
from surf.fpm.base import FPM
from surf.importers.base import Importer
from surf.sorters.base import Sorter
from surf.taggers.base import Tagger
from surf.utils.typing import ExporterConfig


class Pipeline:
    """Orchestrates the SAST report processing pipeline."""

    def __init__(self, config: ConfigModel) -> None:
        """Initializes the pipeline with the given configuration."""
        self.config = config
        self.logger = logging.getLogger(__name__)

        if self.config.accessor is None:
            return

        self.logger.info(f"Initializing accessor '{self.config.accessor.module}'")
        module_name, class_name = self.config.accessor.module.rsplit(".", 1)
        module = importlib.import_module(module_name)
        accessor_class: Type[Accessor] = getattr(module, class_name)
        self.accessor = accessor_class(self.config.accessor.config)

    def _import(self) -> SurfReport:
        self.logger.info("Import phase")
        self.logger.info(f"    Importing report with '{self.config.importer.module}'")
        module_name, class_name = self.config.importer.module.rsplit(".", 1)
        module = importlib.import_module(module_name)
        importer_class: Type[Importer] = getattr(module, class_name)
        importer = importer_class(self.config.importer.config)
        return importer.import_report()

    def _tag(self, report: SurfReport) -> SurfReport:
        self.logger.info("Tagging phase")
        taggers_config = self.config.taggers
        if not taggers_config or len(taggers_config) == 0:
            self.logger.warning("No taggers specified in the configuration file, skipping tagging phase.")
            return report

        for tagger_config in taggers_config:
            self.logger.info(f"    Tagging report with '{tagger_config.module}'")
            module_name, class_name = tagger_config.module.rsplit(".", 1)
            module = importlib.import_module(module_name)
            tagger_class: Type[Tagger] = getattr(module, class_name)
            tagger = tagger_class(tagger_config.config)
            for warning in report.warnings:
                for category_tags in tagger.tag_warning(warning, report):
                    if category_tags["category"] in warning.tags:
                        self.logger.warning(
                            f"Tag category '{category_tags['category']}' already exists in warning {warning.unique_id}, skipping."  # noqa: E501
                        )
                        continue
                    warning.tags[category_tags["category"]] = category_tags["tags"]

        return report

    def _fpm(self, report: SurfReport) -> SurfReport:
        self.logger.info("False-positive mitigation phase")
        fpms_config = self.config.fpm
        if not fpms_config or len(fpms_config) == 0:
            self.logger.warning("No FPM modules specified in the configuration file, skipping FPM phase.")
            return report

        fpm_modules: List[FPM] = []

        for fpm_config in fpms_config:
            weight = fpm_config.weight
            self.logger.info(f"    Initializing FPM module '{fpm_config.module}' with weight {weight}")
            if weight is None or weight <= 0:
                self.logger.warning(f"    Skipping '{fpm_config.module}' because weight is 0 or negative")
                continue

            module_name, class_name = fpm_config.module.rsplit(".", 1)
            module = importlib.import_module(module_name)
            fpm_class: Type[FPM] = getattr(module, class_name)
            fpm_modules.append(fpm_class(fpm_config.config))

        for warning in report.warnings:
            weighted_sum: float = 0.0
            total_weight: float = 0.0
            for fpm in fpm_modules:
                score = fpm.predict(warning, report)
                if warning.fpm_individual_scores.get(fpm_config.name):
                    self.logger.warning(
                        f"    Warning '{warning.unique_id}' already has an FPM score for module name '{fpm_config.name}', overwriting."  # noqa: E501
                    )
                warning.fpm_individual_scores[fpm_config.name] = {"weight": weight, "score": score}
                weighted_sum += weight * score
                total_weight += weight
            warning.fpm_score = weighted_sum / total_weight if total_weight > 0.0 else 0.0

        return report

    def _filter(self, report: SurfReport) -> SurfReport:
        self.logger.info("Filtering phase")
        filters_config = self.config.filters
        if not filters_config or len(filters_config) == 0:
            self.logger.warning("No filters specified in the configuration file, skipping filtering phase.")
            return report

        for filter_config in filters_config:
            self.logger.info(f"    Filtering report with '{filter_config.module}'")
            module_name, class_name = filter_config.module.rsplit(".", 1)
            module = importlib.import_module(module_name)
            filter_class: Type[Filter] = getattr(module, class_name)
            filter = filter_class(filter_config.config)
            warnings_to_remove = []
            for warning in report.warnings:
                if not filter.filter_warning(warning, report):
                    warnings_to_remove.append(warning)
            for warning in warnings_to_remove:
                report.warnings.remove(warning)

        return report

    def _sort(self, report: SurfReport) -> SurfReport:
        self.logger.info("Sorting phase")
        sorter_config = self.config.sorter
        if not sorter_config:
            self.logger.warning("No sorters specified in the configuration file, skipping sorting phase.")
            return report

        self.logger.info(f"    Sorting report with '{sorter_config.module}'")
        module_name, class_name = sorter_config.module.rsplit(".", 1)
        module = importlib.import_module(module_name)
        sorter_class: Type[Sorter] = getattr(module, class_name)
        sorter = sorter_class(sorter_config.config)
        report.warnings.sort(key=lambda warning: sorter.sort_key(warning, report))

        return report

    def _export(self, report: SurfReport) -> None:
        self.logger.info("Export phase")
        exporters_config = self.config.exporters
        if not exporters_config or len(exporters_config) == 0:
            self.logger.warning("No exporters specified in the configuration file, defaulting to SurfJsonExporter.")
            exporters_config = [
                ExporterConfig(
                    module="surf.exporters.surf_json.SurfJsonExporter",
                    config=SurfJsonExporterConfig(output_file="surf_report.json"),
                )
            ]

        for exporter_config in exporters_config:
            self.logger.info(f"    Exporting report with '{exporter_config.module}'")
            module_name, class_name = exporter_config.module.rsplit(".", 1)
            module = importlib.import_module(module_name)
            exporter_class: Type[Exporter] = getattr(module, class_name)
            exporter = exporter_class(exporter_config.config)
            exporter.export_report(report)

    def run(self) -> None:
        """Executes the pipeline and returns the processed SurfReport."""
        print()

        # Import phase
        report = self._import()
        print()

        # Tagging phase
        report = self._tag(report)
        print()

        # False-positive mitigation phase
        report = self._fpm(report)
        print()

        # Filtering phase
        report = self._filter(report)
        print()

        # Sorting phase
        report = self._sort(report)
        print()

        # Export phase
        self._export(report)
        print()
