import importlib
import logging
from typing import List, Type

from surf.core.config import ConfigModel
from surf.core.report import SurfReport
from surf.exporters.base import Exporter
from surf.fpm.base import FPM
from surf.fpm.merge import merge_fpm_scores
from surf.importers.base import Importer
from surf.taggers.base import Tagger
from surf.utils.typing import ReportPrediction


class Pipeline:
    """Orchestrates the SAST report processing pipeline."""

    def __init__(self, config: ConfigModel) -> None:
        """Initializes the pipeline with the given configuration."""
        self.config = config
        self.logger = logging.getLogger(__name__)

    def _import(self) -> SurfReport:
        self.logger.info("Import phase")
        importers_config = self.config.importers
        if not importers_config:  # NOTE: Should not be necessary with config model validation
            self.logger.error("No importers specified in the configuration file.")
            raise ValueError("No importers specified in the configuration file.")

        reports: List[SurfReport] = []
        for importer_config in importers_config:
            self.logger.info(f"Importing report with {importer_config.module}")
            module_name, class_name = importer_config.module.rsplit(".", 1)
            module = importlib.import_module(module_name)
            importer_class: Type[Importer] = getattr(module, class_name)
            importer = importer_class(importer_config.config)
            reports.append(importer.import_report())

        if len(reports) > 1:
            self.logger.info("Merging imported reports")

        return reports[0]

    def _tag(self, report: SurfReport) -> SurfReport:
        self.logger.info("Tagging phase")
        taggers_config = self.config.taggers
        if not taggers_config or len(taggers_config) == 0:
            self.logger.warning("No taggers specified in the configuration file, skipping tagging phase.")
            return report

        for index, tagger_config in enumerate(taggers_config):
            if not tagger_config.module:
                self.logger.warning(f"Missing tagger class at index {index}, skipping.")
                continue

            self.logger.info(f"Tagging report with {tagger_config.module}")
            module_name, class_name = tagger_config.module.rsplit(".", 1)
            module = importlib.import_module(module_name)
            tagger_class: Type[Tagger] = getattr(module, class_name)
            tagger = tagger_class(tagger_config.config)
            report = tagger.tag(report)

        return report

    def _fpm(self, report: SurfReport) -> SurfReport:
        self.logger.info("False-positive mitigation phase")
        fpm_reports: List[ReportPrediction] = []
        fpms_config = self.config.fpm
        if not fpms_config or len(fpms_config) == 0:
            self.logger.warning("No FPM modules specified in the configuration file, skipping FPM phase.")
            return report

        for index, fpm_config in enumerate(fpms_config):
            if not fpm_config.module:  # NOTE: Should not be necessary with config model validation
                self.logger.warning(f"Missing FPM module class at index {index}, skipping.")
                continue

            weight = fpm_config.weight
            if weight is None or weight <= 0:
                self.logger.warning(f"Skipping {fpm_config.module} because weight is 0 or negative")
                continue

            self.logger.info(f"Predicting with {fpm_config.module}")
            module_name, class_name = fpm_config.module.rsplit(".", 1)
            module = importlib.import_module(module_name)
            fpm_class: Type[FPM] = getattr(module, class_name)
            fpm = fpm_class(fpm_config.config)

            fpm_reports.append(
                {
                    "name": fpm_class.__name__,
                    "weight": weight,
                    "report": fpm.predict(report.model_copy(deep=True)),
                }
            )

        return merge_fpm_scores(report, fpm_reports)

    def _filter(self, report: SurfReport) -> SurfReport:
        return report

    def _sort(self, report: SurfReport) -> SurfReport:
        return report

    def _export(self, report: SurfReport) -> None:
        self.logger.info("Export phase")
        exporters_config = self.config.exporters
        if not exporters_config or len(exporters_config) == 0:
            # NOTE: Should not be necessary once config model defaults to csv
            self.logger.warning("No exporters specified in the configuration file, defaulting to csv.")
            # exporter_class: Type[Exporter] = CsvExporter
            # exporter = exporter_class()
            # exporter.export_report(report)
            return

        for exporter_config in exporters_config:
            if not exporter_config.module:
                self.logger.warning("Missing exporter class in configuration, skipping.")
                continue

            self.logger.info(f"Exporting report with {exporter_config.module}")
            module_name, class_name = exporter_config.module.rsplit(".", 1)
            module = importlib.import_module(module_name)
            exporter_class: Type[Exporter] = getattr(module, class_name)
            exporter = exporter_class(exporter_config.config)
            exporter.export_report(report)

    def run(self) -> None:
        """Executes the pipeline and returns the processed SurfReport."""

        # Import phase
        report = self._import()

        # Tagging phase
        report = self._tag(report)

        # False-positive mitigation phase
        report = self._fpm(report)

        # Filtering phase
        report = self._filter(report)

        # Sorting phase
        report = self._sort(report)

        # Export phase
        self._export(report)
