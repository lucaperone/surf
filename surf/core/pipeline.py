import logging
from typing import List

from surf.core.config import ConfigModel
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfReport
from surf.modules.accessors.base import Accessor
from surf.modules.exporters.base import Exporter
from surf.modules.fpm.base import FPM
from surf.modules.importers.base import Importer
from surf.modules.processors.base import Processor
from surf.modules.processors.filters.base import Filter
from surf.modules.processors.sorters.base import Sorter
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

    def _process(self, is_pre: bool) -> None:
        if is_pre:
            processors_config = self.config.pre_processors
            phase_name = "Pre-processing"
        else:
            processors_config = self.config.post_processors
            phase_name = "Post-processing"

        if not processors_config or len(processors_config) == 0:
            self.logger.warning(
                f"No processors specified in the configuration file, skipping {phase_name.lower()} phase."
            )
            return

        for processor_config in processors_config:
            self.logger.info(f"{phase_name} report with '{processor_config.module}'")
            processor: Processor = init_module(Processor, self.proxy, processor_config)
            for warning in self.report.warnings:
                processor.process_warning(warning)

            if isinstance(processor, Filter):
                warnings_to_remove = []
                for warning in self.report.warnings:
                    if warning.marked_for_deletion:
                        warnings_to_remove.append(warning)
                self.report.remove_warnings(warnings_to_remove)
            elif isinstance(processor, Sorter):
                self.report.warnings.sort(key=lambda warning: warning.sort_key)

    def _import(self) -> None:
        print()
        self.logger.info("==| Import phase |==")
        self.logger.info(f"Importing report with '{self.config.importer.module}'")
        importer: Importer = init_module(Importer, self.proxy, self.config.importer)
        self.report = importer.import_report()

    def _pre_process(self) -> None:
        print()
        self.logger.info("==| Pre-processing phase |==")
        self._process(is_pre=True)

    def _fpm(self) -> None:
        print()
        self.logger.info("==| False-positive mitigation phase |==")
        fpms_config = self.config.fpm
        if not fpms_config or len(fpms_config) == 0:
            self.logger.warning("No FPM modules specified in the configuration file, skipping FPM phase.")
            return

        fpm_modules: List[FPM] = []

        for fpm_config in fpms_config:
            weight = fpm_config.weight
            self.logger.info(f"Initializing FPM module '{fpm_config.name}' with weight {weight}")
            if weight is None or weight <= 0:
                self.logger.warning(f"Skipping '{fpm_config.name}' because weight is 0 or negative")
                continue

            fpm_modules.append(init_module(FPM, self.proxy, fpm_config))

        for warning in self.report.warnings:
            for fpm in fpm_modules:
                score = fpm.predict(warning)
                warning.score(fpm.name, fpm.weight, score)
            warning.compute_fpm_score()

    def _post_process(self) -> None:
        print()
        self.logger.info("==| Post-processing phase |==")
        self._process(is_pre=False)

    def _export(self) -> None:
        print()
        self.logger.info("==| Export phase |==")
        exporters_config = self.config.exporters
        if not exporters_config or len(exporters_config) == 0:
            self._default_export()
            return

        for exporter_config in exporters_config:
            self.logger.info(f"Exporting report with '{exporter_config.module}'")
            exporter: Exporter = init_module(Exporter, self.proxy, exporter_config)
            exporter.export_pipeline_report()

    def _default_export(self) -> None:
        from surf.modules.exporters.surf_json import (
            SurfJsonExporter,
            SurfJsonExporterConfig,
        )

        self.logger.warning("No exporters specified in the configuration file, defaulting to SurfJsonExporter.")
        self.logger.info("Exporting report with 'surf.modules.exporters.surf_json.SurfJsonExporter'")

        config = SurfJsonExporterConfig(output_file="surf_report.json")
        exporter = SurfJsonExporter(self.proxy, config)
        exporter.export_pipeline_report()

    def run(self) -> None:
        """Executes the pipeline and returns the processed SurfReport."""
        # Import phase
        self._import()
        # Pre-processing phase
        self._pre_process()
        # False-positive mitigation phase
        self._fpm()
        # Post-processing phase
        self._post_process()
        # Export phase
        self._export()
