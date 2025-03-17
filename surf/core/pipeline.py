import logging
from typing import List, Dict, Type, Any, TypedDict
from surf.core.report import ReportPrediction, SurfReport, Warning
from surf.importers.base import Importer
from surf.taggers.base import Tagger
from surf.fpm.base import FPM
from surf.exporters.base import Exporter
from surf.importers.merge import merge_reports
from surf.fpm.merge import merge_fpm_scores


class Pipeline:
    """Orchestrates the SAST report processing pipeline."""

    def __init__(self, config: Dict[str, Any]):
        """Initializes the pipeline with the given configuration."""
        self.config = config
        self.logger = logging.getLogger(__name__)

    def run(self) -> SurfReport:
        """Executes the pipeline and returns the processed SurfReport."""

        # Import phase
        self.logging.info("Importing phase")
        importers_config = self.config.get("importers")
        if not importers_config:
            raise ValueError("No importers specified in the configuration file.")

        reports: List[SurfReport] = []
        for importer_config in importers_config:
            self.logger.info(f"├── Importing report with {importer_config['class']}")
            importer_class: Type[Importer] = importer_config["class"]
            importer = importer_class(**importer_config.get("config", {}))
            reports.append(importer.import_report())

        # Merge phase
        if len(reports) > 1:
            self.logger.info("├── Merging imported reports")
            merged_report = merge_reports(reports, self.config.get("merge", {}))

        # Tagging phase
        self.logging.info("Tagging phase")
        tagged_report = merged_report
        taggers_config = self.config.get("taggers")
        if not taggers_config or len(taggers_config) == 0:
            self.logging.warning("No taggers specified in the configuration file, skipping tagging phase.")
        else:
            for tagger_config in taggers_config:
                self.logger.info(f"├── Tagging report with {tagger_config['class']}")
                tagger_class: Type[Tagger] = tagger_config["class"]
                tagger = tagger_class(**tagger_config.get("config", {}))
                tagged_report = tagger.tag(tagged_report)

        # False-positive mitigation phase
        self.logging.info("False-positive mitigation phase")
        fpm_reports: List[ReportPrediction] = []
        for fpm_config in self.config.get("fpm", []):
            weight = fpm_config.get("config", {}).get("weight", 1.0)
            if weight > 0:
                self.logger.info(f"├── Predicting with {fpm_config['class']}")
                fpm_class: Type[FPM] = fpm_config["class"]
                fpm = fpm_class(**fpm_config.get("config", {}))

                fpm_reports.append(
                    {
                        "name": fpm_class.__name__,
                        "weight": weight,
                        "report": fpm.predict(tagged_report.model_copy(deep=True)),
                    }
                )
            else:
                self.logger.warning(f"├── Skipping {fpm_config['class']} because weight is  or negative")

        fpm_report = merge_fpm_scores(tagged_report, fpm_reports)

        # Export phase
        for exporter_config in self.config.get("exporters", []):
            exporter_class: Type[Exporter] = exporter_config["class"]
            exporter = exporter_class(**exporter_config.get("config", {}))
            exporter.export_report(fpm_report)

        return fpm_report
