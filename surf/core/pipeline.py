from typing import List, Dict, Type, Any
from surf.core.report import SurfReport, Warning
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

    def run(self) -> SurfReport:
        """Executes the pipeline and returns the processed SurfReport."""

        # Import phase
        reports: List[SurfReport] = []
        for importer_config in self.config.get("importers", []):
            importer_class: Type[Importer] = importer_config["class"]
            importer = importer_class(**importer_config.get("config", {}))
            reports.append(importer.import_report())

        # Merge phase
        merged_report = merge_reports(reports, self.config.get("merge", {}))

        # Tagging phase
        tagged_report = merged_report
        for tagger_config in self.config.get("taggers", []):
            tagger_class: Type[Tagger] = tagger_config["class"]
            tagger = tagger_class(**tagger_config.get("config", {}))
            tagged_report = tagger.tag(tagged_report)

        # False-positive mitigation phase
        fpm_reports: List[SurfReport] = []
        fpm_weights: List[float] = []
        for fpm_config in self.config.get("fpm", []):
            weight = fpm_config.get("config", {}).get("weight", 1.0)
            if weight > 0:
                fpm_class: Type[FPM] = fpm_config["class"]
                fpm = fpm_class(**fpm_config.get("config", {}))
                fpm_reports.append(
                    fpm.predict(tagged_report.model_copy(deep=True))
                )  # Pass a copy to prevent modules from modifying the original report.
                fpm_weights.append(weight)  # Use the validated weight

        fpm_report = merge_fpm_scores(fpm_reports, fpm_weights)

        # Export phase
        for exporter_config in self.config.get("exporters", []):
            exporter_class: Type[Exporter] = exporter_config["class"]
            exporter = exporter_class(**exporter_config.get("config", {}))
            exporter.export_report(fpm_report)

        return fpm_report
