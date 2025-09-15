import csv
import os

from surf.core.config import load_config
from surf.core.pipeline_proxy import FakePipelineProxy
from surf.modules.exporters.defectdojo_csv import (
    DefectDojoCsvExporter,
    DefectDojoCsvExporterConfig,
)
from surf.modules.importers.sonarqube_json import (
    SonarQubeJsonImporter,
    SonarQubeJsonImporterConfig,
)
from tests.utils_for_tests import create_temp_config


def test_defectdojo_csv_exporter_config(tmp_path: str) -> None:
    """Tests that the model can be correctly imported on startup."""
    config_data = {
        "importer": {
            "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": "path/to/sonarqube.json"},
        },
        "exporters": [
            {
                "module": "surf.modules.exporters.defectdojo_csv.DefectDojoCsvExporter",
                "config": {"output_file": "path/to/defectdojo.csv"},
            }
        ],
    }
    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)
    assert config.exporters is not None
    assert len(config.exporters) == 1
    assert isinstance(config.exporters[0].config, DefectDojoCsvExporterConfig)
    assert config.exporters[0].module == "surf.modules.exporters.defectdojo_csv.DefectDojoCsvExporter"
    assert config.exporters[0].config.output_file == "path/to/defectdojo.csv"


def test_export(tmp_path: str) -> None:
    pipeline = FakePipelineProxy()

    importer_config = SonarQubeJsonImporterConfig(file="tests/inputs/yavdb_sonarQube_os.json")
    importer = SonarQubeJsonImporter(pipeline=pipeline, config=importer_config)
    pipeline.report = importer.import_report()
    assert len(pipeline.report.warnings) == 2

    exporter_config = DefectDojoCsvExporterConfig(output_file=f"{tmp_path}/test_export.csv")
    exporter = DefectDojoCsvExporter(pipeline=pipeline, config=exporter_config)
    exporter.export_pipeline_report()
    assert os.path.exists(f"{tmp_path}/test_export.csv")
    with open(f"{tmp_path}/test_export.csv", "r", newline="", encoding="utf-8") as csvfile:
        reader = csv.DictReader(csvfile)
        rows = list(reader)
        assert reader.fieldnames == [
            "Date",
            "Title",
            "CweId",
            "epss_score",
            "epss_percentile",
            "Url",
            "Severity",
            "Description",
            "Mitigation",
            "Impact",
            "References",
            "Active",
            "Verified",
            "FalsePositive",
            "Duplicate",
        ]
        assert len(rows) == 2
