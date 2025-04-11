import json
import os

from surf.core.config import load_config
from surf.core.pipeline_proxy import FakePipelineProxy
from surf.exporters.surf_json import (
    SurfJsonExporter,
    SurfJsonExporterConfig,
)
from surf.importers.sonarqube_json import (
    SonarQubeJsonImporter,
    SonarQubeJsonImporterConfig,
)
from tests.utils import create_temp_config


def test_surf_json_exporter_config(tmp_path: str) -> None:
    """Tests that the model can be correctly imported on startup."""
    config_data = {
        "importer": {
            "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": "path/to/sonarqube.json"},
        },
        "exporters": [
            {
                "module": "surf.exporters.surf_json.SurfJsonExporter",
                "config": {"output_file": "path/to/surf.json", "type": "SurfReport"},
            }
        ],
    }
    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)
    assert config.exporters is not None
    assert len(config.exporters) == 1
    assert isinstance(config.exporters[0].config, SurfJsonExporterConfig)
    assert config.exporters[0].module == "surf.exporters.surf_json.SurfJsonExporter"
    assert config.exporters[0].config.output_file == "path/to/surf.json"


def test_export(tmp_path: str) -> None:
    pipeline = FakePipelineProxy()

    importer_config = SonarQubeJsonImporterConfig(file="tests/inputs/yavdb_sonarQube_os.json")
    importer = SonarQubeJsonImporter(pipeline=pipeline, config=importer_config)
    pipeline.report = importer.import_report()
    assert len(pipeline.report.warnings) == 2

    exporter_config = SurfJsonExporterConfig(output_file=f"{tmp_path}/test_export.json")
    exporter = SurfJsonExporter(pipeline=pipeline, config=exporter_config)
    exporter.export_report()
    assert os.path.exists(f"{tmp_path}/test_export.json")
    with open(f"{tmp_path}/test_export.json", "r") as f:
        exported_report = json.loads(f.read())
        assert exported_report.get("title").startswith("sonarqube_json-")
        assert exported_report.get("warnings") is not None
        assert len(exported_report["warnings"]) == 2
