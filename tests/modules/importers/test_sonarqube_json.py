import pytest

from surf.core.config import load_config
from surf.core.exceptions import EmptyReportError
from surf.core.pipeline_proxy import FakePipelineProxy
from surf.modules.importers.sonarqube_json import (
    SonarQubeJsonImporter,
    SonarQubeJsonImporterConfig,
)
from tests.utils_for_tests import create_temp_config


def test_sonarqube_json_importer_config(tmp_path: str) -> None:
    """Tests that the model can be correctly imported on startup."""
    config_data = {
        "importer": {
            "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": "path/to/sonarqube.json"},
        },
    }
    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)
    assert isinstance(config.importer.config, SonarQubeJsonImporterConfig)
    assert config.importer.module == "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter"
    assert config.importer.config.file == "path/to/sonarqube.json"


def test_import() -> None:
    config = SonarQubeJsonImporterConfig(file="tests/inputs/yavdb_sonarQube_os.json")
    importer = SonarQubeJsonImporter(pipeline=FakePipelineProxy(), config=config)
    report = importer.import_report()
    assert len(report.warnings) == 2


def test_empty_report() -> None:
    config = SonarQubeJsonImporterConfig(file="tests/inputs/empty_report.json")
    importer = SonarQubeJsonImporter(pipeline=FakePipelineProxy(), config=config)
    with pytest.raises(EmptyReportError, match="Report file 'empty_report.json' is empty or invalid JSON."):
        importer.import_report()


def test_no_issues() -> None:
    config = SonarQubeJsonImporterConfig(file="tests/inputs/no_argument.json")
    importer = SonarQubeJsonImporter(pipeline=FakePipelineProxy(), config=config)
    with pytest.raises(
        EmptyReportError, match="Invalid SonarQube report format: missing 'issues' key.  File: no_argument.json"
    ):
        importer.import_report()


def test_empty_issues() -> None:
    config = SonarQubeJsonImporterConfig(file="tests/inputs/empty_issues.json")
    importer = SonarQubeJsonImporter(pipeline=FakePipelineProxy(), config=config)
    with pytest.raises(EmptyReportError, match="No warnings found in SonarQube report: empty_issues.json"):
        importer.import_report()
