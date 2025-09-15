import pytest

from surf.core.config import load_config
from surf.core.exceptions import EmptyReportError
from surf.core.pipeline_proxy import FakePipelineProxy
from surf.modules.importers.snyk_opensource_json import (
    SnykOpenSourceJsonImporter,
    SnykOpenSourceJsonImporterConfig,
)
from tests.utils_for_tests import create_temp_config


def test_snyk_opensource_json_importer_config(tmp_path: str) -> None:
    """Tests that the model can be correctly imported on startup."""
    config_data = {
        "importer": {
            "module": "surf.modules.importers.snyk_opensource_json.SnykOpenSourceJsonImporter",
            "config": {"files": ["path/to/snyk_opensource.json"]},
        },
    }
    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)
    assert isinstance(config.importer.config, SnykOpenSourceJsonImporterConfig)
    assert config.importer.module == "surf.modules.importers.snyk_opensource_json.SnykOpenSourceJsonImporter"
    assert config.importer.config.files == ["path/to/snyk_opensource.json"]


def test_single_project_import() -> None:
    config = SnykOpenSourceJsonImporterConfig(files=["tests/inputs/jmb_snyk.json"])
    importer = SnykOpenSourceJsonImporter(pipeline=FakePipelineProxy(), config=config)
    report = importer.import_report()
    assert len(report.warnings) == 2


def test_multiple_project_import() -> None:
    config = SnykOpenSourceJsonImporterConfig(files=["tests/inputs/jmb_snyk_multiple.json"])
    importer = SnykOpenSourceJsonImporter(pipeline=FakePipelineProxy(), config=config)
    report = importer.import_report()
    assert len(report.warnings) == 4


def test_license_vuln_import() -> None:
    config = SnykOpenSourceJsonImporterConfig(files=["tests/inputs/openmrs.json"])
    importer = SnykOpenSourceJsonImporter(pipeline=FakePipelineProxy(), config=config)
    report = importer.import_report()
    assert len(report.warnings) == 1


def test_empty_report() -> None:
    config = SnykOpenSourceJsonImporterConfig(files=["tests/inputs/empty_report.json"])
    importer = SnykOpenSourceJsonImporter(pipeline=FakePipelineProxy(), config=config)
    with pytest.raises(EmptyReportError, match="No warnings found in Snyk Open-Source JSON report: empty_report.json"):
        importer.import_report()


def test_no_vulnerabilities() -> None:
    config = SnykOpenSourceJsonImporterConfig(files=["tests/inputs/no_argument.json"])
    importer = SnykOpenSourceJsonImporter(pipeline=FakePipelineProxy(), config=config)
    with pytest.raises(
        EmptyReportError,
        match="No warnings found in Snyk Open-Source JSON report: no_argument.json",
    ):
        importer.import_report()


def test_empty_vulnerabilities() -> None:
    config = SnykOpenSourceJsonImporterConfig(files=["tests/inputs/empty_vulnerabilities.json"])
    importer = SnykOpenSourceJsonImporter(pipeline=FakePipelineProxy(), config=config)
    with pytest.raises(
        EmptyReportError, match="No warnings found in Snyk Open-Source JSON report: empty_vulnerabilities.json"
    ):
        importer.import_report()
