from surf.core.config import load_config
from surf.core.pipeline_proxy import FakePipelineProxy
from surf.core.report import SurfReport, SurfWarning
from surf.modules.processors.sorters.severity import (
    SeveritySorter,
    SeveritySorterConfig,
)
from surf.utils.severity import Severity
from tests.utils_for_tests import create_temp_config

warning_args = {
    "title": "test",
    "file_path": "test.py",
    "line_number": 1,
    "description": "test",
    "scanner": "test",
}

warnings = [
    SurfWarning(**warning_args, severity=Severity.LOW),
    SurfWarning(**warning_args, severity=None),
    SurfWarning(**warning_args, severity=Severity.HIGH),
    SurfWarning(**warning_args, severity=Severity.MEDIUM),
]


def test_severity_sorter_config(tmp_path: str) -> None:
    """Tests that the model can be correctly imported on startup."""
    config_data = {
        "importer": {
            "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": "path/to/sonarqube.json"},
        },
        "sorter": {
            "module": "surf.modules.processors.sorters.severity.SeveritySorter",
            "config": {"order": "asc", "none_position": "last"},
        },
    }
    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)
    assert config.sorter is not None
    assert isinstance(config.sorter.config, SeveritySorterConfig)
    assert config.sorter.module == "surf.modules.processors.sorters.severity.SeveritySorter"
    assert config.sorter.config.order == "asc"
    assert config.sorter.config.none_position == "last"


def test_default() -> None:
    """Tests sorting warnings by default."""
    config = SeveritySorterConfig()
    sorter = SeveritySorter(pipeline=FakePipelineProxy(), config=config)

    report = SurfReport(title="test", warnings=warnings)
    report.warnings.sort(key=lambda warning: sorter.sort_key(warning))

    assert report.warnings[0].severity == Severity.HIGH
    assert report.warnings[1].severity == Severity.MEDIUM
    assert report.warnings[2].severity == Severity.LOW
    assert report.warnings[3].severity is None


def test_asc_last() -> None:
    """Tests sorting warnings by ascending severity with None in last position."""
    config = SeveritySorterConfig(order="asc", none_position="last")
    sorter = SeveritySorter(pipeline=FakePipelineProxy(), config=config)

    report = SurfReport(title="test", warnings=warnings)
    report.warnings.sort(key=lambda warning: sorter.sort_key(warning))

    assert report.warnings[0].severity == Severity.LOW
    assert report.warnings[1].severity == Severity.MEDIUM
    assert report.warnings[2].severity == Severity.HIGH
    assert report.warnings[3].severity is None


def test_asc_first() -> None:
    """Tests sorting warnings by ascending severity with None in first position."""
    config = SeveritySorterConfig(order="asc", none_position="first")
    sorter = SeveritySorter(pipeline=FakePipelineProxy(), config=config)

    report = SurfReport(title="test", warnings=warnings)
    report.warnings.sort(key=lambda warning: sorter.sort_key(warning))

    assert report.warnings[0].severity is None
    assert report.warnings[1].severity == Severity.LOW
    assert report.warnings[2].severity == Severity.MEDIUM
    assert report.warnings[3].severity == Severity.HIGH


def test_desc_last() -> None:
    """Tests sorting warnings by descending severity witn None in last position."""
    config = SeveritySorterConfig(order="desc", none_position="last")
    sorter = SeveritySorter(pipeline=FakePipelineProxy(), config=config)

    report = SurfReport(title="test", warnings=warnings)
    report.warnings.sort(key=lambda warning: sorter.sort_key(warning))

    assert report.warnings[0].severity == Severity.HIGH
    assert report.warnings[1].severity == Severity.MEDIUM
    assert report.warnings[2].severity == Severity.LOW
    assert report.warnings[3].severity is None


def test_desc_first() -> None:
    """Tests sorting warnings by severity with None in first position."""
    config = SeveritySorterConfig(order="desc", none_position="first")
    sorter = SeveritySorter(pipeline=FakePipelineProxy(), config=config)

    report = SurfReport(title="test", warnings=warnings)
    report.warnings.sort(key=lambda warning: sorter.sort_key(warning))

    assert report.warnings[0].severity is None
    assert report.warnings[1].severity == Severity.HIGH
    assert report.warnings[2].severity == Severity.MEDIUM
    assert report.warnings[3].severity == Severity.LOW
