from surf.core.config import load_config
from surf.core.pipeline_proxy import FakePipelineProxy
from surf.core.report import SurfWarning
from surf.modules.processors.filters.severity import (
    SeverityFilter,
    SeverityFilterConfig,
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


def test_severity_filter_config(tmp_path: str) -> None:
    """Tests that the model can be correctly imported on startup."""
    config_data = {
        "importer": {
            "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": "path/to/sonarqube.json"},
        },
        "filters": [
            {
                "module": "surf.modules.processors.filters.severity.SeverityFilter",
                "config": {"threshold": Severity.HIGH.value, "keep": "ge", "keep_none": False},
            }
        ],
    }
    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)
    assert config.filters is not None
    assert isinstance(config.filters[0].config, SeverityFilterConfig)
    assert config.filters[0].module == "surf.modules.processors.filters.severity.SeverityFilter"
    assert config.filters[0].config.threshold == Severity.HIGH
    assert config.filters[0].config.keep == "ge"
    assert config.filters[0].config.keep_none is False


def test_keep_none() -> None:
    """Tests filtering warnings with keep_none set to True."""
    config = SeverityFilterConfig(threshold=Severity.HIGH, keep="ge", keep_none=True)
    filter = SeverityFilter(pipeline=FakePipelineProxy(), config=config)

    warning = SurfWarning(**warning_args, severity=None)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, severity=Severity.LOW)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, severity=Severity.HIGH)
    assert filter.filter_warning(warning) is True


def test_keep_matches() -> None:
    """Tests filtering warnings with keep set to matches."""
    config = SeverityFilterConfig(keep="matches", keep_none=False, match=[Severity.LOW, Severity.HIGH])
    filter = SeverityFilter(pipeline=FakePipelineProxy(), config=config)

    warning = SurfWarning(**warning_args, severity=None)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, severity=Severity.LOW)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, severity=Severity.HIGH)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, severity=Severity.CRITICAL)
    assert filter.filter_warning(warning) is False

    config = SeverityFilterConfig(keep="matches", keep_none=True, match=[])
    filter = SeverityFilter(pipeline=FakePipelineProxy(), config=config)

    warning = SurfWarning(**warning_args, severity=None)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, severity=Severity.LOW)
    assert filter.filter_warning(warning) is False


def test_keep_ge() -> None:
    """Tests filtering warnings with keep set to ge."""
    config = SeverityFilterConfig(threshold=Severity.MEDIUM, keep="ge", keep_none=False)
    filter = SeverityFilter(pipeline=FakePipelineProxy(), config=config)

    warning = SurfWarning(**warning_args, severity=None)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, severity=Severity.INFO)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, severity=Severity.LOW)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, severity=Severity.MEDIUM)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, severity=Severity.HIGH)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, severity=Severity.CRITICAL)
    assert filter.filter_warning(warning) is True


def test_keep_le() -> None:
    """Tests filtering warnings with keep set to le."""
    config = SeverityFilterConfig(threshold=Severity.MEDIUM, keep="le", keep_none=False)
    filter = SeverityFilter(pipeline=FakePipelineProxy(), config=config)

    warning = SurfWarning(**warning_args, severity=None)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, severity=Severity.INFO)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, severity=Severity.LOW)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, severity=Severity.MEDIUM)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, severity=Severity.HIGH)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, severity=Severity.CRITICAL)
    assert filter.filter_warning(warning) is False


def test_keep_gt() -> None:
    """Tests filtering warnings with keep set to gt."""
    config = SeverityFilterConfig(threshold=Severity.MEDIUM, keep="gt", keep_none=False)
    filter = SeverityFilter(pipeline=FakePipelineProxy(), config=config)

    warning = SurfWarning(**warning_args, severity=None)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, severity=Severity.INFO)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, severity=Severity.LOW)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, severity=Severity.MEDIUM)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, severity=Severity.HIGH)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, severity=Severity.CRITICAL)
    assert filter.filter_warning(warning) is True


def test_keep_lt() -> None:
    """Tests filtering warnings with keep set to lt."""
    config = SeverityFilterConfig(threshold=Severity.MEDIUM, keep="lt", keep_none=False)
    filter = SeverityFilter(pipeline=FakePipelineProxy(), config=config)

    warning = SurfWarning(**warning_args, severity=None)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, severity=Severity.INFO)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, severity=Severity.LOW)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, severity=Severity.MEDIUM)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, severity=Severity.HIGH)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, severity=Severity.CRITICAL)
    assert filter.filter_warning(warning) is False


def test_keep_eq() -> None:
    """Tests filtering warnings with keep set to eq."""
    config = SeverityFilterConfig(threshold=Severity.MEDIUM, keep="eq", keep_none=False)
    filter = SeverityFilter(pipeline=FakePipelineProxy(), config=config)

    warning = SurfWarning(**warning_args, severity=None)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, severity=Severity.INFO)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, severity=Severity.LOW)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, severity=Severity.MEDIUM)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, severity=Severity.HIGH)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, severity=Severity.CRITICAL)
