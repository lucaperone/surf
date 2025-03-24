from surf.core.config import load_config
from surf.core.report import SurfReport, SurfWarning
from surf.filters.fpm_score import FpmScoreFilter, FpmScoreFilterConfig
from tests.utils import create_temp_config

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
            "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": "path/to/sonarqube.json"},
        },
        "filters": [
            {
                "module": "surf.filters.fpm_score.FpmScoreFilter",
                "config": {"threshold": 0.5, "keep": "below", "keep_none": False},
            }
        ],
    }
    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)
    assert config.filters is not None
    assert isinstance(config.filters[0].config, FpmScoreFilterConfig)
    assert config.filters[0].module == "surf.filters.fpm_score.FpmScoreFilter"
    assert config.filters[0].config.threshold == 0.5
    assert config.filters[0].config.keep == "below"
    assert config.filters[0].config.keep_none is False


def test_keep_none() -> None:
    """Tests filtering warnings with keep_none set to True."""
    config = FpmScoreFilterConfig(threshold=0.5, keep_none=True)
    filter = FpmScoreFilter(config=config)

    warning = SurfWarning(**warning_args, fpm_score=None)
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, fpm_score=0.75)
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, fpm_score=0.25)
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True


def test_keep_above() -> None:
    """Tests filtering warnings with keep set to above."""
    config = FpmScoreFilterConfig(threshold=0.5, keep="above", keep_none=False)
    filter = FpmScoreFilter(config=config)

    warning = SurfWarning(**warning_args, fpm_score=None)
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, fpm_score=0.0)
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, fpm_score=0.25)
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, fpm_score=0.5)
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, fpm_score=0.75)
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, fpm_score=1.0)
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True


def test_keep_below() -> None:
    """Tests filtering warnings with keep set to above."""
    config = FpmScoreFilterConfig(threshold=0.5, keep="below", keep_none=False)
    filter = FpmScoreFilter(config=config)

    warning = SurfWarning(**warning_args, fpm_score=None)
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, fpm_score=0.0)
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, fpm_score=0.25)
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, fpm_score=0.5)
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is True

    warning = SurfWarning(**warning_args, fpm_score=0.75)
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False

    warning = SurfWarning(**warning_args, fpm_score=1.0)
    assert filter.filter_warning(warning, SurfReport(title="test", warnings=[warning])) is False
