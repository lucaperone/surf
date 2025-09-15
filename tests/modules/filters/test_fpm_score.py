from surf.core.config import load_config
from surf.core.pipeline_proxy import FakePipelineProxy
from surf.core.report import SurfWarning
from surf.modules.processors.filters.fpm_score import (
    FpmScoreFilter,
    FpmScoreFilterConfig,
)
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
                "module": "surf.modules.processors.filters.fpm_score.FpmScoreFilter",
                "config": {"threshold": 0.5, "keep": "eq", "keep_none": False},
            }
        ],
    }
    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)
    assert config.filters is not None
    assert isinstance(config.filters[0].config, FpmScoreFilterConfig)
    assert config.filters[0].module == "surf.modules.processors.filters.fpm_score.FpmScoreFilter"
    assert config.filters[0].config.threshold == 0.5
    assert config.filters[0].config.keep == "eq"
    assert config.filters[0].config.keep_none is False


def test_keep_none() -> None:
    """Tests filtering warnings with keep_none set to True."""
    config = FpmScoreFilterConfig(threshold=0.5, keep_none=True)
    filter = FpmScoreFilter(pipeline=FakePipelineProxy(), config=config)

    warning = SurfWarning(**warning_args, fpm_score=None)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, fpm_score=0.75)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, fpm_score=0.25)
    assert filter.filter_warning(warning) is True


def test_keep_ge() -> None:
    """Tests filtering warnings with keep set to ge."""
    config = FpmScoreFilterConfig(threshold=0.5, keep="ge", keep_none=False)
    filter = FpmScoreFilter(pipeline=FakePipelineProxy(), config=config)

    warning = SurfWarning(**warning_args, fpm_score=None)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, fpm_score=0.0)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, fpm_score=0.25)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, fpm_score=0.5)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, fpm_score=0.75)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, fpm_score=1.0)
    assert filter.filter_warning(warning) is True


def test_keep_le() -> None:
    """Tests filtering warnings with keep set to le."""
    config = FpmScoreFilterConfig(threshold=0.5, keep="le", keep_none=False)
    filter = FpmScoreFilter(pipeline=FakePipelineProxy(), config=config)

    warning = SurfWarning(**warning_args, fpm_score=None)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, fpm_score=0.0)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, fpm_score=0.25)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, fpm_score=0.5)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, fpm_score=0.75)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, fpm_score=1.0)
    assert filter.filter_warning(warning) is False


def test_keep_gt() -> None:
    """Tests filtering warnings with keep set to gt."""
    config = FpmScoreFilterConfig(threshold=0.5, keep="gt", keep_none=False)
    filter = FpmScoreFilter(pipeline=FakePipelineProxy(), config=config)

    warning = SurfWarning(**warning_args, fpm_score=None)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, fpm_score=0.0)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, fpm_score=0.25)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, fpm_score=0.5)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, fpm_score=0.75)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, fpm_score=1.0)
    assert filter.filter_warning(warning) is True


def test_keep_lt() -> None:
    """Tests filtering warnings with keep set to lt."""
    config = FpmScoreFilterConfig(threshold=0.5, keep="lt", keep_none=False)
    filter = FpmScoreFilter(pipeline=FakePipelineProxy(), config=config)

    warning = SurfWarning(**warning_args, fpm_score=None)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, fpm_score=0.0)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, fpm_score=0.25)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, fpm_score=0.5)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, fpm_score=0.75)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, fpm_score=1.0)
    assert filter.filter_warning(warning) is False


def test_keep_eq() -> None:
    """Tests filtering warnings with keep set to eq."""
    config = FpmScoreFilterConfig(threshold=0.5, keep="eq", keep_none=False)
    filter = FpmScoreFilter(pipeline=FakePipelineProxy(), config=config)

    warning = SurfWarning(**warning_args, fpm_score=None)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, fpm_score=0.0)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, fpm_score=0.25)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, fpm_score=0.5)
    assert filter.filter_warning(warning) is True

    warning = SurfWarning(**warning_args, fpm_score=0.75)
    assert filter.filter_warning(warning) is False

    warning = SurfWarning(**warning_args, fpm_score=1.0)
    assert filter.filter_warning(warning) is False
