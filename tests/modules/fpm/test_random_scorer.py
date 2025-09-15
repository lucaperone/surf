from surf.core.config import load_config
from surf.core.pipeline_proxy import FakePipelineProxy
from surf.core.report import SurfWarning
from surf.modules.fpm.random_scorer import RandomScorerFpm, RandomScorerFpmConfig
from tests.utils_for_tests import create_temp_config

warning_args = {
    "title": "test",
    "file_path": "test.py",
    "line_number": 1,
    "description": "test",
    "scanner": "test",
}


def test_random_fpm_config(tmp_path: str) -> None:
    """Tests that the model can be correctly imported on startup."""
    config_data = {
        "importer": {
            "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": "path/to/sonarqube.json"},
        },
        "fpm": [
            {
                "module": "surf.modules.fpm.random_scorer.RandomScorerFpm",
                "config": {"seed": "Testingiscool"},
            }
        ],
    }
    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)
    assert config.fpm is not None
    assert len(config.fpm) == 1
    assert isinstance(config.fpm[0].config, RandomScorerFpmConfig)
    assert config.fpm[0].module == "surf.modules.fpm.random_scorer.RandomScorerFpm"
    assert config.fpm[0].config.seed == "Testingiscool"


def test_predicting_fpm_score() -> None:
    """Tests that the model can predict a valid score."""

    fpm = RandomScorerFpm(
        pipeline=FakePipelineProxy(),
        config=RandomScorerFpmConfig(seed="Testingiscool"),
        name="RandomScorerFpm",
        weight=1.0,
    )
    score = fpm.predict(SurfWarning(**warning_args))
    assert score is not None
    assert score >= 0.0
    assert score <= 1.0
