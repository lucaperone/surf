from surf.core.config import load_config
from surf.core.report import SurfReport, SurfWarning
from surf.fpm.random import RandomFpm, RandomFpmConfig
from tests.utils import create_temp_config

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
            "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": "path/to/sonarqube.json"},
        },
        "fpm": [
            {
                "module": "surf.fpm.random.RandomFpm",
                "config": {"seed": "Testingiscool"},
            }
        ],
    }
    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)
    assert config.fpm is not None
    assert len(config.fpm) == 1
    assert isinstance(config.fpm[0].config, RandomFpmConfig)
    assert config.fpm[0].module == "surf.fpm.random.RandomFpm"
    assert config.fpm[0].config.seed == "Testingiscool"


def test_predicting_fpm_score(tmp_path: str) -> None:
    """Tests that the model can predict a valid score."""

    fpm = RandomFpm(RandomFpmConfig(seed="Testingiscool"))
    assert fpm.predict(SurfWarning(**warning_args), SurfReport(title="Testing")) >= 0.0
    assert fpm.predict(SurfWarning(**warning_args), SurfReport(title="Testing")) <= 1.0
