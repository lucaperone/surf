import json
import logging
import os
from typing import Any, cast

from pytest import LogCaptureFixture
from pytest_mock import MockerFixture

from surf.core.config import ConfigModel, load_config
from surf.core.pipeline import Pipeline
from surf.core.pipeline_proxy import FakePipelineProxy, PipelineProxy
from surf.modules.exporters.surf_json import SurfJsonExporterConfig
from surf.utils.severity import Severity
from tests.utils_for_tests import create_temp_config

logger = logging.getLogger(__name__)


def test_empty_pipeline(tmp_path: str, caplog: LogCaptureFixture, mocker: MockerFixture) -> None:
    """Test running the pipeline with a default values configuration."""
    config_data = {
        "importer": {
            "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": "tests/inputs/yavdb_sonarQube_os.json"},
        },
    }
    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)
    pipeline = Pipeline(config)

    caplog.set_level(logging.WARNING)

    def mock_init(self: SurfJsonExporterConfig, *args: Any, **kwargs: Any) -> None:
        original_init(self, *args, **kwargs)
        self.model_config["frozen"] = False
        self.output_file = f"{tmp_path}/surf_report.json"
        self.model_config["frozen"] = True

    original_init = SurfJsonExporterConfig.__init__
    mocker.patch.object(SurfJsonExporterConfig, "__init__", mock_init)

    pipeline.run()
    assert "No taggers specified in the configuration file, skipping tagging phase." in caplog.text
    assert "No FPM modules specified in the configuration file, skipping FPM phase." in caplog.text
    assert "No filters specified in the configuration file, skipping filtering phase." in caplog.text
    assert "No sorters specified in the configuration file, skipping sorting phase." in caplog.text
    assert "No exporters specified in the configuration file, defaulting to SurfJsonExporter." in caplog.text

    assert os.path.exists(f"{tmp_path}/surf_report.json")
    with open(f"{tmp_path}/surf_report.json", "r") as f:
        exported_report = json.loads(f.read())
        assert exported_report.get("title").startswith("sonarqube_json-")
        assert exported_report.get("warnings") is not None
        assert len(exported_report["warnings"]) == 2


def test_full_pipeline(tmp_path: str, caplog: LogCaptureFixture) -> None:
    """Test running the pipeline with a full configuration."""
    config_data = {
        "accessor": {
            "module": "surf.modules.accessors.file_system.FileSystemAccessor",
            "config": {},
            "target_app_path": "tests/inputs",
        },
        "importer": {
            "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": "tests/inputs/yavdb_sonarQube_os.json"},
        },
        "taggers": [
            {
                "module": "surf.modules.processors.taggers.filetype.FileTypeTagger",
            }
        ],
        "fpm": [
            {
                "module": "surf.modules.fpm.random_scorer.RandomScorerFpm",
                "weight": 10.0,
                "config": {"seed": "Testingiscool"},
            }
        ],
        "filters": [
            {
                "module": "surf.modules.processors.filters.severity.SeverityFilter",
                "config": {"threshold": Severity.HIGH.value, "keep": "ge", "keep_none": False},
            },
            {
                "module": "surf.modules.processors.filters.tags.TagsFilter",
                "config": {
                    "category": "category",
                    "tags": ["tag1", "tag2"],
                    "action": "delete",
                    "match": "any",
                    "case_sensitive": False,
                },
            },
        ],
        "sorter": {
            "module": "surf.modules.processors.sorters.severity.SeveritySorter",
            "config": {"order": "asc", "none_position": "last"},
        },
        "exporters": [
            {
                "module": "surf.modules.exporters.surf_json.SurfJsonExporter",
                "config": {"output_file": f"{tmp_path}/surf_report.json"},
            },
            {
                "module": "surf.modules.exporters.defectdojo_csv.DefectDojoCsvExporter",
                "config": {"output_file": f"{tmp_path}/defectdojo_report.csv"},
            },
        ],
    }

    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)

    caplog.set_level(logging.INFO)

    pipeline = Pipeline(config)
    assert "Initializing accessor 'surf.modules.accessors.file_system.FileSystemAccessor'" in caplog.text

    pipeline.run()
    assert "Importing report with 'surf.modules.importers.sonarqube_json.SonarQubeJsonImporter'" in caplog.text
    assert "Tagging report with 'surf.modules.processors.taggers.filetype.FileTypeTagger'" in caplog.text
    assert "Initializing FPM module 'surf.modules.fpm.random_scorer.RandomScorerFpm' with weight 10.0" in caplog.text
    assert "Filtering report with 'surf.modules.processors.filters.severity.SeverityFilter'" in caplog.text
    assert "Filtering report with 'surf.modules.processors.filters.tags.TagsFilter'" in caplog.text
    assert "Sorting report with 'surf.modules.processors.sorters.severity.SeveritySorter'" in caplog.text
    assert "Exporting report with 'surf.modules.exporters.surf_json.SurfJsonExporter'" in caplog.text
    assert "Exporting report with 'surf.modules.exporters.defectdojo_csv.DefectDojoCsvExporter'" in caplog.text

    assert os.path.exists(f"{tmp_path}/surf_report.json")
    assert os.path.exists(f"{tmp_path}/defectdojo_report.csv")


def test_tags_categories_collision(tmp_path: str, caplog: LogCaptureFixture, mocker: MockerFixture) -> None:
    """Test category collision handling in the tagger."""
    config_data = {
        "importer": {
            "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": "tests/inputs/yavdb_sonarQube_os.json"},
        },
        "taggers": [
            {
                "module": "surf.modules.processors.taggers.filetype.FileTypeTagger",
            },
            {
                "module": "surf.modules.processors.taggers.filetype.FileTypeTagger",
            },
        ],
    }

    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)
    pipeline = Pipeline(config)

    caplog.set_level(logging.WARNING)

    def mock_export(self: Pipeline) -> None:
        pass

    mocker.patch("surf.core.pipeline.Pipeline._export", mock_export)

    pipeline.run()

    assert "Tag category 'filetype' already exists in warning" in caplog.text


def test_fpm_name_collision(tmp_path: str, caplog: LogCaptureFixture, mocker: MockerFixture) -> None:
    """Test name collision handling in the FPM."""
    config_data = {
        "importer": {
            "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": "tests/inputs/yavdb_sonarQube_os.json"},
        },
        "fpm": [
            {
                "module": "surf.modules.fpm.random_scorer.RandomScorerFpm",
                "config": {"seed": "Testingiscool"},
            },
            {
                "module": "surf.modules.fpm.random_scorer.RandomScorerFpm",
                "config": {"seed": "Testingiscool"},
            },
        ],
    }

    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)
    pipeline = Pipeline(config)

    caplog.set_level(logging.WARNING)

    def mock_export(self: Pipeline) -> None:
        pass

    mocker.patch("surf.core.pipeline.Pipeline._export", mock_export)

    pipeline.run()

    assert (
        "already has an FPM score for module name 'surf.modules.fpm.random_scorer.RandomScorerFpm', overwriting."
        in caplog.text
    )


def test_fpm_zero_weight(tmp_path: str, caplog: LogCaptureFixture, mocker: MockerFixture) -> None:
    """Test zero weight handling in the FPM."""
    config_data = {
        "importer": {
            "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": "tests/inputs/yavdb_sonarQube_os.json"},
        },
        "fpm": [
            {
                "module": "surf.modules.fpm.random_scorer.RandomScorerFpm",
                "config": {"seed": "Testingiscool"},
                "weight": 0.0,
            },
        ],
    }

    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)
    pipeline = Pipeline(config)

    caplog.set_level(logging.WARNING)

    def mock_export(self: Pipeline) -> None:
        pass

    mocker.patch("surf.core.pipeline.Pipeline._export", mock_export)

    pipeline.run()

    assert "Skipping 'surf.modules.fpm.random_scorer.RandomScorerFpm' because weight is 0 or negative" in caplog.text


def test_pipeline_proxy(tmp_path: str) -> None:
    """Test the PipelineProxy class."""
    config_data = {
        "importer": {
            "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": "tests/inputs/yavdb_sonarQube_os.json"},
        },
    }
    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)
    pipeline = Pipeline(config)
    proxy = PipelineProxy(pipeline)

    assert proxy.config == pipeline.config
    assert proxy.report == pipeline.report
    assert proxy.accessor == pipeline.accessor


def test_fake_pipeline_proxy() -> None:
    """Test the FakePipelineProxy class."""
    proxy = FakePipelineProxy()

    assert proxy.config == cast("ConfigModel", {})
    assert proxy.report.title == "Fake Report"
    assert proxy.report.warnings == []
    assert proxy.accessor is None

    proxy.config = {"key": "value"}  # type: ignore
    proxy.accessor = "fake_accessor"  # type: ignore
    assert proxy.config == {"key": "value"}  # type: ignore
    assert proxy.accessor == "fake_accessor"
