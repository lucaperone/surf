import importlib
import logging
import os
from typing import Any
from unittest.mock import MagicMock

import pytest
import yaml
from pydantic import ValidationError
from pytest import LogCaptureFixture
from pytest_mock import MockerFixture

from surf.core.config import ConfigModel, load_config
from surf.core.exceptions import ConfigError
from surf.core.module import SurfModule
from surf.modules.importers.sonarqube_json import SonarQubeJsonImporterConfig
from surf.utils.typing import FpmConfig, ProprietaryConfig
from tests.utils_for_tests import create_temp_config


class TestValidConfig:
    def test_default_values(self, tmp_path: str) -> None:
        """Test loading a configuration with default values."""
        config_data = {
            "importer": {
                "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
                "config": {"file": "path/to/sonarqube.json"},
            },
        }
        config_file = create_temp_config(config_data, tmp_path)
        config = load_config(config_file)

        assert config.taggers == []
        assert config.fpm == []
        assert config.filters == []
        assert config.sorter is None
        assert config.exporters == []

    def test_valid_config(self, tmp_path: str) -> None:
        """Test loading a valid configuration."""
        valid_config = {
            "importer": {
                "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
                "config": {"file": "path/to/sonarqube.json"},
            },
            "fpm": [
                {
                    "module": "surf.modules.fpm.snyk_trace.SnykTraceFpm",
                    "config": {
                        "extractor": {
                            "module": (
                                "surf.modules.fpm.method_ids.extractors.description_local.DescriptionLocalExtractor"
                            ),
                            "config": {"local_model_path": "path/to/model"},
                        },
                    },
                }
            ],
            "exporters": [
                {
                    "module": "surf.modules.exporters.sonarqube_json.SonarQubeJsonExporter",
                    "config": {"output_file": "output.json"},
                }
            ],
        }
        config_file = create_temp_config(valid_config, tmp_path)
        config = load_config(config_file)
        assert isinstance(config, ConfigModel)


class TestInvalidConfig:
    def test_empty_config(self, tmp_path: str) -> None:
        """Test loading an empty configuration file."""
        empty_config: dict[str, Any] = {}
        config_file = create_temp_config(empty_config, tmp_path)
        with pytest.raises(ConfigError) as exc_info:
            load_config(config_file)
        assert str(exc_info.value) == f"ConfigError: Configuration file {config_file} is empty."

    def test_nonexistent_config(self) -> None:
        """Test loading a non-existent configuration file."""
        with pytest.raises(FileNotFoundError):
            load_config("nonexistent_config.yaml")

    def test_no_importer(self, tmp_path: str) -> None:
        """Test loading an invalid configuration without any importer."""
        no_importer = {
            "exporters": [
                {
                    "module": "surf.modules.exporters.sonarqube_json.SonarQubeJsonExporter",
                    "config": {"output_file": "output.json"},
                }
            ],
        }

        with pytest.raises(ConfigError, match=r"importer\n\s*Field required"):
            config_file = create_temp_config(no_importer, tmp_path)
            load_config(config_file)

    def test_two_importers(self, tmp_path: str) -> None:
        """Test loading an invalid configuration with two importers."""
        no_importer = {
            "importer": [
                {
                    "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
                    "config": {"file": "path/to/sonarqube1.json"},
                },
                {
                    "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
                    "config": {"file": "path/to/sonarqube2.json"},
                },
            ],
            "exporters": [
                {
                    "module": "surf.modules.exporters.sonarqube_json.SonarQubeJsonExporter",
                    "config": {"output_file": "output.json"},
                }
            ],
        }

        with pytest.raises(
            ConfigError, match=r"importer\n\s*Input should be a valid dictionary or instance of RawBaseConfig"
        ):
            config_file = create_temp_config(no_importer, tmp_path)
            load_config(config_file)

    def test_empty_importer(self, tmp_path: str) -> None:
        """Test loading an invalid configuration with a missing required field."""
        no_importer = {
            "importer": {},
            "exporters": [
                {
                    "module": "surf.modules.exporters.sonarqube_json.SonarQubeJsonExporter",
                    "config": {"output_file": "output.json"},
                }
            ],
        }

        with pytest.raises(ConfigError, match=r"importer.module\n\s*Field required"):
            config_file = create_temp_config(no_importer, tmp_path)
            load_config(config_file)

    def test_invalid_proprietary_config(self, tmp_path: str) -> None:
        """Test loading an invalid configuration with a missing required field."""
        invalid_config = {
            "importer": {"module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter", "config": {}},
        }
        config_file = create_temp_config(invalid_config, tmp_path)
        with pytest.raises(ConfigError, match=r"file\n\s*Field required"):
            load_config(config_file)

    def test_invalid_fpm_weight(self, tmp_path: str) -> None:
        invalid_config = {
            "importer": {
                "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
                "config": {"file": "path/to/sonarqube.json"},
            },
            "fpm": [
                {
                    "module": "surf.modules.fpm.random_scorer.RandomScorerFpm",
                    "config": {"seed": "Testingiscool"},
                    "weight": -1.0,
                }
            ],
        }
        config_file = create_temp_config(invalid_config, tmp_path)
        with pytest.raises(
            (ValidationError, ConfigError), match=r"weight\n\s*Input should be greater than or equal to 0"
        ):
            load_config(config_file)

        with pytest.raises(
            (ValidationError, ConfigError), match=r"weight\n\s*Input should be greater than or equal to 0"
        ):
            FpmConfig(module="surf.modules.fpm.random_scorer.RandomScorerFpm", weight=-1.0, config=ProprietaryConfig())

    def test_load_config_yaml_error(self, tmp_path: str) -> None:
        """Test load_config YAML error."""
        config_file = os.path.join(tmp_path, "config.yaml")
        with open(config_file, "w") as f:
            f.write("invalid: yaml: syntax")

        with pytest.raises(yaml.YAMLError):
            load_config(str(config_file))

    def test_invalid_target_app_path(self, tmp_path: str, mocker: MockerFixture) -> None:
        """Test loading a configuration with an invalid target_app_path."""
        invalid_config = {
            "importer": {
                "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
                "config": {"file": "path/to/sonarqube.json"},
            },
            "accessor": {
                "module": "surf.modules.accessors.file_system.FileSystemAccessor",
                "config": {},
                "target_app_path": 123,
            },
        }

        config_file = create_temp_config(invalid_config, tmp_path)
        with pytest.raises(ConfigError, match="Invalid path type provided: <class 'int'>. Expected string."):
            load_config(config_file)

        invalid_config = {
            "importer": {
                "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
                "config": {"file": "path/to/sonarqube.json"},
            },
            "accessor": {
                "module": "surf.modules.accessors.file_system.FileSystemAccessor",
                "config": {},
                "target_app_path": "...",
            },
        }

        def mock_resolve() -> str:
            raise Exception

        mocker.patch("pathlib.Path.resolve", mock_resolve)

        config_file = create_temp_config(invalid_config, tmp_path)
        with pytest.raises(ConfigError, match="Invalid path provided: ..."):
            load_config(config_file)


class TestModuleLoading:
    class NotModule:
        pass

    class MissingGetConfig(SurfModule):
        pass

    class NoConfigModel(SurfModule):
        @staticmethod
        def get_proprietary_config() -> Any:
            return None

    class NotConfigModel:
        pass

    class ConfigModelNotSubclass(SurfModule):
        @staticmethod
        def get_proprietary_config() -> Any:
            return TestModuleLoading.NotConfigModel

    class UnionNestedConfigModel(ProprietaryConfig):
        unionmodule: str | dict[str, Any]
        extractor: Any
        nonemodule: Any

    class UnionNestedModule(SurfModule):
        @staticmethod
        def get_proprietary_config() -> Any:
            return TestModuleLoading.UnionNestedConfigModel

    def test_invalid_module_path(self, tmp_path: str) -> None:
        """Test loading a configuration with an invalid module path."""
        config_data = {
            "importer": {"module": "surf.invalid.module.InvalidModule"},
        }
        config_file = create_temp_config(config_data, tmp_path)
        with pytest.raises(
            ConfigError,
            match="ConfigError: Error loading SurfModule class 'surf.invalid.module.InvalidModule'. "
            "Ensure it is correctly defined and imported.",
        ):
            load_config(config_file)

    def test_module_not_subclass_module(self, tmp_path: str, mocker: MockerFixture) -> None:
        """Test loading a configuration with a module that is not a subclass of SurfModule."""
        config_data = {
            "importer": {
                "module": "tests.test_config.TestModuleLoading.NotModule",
                "config": {"file": "path/to/sonarqube.json"},
            },
        }
        config_file = create_temp_config(config_data, tmp_path)

        def mock_import_module(module_path: str) -> Any:
            if module_path == "tests.test_config.TestModuleLoading":
                mock_module = MagicMock()
                mock_module.NotModule = TestModuleLoading.NotModule
                return mock_module
            else:
                return importlib.__import__(module_path)

        mocker.patch("importlib.import_module", side_effect=mock_import_module)

        with pytest.raises(
            ConfigError,
            match=("SurfModule class 'tests.test_config.TestModuleLoading.NotModule' is not a subclass of SurfModule."),
        ):
            load_config(config_file)

    def test_module_missing_get_proprietary_config(self, tmp_path: str, mocker: MockerFixture) -> None:
        """Test loading a configuration with a module that is missing get_proprietary_config."""
        config_data = {
            "importer": {
                "module": "tests.test_config.TestModuleLoading.MissingGetConfig",
                "config": {"file": "path/to/sonarqube.json"},
            },
        }

        config_file = create_temp_config(config_data, tmp_path)

        def mock_import_module(module_path: str) -> Any:
            if module_path == "tests.test_config.TestModuleLoading":
                mock_module = MagicMock()
                mock_module.MissingGetConfig = TestModuleLoading.MissingGetConfig
                return mock_module
            else:
                return importlib.__import__(module_path)

        mocker.patch("importlib.import_module", side_effect=mock_import_module)

        with pytest.raises(
            ConfigError,
            match=(
                "SurfModule class 'tests.test_config.TestModuleLoading.MissingGetConfig' does not define the"
                " 'get_proprietary_config' method."
            ),
        ):
            load_config(config_file)

    def test_module_invalid_config_model(self, tmp_path: str, mocker: MockerFixture) -> None:
        """Test loading a configuration with a module that has an invalid config model."""
        config_data = {
            "importer": {
                "module": "tests.test_config.TestModuleLoading.NoConfigModel",
                "config": {"file": "path/to/sonarqube.json"},
            },
        }

        config_file = create_temp_config(config_data, tmp_path)

        def mock_import_module(module_path: str) -> Any:
            if module_path == "tests.test_config.TestModuleLoading":
                mock_module = MagicMock()
                mock_module.NoConfigModel = TestModuleLoading.NoConfigModel
                return mock_module
            else:
                return importlib.__import__(module_path)

        mocker.patch("importlib.import_module", side_effect=mock_import_module)

        with pytest.raises(
            ConfigError,
            match=(
                "SurfModule class 'tests.test_config.TestModuleLoading.NoConfigModel' does not have a config" " model."
            ),
        ):
            load_config(config_file)

    def test_module_config_not_subclass(self, tmp_path: str, mocker: MockerFixture) -> None:
        """Test loading a configuration with a module config that is not a subclass of ProprietaryConfig."""
        config_data = {
            "importer": {
                "module": "tests.test_config.TestModuleLoading.ConfigModelNotSubclass",
                "config": {"file": "path/to/sonarqube.json"},
            },
        }
        config_file = create_temp_config(config_data, tmp_path)

        def mock_import_module(module_path: str) -> Any:
            if module_path == "tests.test_config.TestModuleLoading":
                mock_module = MagicMock()
                mock_module.ConfigModelNotSubclass = TestModuleLoading.ConfigModelNotSubclass
                return mock_module
            else:
                return importlib.__import__(module_path)

        mocker.patch("importlib.import_module", side_effect=mock_import_module)

        with pytest.raises(
            ConfigError,
            match=(
                "Proprietary config model for 'tests.test_config.TestModuleLoading.ConfigModelNotSubclass'"
                " is not a subclass of ProprietaryConfig."
            ),
        ):
            load_config(config_file)

    def test_frozen_module_config(self, tmp_path: str) -> None:
        """Test that the config is frozen after creation."""
        config_data = {
            "importer": {
                "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
                "config": {"file": "path/to/sonarqube.json"},
            },
        }
        config_file = create_temp_config(config_data, tmp_path)
        config = load_config(config_file)

        assert isinstance(config.importer.config, SonarQubeJsonImporterConfig)
        with pytest.raises(ValidationError, match="Instance is frozen"):
            config.importer.config.file = "new/path/to/sonarqube.json"

    def test_nested_modules(self, tmp_path: str, mocker: MockerFixture, caplog: LogCaptureFixture) -> None:
        """Test loading a configuration with a union nested module."""
        config_data = {
            "importer": {
                "module": "tests.test_config.TestModuleLoading.UnionNestedModule",
                "config": {
                    "unionmodule": {
                        "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
                        "config": {"file": "path/to/sonarqube.json"},
                    },
                    "nonemodule": {
                        "module": "surf.modules.exporters.sonarqube_json.SonarQubeJsonExporter",
                        "config": {"output_file": "output.json"},
                    },
                    "extractor": {
                        "module": "surf.modules.fpm.method_ids.extractors.description_local.DescriptionLocalExtractor",
                        "config": {},
                    },
                },
            },
        }
        config_file = create_temp_config(config_data, tmp_path)

        def mock_import_module(module_path: str) -> Any:
            if module_path == "tests.test_config.TestModuleLoading":
                mock_module = MagicMock()
                mock_module.UnionNestedModule = TestModuleLoading.UnionNestedModule
                return mock_module
            else:
                return importlib.__import__(module_path)

        # Mock the annotation for "nonemodule" to be None
        mocker.patch.object(TestModuleLoading.UnionNestedConfigModel.model_fields["nonemodule"], "annotation", None)

        mocker.patch("importlib.import_module", side_effect=mock_import_module)

        caplog.set_level(logging.DEBUG)
        config = load_config(config_file)

        assert isinstance(config.importer.config, TestModuleLoading.UnionNestedConfigModel)
        assert "Union of modules is not supported yet. Returning first argument." in caplog.text
        assert "does not have a type annotation for nested module" in caplog.text


class TestUnexpectedError:
    def test_unexpected_error(self, tmp_path: str, mocker: MockerFixture) -> None:
        """Test loading a configuration with an unexpected error."""
        config_data = {
            "importer": {
                "module": "surf.modules.importers.sonarqube_json.SonarQubeJsonImporter",
                "config": {"file": "path/to/sonarqube.json"},
            },
        }
        config_file = create_temp_config(config_data, tmp_path)

        def mock_open(config_path: str, mode: str) -> Any:
            if config_path == config_file:
                raise Exception("Unexpected error")
            else:
                return open(config_path, mode)

        mocker.patch("builtins.open", side_effect=mock_open)

        with pytest.raises(
            Exception,
            match="Unexpected error",
        ):
            load_config(config_file)
