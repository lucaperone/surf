import importlib
import os
from typing import Any
from unittest.mock import MagicMock

import pytest
import yaml

from surf.core.config import ConfigModel, load_config
from surf.core.exceptions import ConfigError
from surf.core.module import Module


def _create_temp_config(config_data: Any, tmp_path: str) -> str:
    """Utility to create a temporary config file."""
    config_file = os.path.join(tmp_path, "config.yaml")
    with open(config_file, "w") as f:
        yaml.dump(config_data, f)
    return str(config_file)


class TestValidConfig:
    def test_default_values(self, tmp_path: str) -> None:
        """Test loading a configuration with default values."""
        config_data = {
            "importers": [
                {"module": "surf.importers.bandit.BanditImporter", "config": {"file_path": "path/to/bandit.json"}}
            ],
        }
        config_file = _create_temp_config(config_data, tmp_path)
        config = load_config(config_file)

        assert config.merge.remove_duplicates is False
        assert config.taggers == []
        assert config.fpm == []
        assert config.filters == []
        assert config.sorter is None
        assert config.exporters == []

    def test_valid_config(self, tmp_path: str) -> None:
        """Test loading a valid configuration."""
        valid_config = {
            "importers": [
                {"module": "surf.importers.bandit.BanditImporter", "config": {"file_path": "path/to/bandit.json"}}
            ],
            "exporters": [{"module": "surf.exporters.json.JSONExporter", "config": {"output_path": "output.json"}}],
        }
        config_file = _create_temp_config(valid_config, tmp_path)
        config = load_config(config_file)
        assert isinstance(config, ConfigModel)
        assert len(config.importers) == 1
        assert config.importers[0].module == "surf.importers.bandit.BanditImporter"

    def test_merge_config_remove_duplicates(self, tmp_path: str) -> None:
        valid_config = {
            "importers": [
                {"module": "surf.importers.bandit.BanditImporter", "config": {"file_path": "path/to/bandit.json"}}
            ],
            "merge": {"remove_duplicates": True},
        }
        config_file = _create_temp_config(valid_config, tmp_path)
        print(f"Generated config file: {config_file}")
        with open(config_file, "r") as f:
            print(f.read())
        config = load_config(config_file)
        print(f"config.merge.remove_duplicates: {config.merge.remove_duplicates}")
        assert config.merge.remove_duplicates is True

    def test_multiple_importers(self, tmp_path: str) -> None:
        valid_config = {
            "importers": [
                {"module": "surf.importers.bandit.BanditImporter", "config": {"file_path": "path/to/bandit.json"}},
                {"module": "surf.importers.semgrep.SemgrepImporter", "config": {"file_path": "path/to/semgrep.json"}},
            ],
        }
        config_file = _create_temp_config(valid_config, tmp_path)
        config = load_config(config_file)
        assert len(config.importers) == 2
        assert config.importers[0].module == "surf.importers.bandit.BanditImporter"
        assert config.importers[1].module == "surf.importers.semgrep.SemgrepImporter"


class TestInvalidConfig:
    def test_empty_config(self, tmp_path: str) -> None:
        """Test loading an empty configuration file."""
        empty_config: dict[str, Any] = {}
        config_file = _create_temp_config(empty_config, tmp_path)
        with pytest.raises(ConfigError) as exc_info:
            load_config(config_file)
        assert str(exc_info.value) == f"ConfigError: Configuration file {config_file} is empty."

    def test_nonexistent_config(self) -> None:
        """Test loading a non-existent configuration file."""
        with pytest.raises(FileNotFoundError):
            load_config("nonexistent_config.yaml")

    def test_invalid_config_missing_required_field(self, tmp_path: str) -> None:
        """Test loading an invalid configuration with a missing required field."""
        invalid_config = {
            "importers": [{"module": "surf.importers.bandit.BanditImporter", "config": {}}],  # Missing file_path
        }
        config_file = _create_temp_config(invalid_config, tmp_path)
        with pytest.raises(ConfigError):
            load_config(config_file)

    def test_invalid_fpm_weight(self, tmp_path: str) -> None:
        invalid_config = {
            "importers": [
                {"module": "surf.importers.bandit.BanditImporter", "config": {"file_path": "path/to/bandit.json"}}
            ],
            "fpm": [{"module": "surf.fpm.regex.RegexFpm", "config": {"patterns": []}, "weight": -1.0}],
        }
        config_file = _create_temp_config(invalid_config, tmp_path)
        with pytest.raises(ConfigError):
            load_config(config_file)

    def test_load_config_yaml_error(self, tmp_path: str) -> None:
        """Test load_config YAML error."""
        config_file = os.path.join(tmp_path, "config.yaml")
        with open(config_file, "w") as f:
            f.write("invalid: yaml: syntax")

        with pytest.raises(yaml.YAMLError):
            load_config(str(config_file))

    # def test_valid_sorter(self, tmp_path:str) -> None:
    #     valid_config = {
    #         "importers": [
    #             {"module": "surf.importers.bandit.BanditImporter", "config": {"file_path": "path/to/bandit.json"}}
    #         ],
    #         "sorter": {"module": "surf.sorters.severity.SeveritySorter", "config": {}},
    #     }
    #     config_file = _create_temp_config(valid_config, tmp_path)
    #     config = load_config(config_file)
    #     assert config.sorter.module == "surf.sorters.severity.SeveritySorter"

    # def test_too_many_sorters(self, tmp_path:str) -> None:
    #     invalid_config = {
    #         "importers": [
    #             {"module": "surf.importers.bandit.BanditImporter", "config": {"file_path": "path/to/bandit.json"}}
    #         ],
    #         "sorter": [
    #             {"module": "surf.sorters.severity.SeveritySorter", "config": {}},
    #             {"module": "surf.sorters.severity.SeveritySorter", "config": {}},
    #         ],
    #     }
    #     config_file = _create_temp_config(invalid_config, tmp_path)
    #     with pytest.raises(ConfigError):
    #         load_config(config_file)


class TestModuleLoading:
    class NotModule:
        pass

    class MissingGetConfig(Module):
        pass

    class NoConfigModel(Module):
        @staticmethod
        def get_config_model() -> Any:
            return None

    class NotConfigModel:
        pass

    class ConfigModelNotSubclass(Module):
        @staticmethod
        def get_config_model() -> Any:
            return TestModuleLoading.NotConfigModel

    def test_invalid_module_path(self, tmp_path: str) -> None:
        """Test loading a configuration with an invalid module path."""
        config_data = {
            "importers": [{"module": "surf.invalid.module.InvalidModule"}],
        }
        config_file = _create_temp_config(config_data, tmp_path)
        with pytest.raises(ConfigError) as exc_info:
            load_config(config_file)
        assert str(exc_info.value) == "ConfigError: Module class 'surf.invalid.module.InvalidModule' not found."

    def test_module_not_subclass_module(self, tmp_path: str, mocker: Any) -> None:
        """Test loading a configuration with a module that is not a subclass of Module."""
        config_data = {
            "importers": [{
                "module": "tests.test_config.TestModuleLoading.NotModule",
                "config": {"file_path": "path/to/bandit.json"},
            }],
        }
        config_file = _create_temp_config(config_data, tmp_path)

        def mock_import_module(module_path: str) -> Any:
            if module_path == "tests.test_config.TestModuleLoading":
                mock_module = MagicMock()
                mock_module.NotModule = TestModuleLoading.NotModule
                return mock_module
            else:
                return importlib.__import__(module_path)

        mocker.patch("importlib.import_module", side_effect=mock_import_module)

        with pytest.raises(ConfigError) as exc_info:
            load_config(config_file)
        assert (
            str(exc_info.value)
            == "ConfigError: Module class 'tests.test_config.TestModuleLoading.NotModule' is not a subclass of Module."
        )

    def test_module_missing_get_config_model(self, tmp_path: str, mocker: Any) -> None:
        """Test loading a configuration with a module that is missing get_config_model."""
        config_data = {
            "importers": [{
                "module": "tests.test_config.TestModuleLoading.MissingGetConfig",
                "config": {"file_path": "path/to/bandit.json"},
            }],
        }

        config_file = _create_temp_config(config_data, tmp_path)

        def mock_import_module(module_path: str) -> Any:
            if module_path == "tests.test_config.TestModuleLoading":
                mock_module = MagicMock()
                mock_module.MissingGetConfig = TestModuleLoading.MissingGetConfig
                return mock_module
            else:
                return importlib.__import__(module_path)

        mocker.patch("importlib.import_module", side_effect=mock_import_module)

        with pytest.raises(ConfigError) as exc_info:
            load_config(config_file)
        assert (
            str(exc_info.value)
            == "ConfigError: Module class 'tests.test_config.TestModuleLoading.MissingGetConfig' does not define the"
            " 'get_config_model' method."
        )

    def test_module_invalid_config_model(self, tmp_path: str, mocker: Any) -> None:
        """Test loading a configuration with a module that has an invalid config model."""
        config_data = {
            "importers": [{
                "module": "tests.test_config.TestModuleLoading.NoConfigModel",
                "config": {"file_path": "path/to/bandit.json"},
            }],
        }

        config_file = _create_temp_config(config_data, tmp_path)

        def mock_import_module(module_path: str) -> Any:
            if module_path == "tests.test_config.TestModuleLoading":
                mock_module = MagicMock()
                mock_module.NoConfigModel = TestModuleLoading.NoConfigModel
                return mock_module
            else:
                return importlib.__import__(module_path)

        mocker.patch("importlib.import_module", side_effect=mock_import_module)

        with pytest.raises(ConfigError) as exc_info:
            load_config(config_file)
        assert (
            str(exc_info.value)
            == "ConfigError: Module class 'tests.test_config.TestModuleLoading.NoConfigModel' does not have a config"
            " model."
        )

    def test_module_config_not_subclass(self, tmp_path: str, mocker: Any) -> None:
        """Test loading a configuration with a module config that is not a subclass of ModuleConfig."""
        config_data = {
            "importers": [{
                "module": "tests.test_config.TestModuleLoading.ConfigModelNotSubclass",
                "config": {"file_path": "path/to/bandit.json"},
            }],
        }
        config_file = _create_temp_config(config_data, tmp_path)

        def mock_import_module(module_path: str) -> Any:
            if module_path == "tests.test_config.TestModuleLoading":
                mock_module = MagicMock()
                mock_module.ConfigModelNotSubclass = TestModuleLoading.ConfigModelNotSubclass
                return mock_module
            else:
                return importlib.__import__(module_path)

        mocker.patch("importlib.import_module", side_effect=mock_import_module)

        with pytest.raises(ConfigError) as exc_info:
            load_config(config_file)
        assert (
            str(exc_info.value)
            == "ConfigError: Module config model for 'tests.test_config.TestModuleLoading.ConfigModelNotSubclass' is"
            " not a subclass of ModuleConfig."
        )
