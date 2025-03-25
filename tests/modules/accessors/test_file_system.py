from surf.accessors.file_system import FileSystemAccessorConfig
from surf.core.config import load_config
from tests.utils import create_temp_config


def test_file_system_accessor_config(tmp_path: str) -> None:
    """Tests that the model can be correctly imported on startup."""
    config_data = {
        "importer": {
            "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": "path/to/sonarqube.json"},
        },
        "accessor": {
            "module": "surf.accessors.file_system.FileSystemAccessor",
            "config": {"root_path": "path/to/root"},
        },
    }
    config_file = create_temp_config(config_data, tmp_path)
    config = load_config(config_file)
    assert config.accessor is not None
    assert isinstance(config.accessor.config, FileSystemAccessorConfig)
    assert config.accessor.module == "surf.accessors.file_system.FileSystemAccessor"
    assert config.accessor.config.root_path == "path/to/root"
