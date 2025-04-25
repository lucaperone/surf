import json
import logging
import subprocess
from pathlib import Path
from threading import Thread
from typing import Any, List, Optional

import pytest
from pytest_mock import MockerFixture

from surf.accessors.simple_java import SimpleJavaAccessor, SimpleJavaAccessorConfig
from surf.core.config import load_config
from surf.core.exceptions import ConfigError
from surf.core.pipeline_proxy import FakePipelineProxy
from tests.utils import create_temp_config, resolve_path


class TestSimpleJavaAccessorConfig:
    def test_complete_config(self, tmp_path: str) -> None:
        """Tests that the model can be correctly imported on startup."""
        config_data = {
            "importer": {
                "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
                "config": {"file": "path/to/sonarqube.json"},
            },
            "accessor": {
                "module": "surf.accessors.simple_java.SimpleJavaAccessor",
                "target_app_path": "C:/dev/SURF/dummy-maven",
                "config": {
                    "test_command": ["mvn", "clean", "test"],
                    "agent_jar_path": "C:/dev/SURF/surf/surf/trace_runners/java/target/TraceAgent-1.0-SNAPSHOT.jar",
                    "filters_file": "../filters-pipeline-maven.json",
                    "trace_file": "../trace-pipeline-maven.json",
                    "build_system_type": "maven",
                    "jvm_arg_property": "argLine",
                    "delete_filters_file": True,
                    "delete_temp_trace_files": False,
                    "delete_trace_file": True,
                },
            },
        }

        config_file = create_temp_config(config_data, tmp_path)
        config = load_config(config_file)
        assert config.accessor is not None
        assert isinstance(config.accessor.config, SimpleJavaAccessorConfig)
        assert config.accessor.module == "surf.accessors.simple_java.SimpleJavaAccessor"

    def test_default_values(self, tmp_path: str) -> None:
        """Tests that the model can be correctly imported on startup."""
        config_data = {
            "importer": {
                "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
                "config": {"file": "path/to/sonarqube.json"},
            },
            "accessor": {
                "module": "surf.accessors.simple_java.SimpleJavaAccessor",
                "target_app_path": "C:/dev/SURF/dummy-maven",
                "config": {
                    "test_command": ["mvn", "clean", "test"],
                    "agent_jar_path": "C:/dev/SURF/surf/surf/trace_runners/java/target/TraceAgent-1.0-SNAPSHOT.jar",
                    "filters_file": "../filters-pipeline-maven.json",
                    "trace_file": "../trace-pipeline-maven.json",
                    "build_system_type": "maven",
                    "jvm_arg_property": "argLine",
                },
            },
        }

        config_file = create_temp_config(config_data, tmp_path)
        config = load_config(config_file)
        assert config.accessor is not None
        assert isinstance(config.accessor.config, SimpleJavaAccessorConfig)

        assert config.accessor.config.delete_filters_file is False
        assert config.accessor.config.delete_temp_trace_files is True
        assert config.accessor.config.delete_trace_file is False

    def test_path_resolution(self, tmp_path: str, mocker: MockerFixture) -> None:
        """Tests that the model can be correctly imported on startup."""
        config_data: dict[str, dict[str, Any]] = {
            "importer": {
                "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
                "config": {"file": "path/to/sonarqube.json"},
            },
            "accessor": {
                "module": "surf.accessors.simple_java.SimpleJavaAccessor",
                "target_app_path": "C:/dev/SURF/dummy-maven",
                "config": {
                    "test_command": ["mvn", "clean", "test"],
                    "agent_jar_path": "C:/dev/SURF/surf/surf/trace_runners/java/target/TraceAgent-1.0-SNAPSHOT.jar",
                    "filters_file": "../filters-pipeline-maven.json",
                    "trace_file": "../trace-pipeline-maven.json",
                    "build_system_type": "maven",
                    "jvm_arg_property": "argLine",
                },
            },
        }

        config_file = create_temp_config(config_data, tmp_path)
        config = load_config(config_file)
        assert config.accessor is not None
        assert isinstance(config.accessor.config, SimpleJavaAccessorConfig)
        assert config.accessor.module == "surf.accessors.simple_java.SimpleJavaAccessor"

        assert config.accessor.target_app_path == "C:\\dev\\SURF\\dummy-maven"
        assert (
            config.accessor.config.agent_jar_path
            == "C:\\dev\\SURF\\surf\\surf\\trace_runners\\java\\target\\TraceAgent-1.0-SNAPSHOT.jar"
        )
        assert config.accessor.config.filters_file == resolve_path("../filters-pipeline-maven.json")
        assert config.accessor.config.trace_file == resolve_path("../trace-pipeline-maven.json")

        with pytest.raises(ConfigError, match="Invalid path type provided: <class 'list'>. Expected string."):
            config.accessor.config.resolve_paths(["Not", "a", "string"])  # type: ignore

        config_data["accessor"]["config"]["target_app_path"] = "..."
        config_file = create_temp_config(config_data, tmp_path)

        def mock_resolve() -> str:
            raise Exception

        mocker.patch("pathlib.Path.resolve", mock_resolve)

        with pytest.raises(ConfigError, match="Invalid path provided: ..."):
            config = load_config(config_file)


class TestSimpleJavaAccessor:
    dummy_config_data = {
        "importer": {
            "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": "path/to/sonarqube.json"},
        },
        "accessor": {
            "module": "surf.accessors.simple_java.SimpleJavaAccessor",
            "target_app_path": "C:/dev/SURF/dummy-maven",
            "config": {
                "test_command": ["mvn", "clean", "test"],
                "agent_jar_path": "C:/dev/SURF/surf/surf/trace_runners/java/target/TraceAgent-1.0-SNAPSHOT.jar",
                "filters_file": "../filters-pipeline-maven.json",
                "trace_file": "../trace-pipeline-maven.json",
                "build_system_type": "maven",
                "jvm_arg_property": "argLine",
            },
        },
    }

    dummy_process = subprocess.Popen(
        "dir",
        shell=True,
        cwd=str(Path("C:/dev/SURF/dummy-maven")),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    def _fake_process(self, config_data: Any, tmp_path: str, mocker: MockerFixture) -> List[str]:
        config_file = create_temp_config(config_data, tmp_path)
        config = load_config(config_file)
        assert config.accessor is not None
        assert isinstance(config.accessor.config, SimpleJavaAccessorConfig)

        accessor = SimpleJavaAccessor(
            pipeline=FakePipelineProxy(), config=config.accessor.config, target_app_path=config.accessor.target_app_path
        )
        filters = set(["surf\\..*", "java\\..*"])

        def mock_subprocess_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[str]:
            return self.dummy_process

        mocker.patch("subprocess.Popen", mock_subprocess_popen)

        return accessor.run_with_trace(filters)

    def test_maven(self, tmp_path: str, mocker: MockerFixture) -> None:
        trace = self._fake_process(self.dummy_config_data, tmp_path, mocker)
        assert trace == []

    def test_gradle(self, tmp_path: str, mocker: MockerFixture) -> None:
        config_data = {
            "importer": {
                "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
                "config": {"file": "path/to/sonarqube.json"},
            },
            "accessor": {
                "module": "surf.accessors.simple_java.SimpleJavaAccessor",
                "target_app_path": "C:/dev/SURF/dummy-gradle",
                "config": {
                    "test_command": ["gradle", "clean", "test"],
                    "agent_jar_path": "C:/dev/SURF/surf/surf/trace_runners/java/target/TraceAgent-1.0-SNAPSHOT.jar",
                    "filters_file": "../filters-pipeline-gradle.json",
                    "trace_file": "../trace-pipeline-gradle.json",
                    "build_system_type": "gradle",
                    "jvm_arg_property": "surf.javaagent.string",
                },
            },
        }

        trace = self._fake_process(config_data, tmp_path, mocker)

        assert trace == []

    def test_missing_jar(self, tmp_path: str, caplog: pytest.LogCaptureFixture, mocker: MockerFixture) -> None:
        config_data = {
            "importer": {
                "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
                "config": {"file": "path/to/sonarqube.json"},
            },
            "accessor": {
                "module": "surf.accessors.simple_java.SimpleJavaAccessor",
                "target_app_path": "C:/dev/SURF/dummy-maven",
                "config": {
                    "test_command": ["mvn", "clean", "test"],
                    "agent_jar_path": "missing.jar",
                    "filters_file": "../filters-pipeline-maven.json",
                    "trace_file": "../trace-pipeline-maven.json",
                    "build_system_type": "maven",
                    "jvm_arg_property": "argLine",
                },
            },
        }

        caplog.set_level(logging.ERROR)
        self._fake_process(config_data, tmp_path, mocker)

        assert "FileNotFoundError: Java Agent JAR not found at:" in caplog.text

    def test_no_wrapper(self, tmp_path: str, caplog: pytest.LogCaptureFixture, mocker: MockerFixture) -> None:
        config_data = {
            "importer": {
                "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
                "config": {"file": "path/to/sonarqube.json"},
            },
            "accessor": {
                "module": "surf.accessors.simple_java.SimpleJavaAccessor",
                "target_app_path": "C:/dev/SURF/",
                "config": {
                    "test_command": ["mvn", "clean", "test"],
                    "agent_jar_path": "C:/dev/SURF/surf/surf/trace_runners/java/target/TraceAgent-1.0-SNAPSHOT.jar",
                    "filters_file": "../filters-pipeline-maven.json",
                    "trace_file": "../trace-pipeline-maven.json",
                    "build_system_type": "maven",
                    "jvm_arg_property": "argLine",
                },
            },
        }

        caplog.set_level(logging.WARNING)

        self._fake_process(config_data, tmp_path, mocker)

        assert "Falling back to command as configured." in caplog.text

    def test_empty_trace_writing_error(
        self, tmp_path: str, caplog: pytest.LogCaptureFixture, mocker: MockerFixture
    ) -> None:

        caplog.set_level(logging.ERROR)

        original_open = open

        def mock_open(path: str, mode: str, encoding: str = "utf-8") -> Any:
            if "trace-pipeline-maven.json" in str(path):
                raise IOError("Fake error")
            else:
                return original_open(path, mode, encoding=encoding)

        mocker.patch("builtins.open", mock_open)

        self._fake_process(self.dummy_config_data, tmp_path, mocker)

        assert "Failed to write empty final trace file" in caplog.text

    def test_temp_trace_files(self, tmp_path: str, caplog: pytest.LogCaptureFixture, mocker: MockerFixture) -> None:
        config_data = {
            "importer": {
                "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
                "config": {"file": "path/to/sonarqube.json"},
            },
            "accessor": {
                "module": "surf.accessors.simple_java.SimpleJavaAccessor",
                "target_app_path": "C:/dev/SURF/dummy-maven",
                "config": {
                    "test_command": ["mvn", "clean", "test"],
                    "agent_jar_path": "C:/dev/SURF/surf/surf/trace_runners/java/target/TraceAgent-1.0-SNAPSHOT.jar",
                    "filters_file": "../filters-pipeline-maven.json",
                    "trace_file": f"{tmp_path}/trace-pipeline-maven.json",
                    "build_system_type": "maven",
                    "jvm_arg_property": "argLine",
                },
            },
        }

        goal_trace = []
        print(tmp_path)
        for i in range(3):
            temp_filter = Path(f"{tmp_path}/trace-pipeline-maven_{i}.json")
            temp_list = [
                f"trace_1_{i}",
                f"trace_2_{i}",
                f"trace_3_{i}",
            ]
            goal_trace += temp_list
            with open(temp_filter, "w") as f:
                json.dump(
                    temp_list,
                    f,
                )
                print(f)

        with open(f"{tmp_path}/trace-pipeline-maven_empty.json", "w") as f:
            f.write("")

        with open(f"{tmp_path}/trace-pipeline-maven_object.json", "w") as f:
            f.write("{}")

        with open(f"{tmp_path}/trace-pipeline-maven_invalid.json", "w") as f:
            f.write("[")

        with open(f"{tmp_path}/trace-pipeline-maven_io_error.json", "w") as f:
            f.write("[]")

        with open(f"{tmp_path}/trace-pipeline-maven_exception.json", "w") as f:
            f.write("[]")

        caplog.set_level(logging.DEBUG)
        original_open = open

        def mock_open(path: str, mode: str, encoding: str = "utf-8") -> Any:
            if "trace-pipeline-maven_io_error.json" in str(path):
                raise IOError("Fake error")
            elif "trace-pipeline-maven_exception.json" in str(path):
                raise Exception("Fake error")
            else:
                return original_open(path, mode, encoding=encoding)

        mocker.patch("builtins.open", mock_open)

        trace = self._fake_process(config_data, tmp_path, mocker)
        assert set(trace) == set(goal_trace)
        assert "Skipping empty temporary trace file" in caplog.text
        assert "Deleted empty temporary trace file" in caplog.text
        assert "Skipping invalid trace file (not a list)" in caplog.text
        assert "Failed to decode JSON from temporary trace file" in caplog.text
        assert "Failed to read temporary trace file" in caplog.text
        assert "Unexpected error processing temporary trace file" in caplog.text

    def test_final_trace_writing_error(
        self, tmp_path: str, caplog: pytest.LogCaptureFixture, mocker: MockerFixture
    ) -> None:
        config_data = {
            "importer": {
                "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
                "config": {"file": "path/to/sonarqube.json"},
            },
            "accessor": {
                "module": "surf.accessors.simple_java.SimpleJavaAccessor",
                "target_app_path": "C:/dev/SURF/dummy-maven",
                "config": {
                    "test_command": ["mvn", "clean", "test"],
                    "agent_jar_path": "C:/dev/SURF/surf/surf/trace_runners/java/target/TraceAgent-1.0-SNAPSHOT.jar",
                    "filters_file": "../filters-pipeline-maven.json",
                    "trace_file": f"{tmp_path}/trace-pipeline-maven.json",
                    "build_system_type": "maven",
                    "jvm_arg_property": "argLine",
                },
            },
        }

        caplog.set_level(logging.ERROR)

        with open(f"{tmp_path}/trace-pipeline-maven_empty.json", "w") as f:
            json.dump([], f)

        original_open = open

        def mock_open(path: str, mode: str, encoding: str = "utf-8") -> Any:
            if "trace-pipeline-maven.json" in str(path):
                raise IOError("Fake error")
            else:
                return original_open(path, mode, encoding=encoding)

        mocker.patch("builtins.open", mock_open)

        self._fake_process(config_data, tmp_path, mocker)

        assert "Failed to write final merged trace file" in caplog.text

    def test_trace_delete_error(self, tmp_path: str, caplog: pytest.LogCaptureFixture, mocker: MockerFixture) -> None:
        config_data = {
            "importer": {
                "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
                "config": {"file": "path/to/sonarqube.json"},
            },
            "accessor": {
                "module": "surf.accessors.simple_java.SimpleJavaAccessor",
                "target_app_path": "C:/dev/SURF/dummy-maven",
                "config": {
                    "test_command": ["mvn", "clean", "test"],
                    "agent_jar_path": "C:/dev/SURF/surf/surf/trace_runners/java/target/TraceAgent-1.0-SNAPSHOT.jar",
                    "filters_file": "../filters-pipeline-maven.json",
                    "trace_file": f"{tmp_path}/trace-pipeline-maven.json",
                    "build_system_type": "maven",
                    "jvm_arg_property": "argLine",
                },
            },
        }

        with open(f"{tmp_path}/trace-pipeline-maven_empty.json", "w") as f:
            f.write("")

        with open(f"{tmp_path}/trace-pipeline-maven_list.json", "w") as f:
            f.write("[]")

        original_unlink = Path.unlink

        def mock_unlink(self: Path) -> None:
            if "trace-pipeline-maven" in str(self):
                raise IOError("Fake error")
            else:
                return original_unlink(self)

        mocker.patch.object(Path, "unlink", mock_unlink)
        caplog.set_level(logging.WARNING)

        self._fake_process(config_data, tmp_path, mocker)

        assert "Could not delete empty temporary trace file" in caplog.text
        assert "Could not delete temporary trace file" in caplog.text

    def test_filters_writing_error(
        self, tmp_path: str, caplog: pytest.LogCaptureFixture, mocker: MockerFixture
    ) -> None:
        caplog.set_level(logging.ERROR)

        original_open = open

        def mock_open(path: str, mode: str, encoding: str = "utf-8") -> Any:
            if "filters-pipeline-maven.json" in str(path):
                raise Exception("Fake error")
            else:
                return original_open(path, mode, encoding=encoding)

        mocker.patch("builtins.open", mock_open)

        self._fake_process(self.dummy_config_data, tmp_path, mocker)

        assert "Unexpected error preparing trace command" in caplog.text

    def test_filters_delete_error(self, tmp_path: str, caplog: pytest.LogCaptureFixture, mocker: MockerFixture) -> None:
        config_data = {
            "importer": {
                "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
                "config": {"file": "path/to/sonarqube.json"},
            },
            "accessor": {
                "module": "surf.accessors.simple_java.SimpleJavaAccessor",
                "target_app_path": "C:/dev/SURF/dummy-maven",
                "config": {
                    "test_command": ["mvn", "clean", "test"],
                    "agent_jar_path": "missing.jar",
                    "filters_file": "../filters-pipeline-maven.json",
                    "trace_file": "../trace-pipeline-maven.json",
                    "build_system_type": "maven",
                    "jvm_arg_property": "argLine",
                },
            },
        }

        original_unlink = Path.unlink

        def mock_unlink(self: Path) -> None:
            if "filters-pipeline-maven" in str(self):
                raise OSError("Fake error")
            else:
                return original_unlink(self)

        mocker.patch.object(Path, "unlink", mock_unlink)
        caplog.set_level(logging.DEBUG)

        self._fake_process(config_data, tmp_path, mocker)

        assert "Failed to delete filters file" in caplog.text

    def test_pipe_closing_error(self, tmp_path: str, caplog: pytest.LogCaptureFixture, mocker: MockerFixture) -> None:
        mock_process = subprocess.Popen(
            "dir",
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

        def mock_close(*args: Any, **kwargs: Any) -> None:
            raise Exception("Fake error")

        mock_process.stdout.close = mock_close  # type: ignore
        mock_process.stderr.close = mock_close  # type: ignore

        old_dummy_process = self.dummy_process
        self.dummy_process = mock_process

        mocker.patch("subprocess.Popen", return_value=mock_process)
        caplog.set_level(logging.DEBUG)

        self._fake_process(self.dummy_config_data, tmp_path, mocker)

        self.dummy_process = old_dummy_process
        assert "Failed to close subprocess stream." in caplog.text

    def test_timeout(self, tmp_path: str, caplog: pytest.LogCaptureFixture, mocker: MockerFixture) -> None:
        caplog.set_level(logging.ERROR)

        def mock_wait(*args: Any, **kwargs: Any) -> None:
            raise subprocess.TimeoutExpired(cmd="fake command", timeout=60)

        mocker.patch.object(self.dummy_process, "wait", mock_wait)

        self._fake_process(self.dummy_config_data, tmp_path, mocker)

        assert "Subprocess did not terminate gracefully. Killing..." in caplog.text
        assert "Subprocess terminated due to timeout." in caplog.text

    def test_returncode_one(self, tmp_path: str, caplog: pytest.LogCaptureFixture, mocker: MockerFixture) -> None:
        caplog.set_level(logging.WARNING)

        def mock_wait(*args: Any, **kwargs: Any) -> int:
            return 1

        mocker.patch.object(self.dummy_process, "wait", mock_wait)

        self._fake_process(self.dummy_config_data, tmp_path, mocker)

        assert "Test subprocess exited with non-zero code" in caplog.text

    def test_subprocess_error(self, tmp_path: str, caplog: pytest.LogCaptureFixture, mocker: MockerFixture) -> None:
        caplog.set_level(logging.DEBUG)

        def mock_start(*args: Any, **kwargs: Any) -> None:
            raise Exception("Fake error")

        def mock_poll(*args: Any, **kwargs: Any) -> Optional[int]:
            return None

        mocker.patch.object(Thread, "start", mock_start)
        mocker.patch.object(self.dummy_process, "poll", mock_poll)

        self._fake_process(self.dummy_config_data, tmp_path, mocker)

        assert "Error executing or monitoring subprocess" in caplog.text
        assert "Subprocess is still running. Killing..." in caplog.text

    def test_delete_temp_filters_file(
        self, tmp_path: str, caplog: pytest.LogCaptureFixture, mocker: MockerFixture
    ) -> None:
        config_data = {
            "importer": {
                "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
                "config": {"file": "path/to/sonarqube.json"},
            },
            "accessor": {
                "module": "surf.accessors.simple_java.SimpleJavaAccessor",
                "target_app_path": "C:/dev/SURF/dummy-maven",
                "config": {
                    "test_command": ["mvn", "clean", "test"],
                    "agent_jar_path": "C:/dev/SURF/surf/surf/trace_runners/java/target/TraceAgent-1.0-SNAPSHOT.jar",
                    "filters_file": "../filters-pipeline-maven.json",
                    "trace_file": "../trace-pipeline-maven.json",
                    "build_system_type": "maven",
                    "jvm_arg_property": "argLine",
                    "delete_filters_file": True,
                },
            },
        }

        caplog.set_level(logging.DEBUG)

        self._fake_process(config_data, tmp_path, mocker)

        assert "Cleaned up filters file" in caplog.text

    def test_delete_temp_filters_file_error(
        self, tmp_path: str, caplog: pytest.LogCaptureFixture, mocker: MockerFixture
    ) -> None:
        config_data = {
            "importer": {
                "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
                "config": {"file": "path/to/sonarqube.json"},
            },
            "accessor": {
                "module": "surf.accessors.simple_java.SimpleJavaAccessor",
                "target_app_path": "C:/dev/SURF/dummy-maven",
                "config": {
                    "test_command": ["mvn", "clean", "test"],
                    "agent_jar_path": "C:/dev/SURF/surf/surf/trace_runners/java/target/TraceAgent-1.0-SNAPSHOT.jar",
                    "filters_file": "../filters-pipeline-maven.json",
                    "trace_file": "../trace-pipeline-maven.json",
                    "build_system_type": "maven",
                    "jvm_arg_property": "argLine",
                    "delete_filters_file": True,
                },
            },
        }

        original_unlink = Path.unlink

        def mock_unlink(self: Path) -> None:
            if "filters-pipeline-maven" in str(self):
                raise OSError("Fake error")
            else:
                return original_unlink(self)

        mocker.patch.object(Path, "unlink", mock_unlink)
        caplog.set_level(logging.WARNING)

        self._fake_process(config_data, tmp_path, mocker)
        assert "Could not delete temporary filters file" in caplog.text
