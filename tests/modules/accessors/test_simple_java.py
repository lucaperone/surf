import io
import json
import logging
import subprocess
from pathlib import Path
from typing import Any, Dict, Generator, cast
from unittest.mock import MagicMock

import pytest
from pytest import FixtureRequest, LogCaptureFixture
from pytest_lazyfixture import lazy_fixture
from pytest_mock import MockerFixture

from surf.accessors.simple_java import SimpleJavaAccessor, SimpleJavaAccessorConfig
from surf.core.config import ConfigModel, load_config
from surf.core.exceptions import ConfigError
from surf.core.pipeline_proxy import FakePipelineProxy
from tests.utils_for_tests import create_temp_config


@pytest.fixture
def base_config_dict(tmp_path: Path) -> Dict[str, Any]:
    """Provides the base structure for the configuration dictionary."""

    base = {
        "importer": {
            "module": "surf.importers.sonarqube_json.SonarQubeJsonImporter",
            "config": {"file": str(tmp_path / "sonarqube.json")},
        },
        "accessor": {
            "module": "surf.accessors.simple_java.SimpleJavaAccessor",
            "target_app_path": str(tmp_path / "dummy-app"),
            "config": {
                "agent_jar_path": str(tmp_path / "TraceAgent-1.0-SNAPSHOT.jar"),
                "filters_file": str(tmp_path / "filters.json"),
                "trace_file": str(tmp_path / "trace.json"),
                "test_command": [],
                "build_system_type": "",
                "jvm_arg_property": "",
            },
        },
    }

    (tmp_path / "dummy-app").mkdir(exist_ok=True)
    return base


@pytest.fixture
def maven_config_dict(base_config_dict: Dict[str, Any], tmp_path: Path) -> Dict[str, Any]:
    """Config dictionary specific to Maven setup."""
    cfg = base_config_dict.copy()
    cfg["accessor"]["target_app_path"] = str(tmp_path / "dummy-maven")
    cfg["accessor"]["config"].update(
        {
            "test_command": ["mvn", "clean", "test"],
            "build_system_type": "maven",
            "jvm_arg_property": "argLine",
            "filters_file": str(tmp_path / "filters-maven.json"),
            "trace_file": str(tmp_path / "trace-maven.json"),
            "debug": True,
        }
    )
    (tmp_path / "dummy-maven").mkdir(exist_ok=True)
    return cfg


@pytest.fixture
def gradle_config_dict(base_config_dict: Dict[str, Any], tmp_path: Path) -> Dict[str, Any]:
    """Config dictionary specific to Gradle setup."""
    cfg = base_config_dict.copy()
    cfg["accessor"]["target_app_path"] = str(tmp_path / "dummy-gradle")
    cfg["accessor"]["config"].update(
        {
            "test_command": ["gradle", "clean", "test"],
            "build_system_type": "gradle",
            "jvm_arg_property": "surf.javaagent.string",
            "filters_file": str(tmp_path / "filters-gradle.json"),
            "trace_file": str(tmp_path / "trace-gradle.json"),
        }
    )
    (tmp_path / "dummy-gradle").mkdir(exist_ok=True)
    return cfg


@pytest.fixture
def loaded_config(request: FixtureRequest, tmp_path: Path) -> ConfigModel:
    """Fixture to load a config from a given dictionary."""
    config_data = request.param
    config_file = create_temp_config(config_data, str(tmp_path))
    return load_config(config_file)


@pytest.fixture
def java_accessor(loaded_config: ConfigModel) -> SimpleJavaAccessor:
    """Fixture to create a SimpleJavaAccessor instance from loaded config."""
    assert loaded_config.accessor is not None, "Accessor config must be present"
    accessor_config = cast(SimpleJavaAccessorConfig, loaded_config.accessor.config)
    accessor = SimpleJavaAccessor(
        pipeline=FakePipelineProxy(), config=accessor_config, target_app_path=loaded_config.accessor.target_app_path
    )

    Path(accessor_config.agent_jar_path).touch(exist_ok=True)
    Path(accessor.target_path).mkdir(parents=True, exist_ok=True)

    return accessor


@pytest.fixture
def mock_popen(mocker: MockerFixture) -> MagicMock:
    """Fixture to mock subprocess.Popen."""
    mock_proc = mocker.MagicMock(spec=subprocess.Popen)
    mock_proc.wait.return_value = 0
    mock_proc.poll.return_value = 0
    mock_proc.pid = 12345

    mock_stdout = mocker.MagicMock(spec=io.TextIOWrapper)
    mock_stdout.readline.side_effect = ["stdout line 1\n", "stdout line 2\n", ""]
    mock_stdout.close = mocker.MagicMock()

    mock_stderr = mocker.MagicMock(spec=io.TextIOWrapper)
    mock_stderr.readline.side_effect = ["stderr line 1\n", "stderr line 2\n", ""]
    mock_stderr.close = mocker.MagicMock()

    mock_proc.stdout = mock_stdout
    mock_proc.stderr = mock_stderr

    popen_mock = mocker.patch("subprocess.Popen", return_value=mock_proc, autospec=True)
    return popen_mock


class TestSimpleJavaAccessorConfig:

    @pytest.mark.parametrize(
        "loaded_config",
        [lazy_fixture("maven_config_dict")],
        indirect=True,
    )
    def test_config_loading(self, loaded_config: ConfigModel) -> None:
        """Tests that the model loads correctly."""
        assert loaded_config.accessor is not None
        assert isinstance(loaded_config.accessor.config, SimpleJavaAccessorConfig)
        assert loaded_config.accessor.module == "surf.accessors.simple_java.SimpleJavaAccessor"

    @pytest.mark.parametrize("loaded_config", [lazy_fixture("maven_config_dict")], indirect=True)
    def test_default_flags(self, loaded_config: ConfigModel) -> None:
        """Tests the default values for boolean flags."""
        assert loaded_config.accessor is not None
        config = loaded_config.accessor.config
        assert isinstance(config, SimpleJavaAccessorConfig)
        assert config.delete_filters_file is False
        assert config.delete_temp_trace_files is True
        assert config.delete_trace_file is False
        assert config.timeout == 14400

    @pytest.mark.parametrize("loaded_config", [lazy_fixture("maven_config_dict")], indirect=True)
    def test_path_resolution(self, loaded_config: ConfigModel, tmp_path: Path) -> None:
        """Tests that paths are correctly resolved."""
        assert loaded_config.accessor is not None
        accessor_cfg = loaded_config.accessor
        config = accessor_cfg.config
        assert isinstance(config, SimpleJavaAccessorConfig)
        assert Path(accessor_cfg.target_app_path) == tmp_path / "dummy-maven"
        assert Path(config.agent_jar_path) == tmp_path / "TraceAgent-1.0-SNAPSHOT.jar"
        assert Path(config.filters_file) == tmp_path / "filters-maven.json"
        assert Path(config.trace_file) == tmp_path / "trace-maven.json"

    def test_invalid_path_type(self, maven_config_dict: Dict[str, Any], tmp_path: Path) -> None:
        """Test config loading failure with invalid path type."""
        with pytest.raises(ConfigError, match="Invalid path type provided: <class 'list'>. Expected string."):
            SimpleJavaAccessorConfig.resolve_paths(["Not", "a", "string"])  # type: ignore

    def test_unresolvable_path(self, maven_config_dict: Dict[str, Any], tmp_path: Path, mocker: MockerFixture) -> None:
        """Test config loading failure with unresolvable path."""
        config_data = maven_config_dict.copy()
        config_data["accessor"]["target_app_path"] = "..."

        def mock_resolve() -> None:
            raise OSError("Simulated resolve error")

        mocker.patch("pathlib.Path.resolve", side_effect=mock_resolve)

        config_file = create_temp_config(config_data, str(tmp_path))
        with pytest.raises(ConfigError, match="Invalid path provided: ..."):
            load_config(config_file)


@pytest.mark.parametrize("loaded_config", [lazy_fixture("maven_config_dict")], indirect=True)
class TestSimpleJavaAccessorMaven:

    def test_run_maven(self, java_accessor: SimpleJavaAccessor, mock_popen: MagicMock, tmp_path: Path) -> None:
        """Test the run_with_trace for a basic Maven setup."""
        filters = {"surf\\..*", "java\\..*"}
        trace = java_accessor.run_with_trace(filters)
        mock_popen.assert_called_once()
        call_args, _ = mock_popen.call_args
        command_list = call_args[0]
        expected_agent_str = (
            f"-javaagent:{java_accessor.agent_path}=outputFile={java_accessor.output_path},"
            f"filtersFile={java_accessor.filters_file},debug=true"
        )
        expected_jvm_arg = f"-D{java_accessor.config.jvm_arg_property}={expected_agent_str}"

        assert command_list[0] == "mvn"
        assert expected_jvm_arg in command_list
        assert "clean" in command_list
        assert "test" in command_list
        assert java_accessor.filters_file.is_file()
        with open(java_accessor.filters_file, "r") as f:
            assert set(json.load(f)) == filters
        assert trace == []

    def test_maven_wrapper_usage(
        self, java_accessor: SimpleJavaAccessor, mock_popen: MagicMock, tmp_path: Path, mocker: MockerFixture
    ) -> None:
        """Test that mvnw wrapper is used if present."""
        mvnw_path = java_accessor.target_path / "mvnw"
        mvnw_path.touch()
        mocker.patch("sys.platform", "linux")
        java_accessor.run_with_trace({"filter.*"})
        mock_popen.assert_called_once()
        call_args, _ = mock_popen.call_args
        command_list = call_args[0]

        assert command_list[0] == str(mvnw_path.resolve())


@pytest.mark.parametrize("loaded_config", [lazy_fixture("gradle_config_dict")], indirect=True)
class TestSimpleJavaAccessorGradle:

    def test_run_gradle(self, java_accessor: SimpleJavaAccessor, mock_popen: MagicMock, tmp_path: Path) -> None:
        """Test the run_with_trace for a basic Gradle setup."""
        filters = {"surf\\..*", "java\\..*"}
        trace = java_accessor.run_with_trace(filters)
        mock_popen.assert_called_once()
        call_args, _ = mock_popen.call_args
        command_list = call_args[0]
        expected_agent_str = (
            f"-javaagent:{java_accessor.agent_path}=outputFile={java_accessor.output_path},"
            f"filtersFile={java_accessor.filters_file}"
        )
        expected_jvm_arg = f"-D{java_accessor.config.jvm_arg_property}={expected_agent_str}"

        assert command_list[0] == "gradle"
        assert expected_jvm_arg in command_list
        assert "clean" in command_list
        assert "test" in command_list
        assert java_accessor.filters_file.is_file()
        assert trace == []

    def test_gradle_wrapper_usage(
        self, java_accessor: SimpleJavaAccessor, mock_popen: MagicMock, tmp_path: Path, mocker: MockerFixture
    ) -> None:
        """Test that gradlew wrapper is used if present."""
        gradlew_path = java_accessor.target_path / "gradlew"
        gradlew_path.touch()
        mocker.patch("sys.platform", "linux")
        java_accessor.run_with_trace({"filter.*"})
        mock_popen.assert_called_once()
        call_args, _ = mock_popen.call_args
        command_list = call_args[0]

        assert command_list[0] == str(gradlew_path.resolve())


@pytest.mark.parametrize("loaded_config", [lazy_fixture("maven_config_dict")], indirect=True)
class TestSimpleJavaAccessorErrorHandling:

    def test_missing_agent_jar(
        self, java_accessor: SimpleJavaAccessor, mock_popen: MagicMock, caplog: LogCaptureFixture
    ) -> None:
        """Test FileNotFoundError is raised when the agent JAR is missing."""
        invalid_agent_path = "/this/path/does/not/exist/agent.jar"

        try:
            object.__setattr__(java_accessor.config, "agent_jar_path", invalid_agent_path)
            java_accessor.agent_path = Path(invalid_agent_path)
        except Exception as e:
            pytest.fail(f"Failed to set invalid agent_jar_path for test: {e}")

        caplog.set_level(logging.ERROR)
        java_accessor.run_with_trace({"filter.*"})

        assert f"Java Agent JAR not found at: {Path(invalid_agent_path)}" in caplog.text
        mock_popen.assert_not_called()

    def test_no_wrapper_warning(
        self, java_accessor: SimpleJavaAccessor, mock_popen: MagicMock, caplog: LogCaptureFixture
    ) -> None:
        """Test warning when build tool is used but wrapper is not found."""

        caplog.set_level(logging.WARNING)
        java_accessor.run_with_trace({"filter.*"})

        assert "not found" in caplog.text
        assert "Falling back to command as configured" in caplog.text

    def test_empty_trace_write_error(
        self, java_accessor: SimpleJavaAccessor, mock_popen: MagicMock, mocker: MockerFixture, caplog: LogCaptureFixture
    ) -> None:
        """Test error logging if writing the final empty trace file fails."""
        caplog.set_level(logging.WARNING)
        mocker.patch("glob.glob", return_value=[])
        original_open = open

        def mock_open_fail_final(path: str, mode: str, encoding: str = "utf-8") -> Any:
            if Path(path) == java_accessor.output_path and mode == "w":
                raise OSError("Simulated write error for final trace")
            return original_open(path, mode, encoding=encoding)

        mocker.patch("builtins.open", mock_open_fail_final)
        trace = java_accessor.run_with_trace({"filter.*"})

        assert trace == []
        assert "Failed to write empty final trace file" in caplog.text

    def test_final_trace_write_error(
        self,
        java_accessor: SimpleJavaAccessor,
        mock_popen: MagicMock,
        mocker: MockerFixture,
        caplog: LogCaptureFixture,
        tmp_path: Path,
    ) -> None:
        """Test error logging if writing the final merged trace file fails."""
        caplog.set_level(logging.WARNING)

        temp_trace_path = tmp_path / f"{java_accessor.output_path.stem}_123_abc{java_accessor.output_path.suffix}"
        with open(temp_trace_path, "w") as f:
            json.dump(["trace1"], f)
        mocker.patch("glob.glob", return_value=[str(temp_trace_path)])

        original_open = open

        def mock_open_fail_final(path: str, mode: str, encoding: str = "utf-8") -> Any:
            if Path(path) == java_accessor.output_path and mode == "w":
                raise OSError("Simulated write error for final trace")

            elif Path(path) == temp_trace_path and mode == "r":
                return original_open(path, mode, encoding=encoding)

            elif Path(path) == java_accessor.filters_file and mode == "w":
                return original_open(path, mode, encoding=encoding)
            elif Path(path).name.startswith(java_accessor.output_path.stem + "_") and mode == "r":

                return original_open(path, mode, encoding=encoding)

            return original_open(path, mode, encoding=encoding)

        mocker.patch("builtins.open", mock_open_fail_final)
        mocker.patch("pathlib.Path.unlink")
        trace = java_accessor.run_with_trace({"filter.*"})

        assert trace == []
        assert "Failed to write final merged trace file" in caplog.text

    def test_temp_trace_delete_error(
        self,
        java_accessor: SimpleJavaAccessor,
        mock_popen: MagicMock,
        mocker: MockerFixture,
        caplog: LogCaptureFixture,
        tmp_path: Path,
    ) -> None:
        """Test warning log if deleting temp trace files fails."""
        caplog.set_level(logging.WARNING)
        temp_trace_empty = tmp_path / f"{java_accessor.output_path.stem}_empty_abc{java_accessor.output_path.suffix}"
        temp_trace_valid = tmp_path / f"{java_accessor.output_path.stem}_valid_def{java_accessor.output_path.suffix}"
        temp_trace_empty.touch()
        with open(temp_trace_valid, "w") as f:
            json.dump(["data"], f)

        mocker.patch("glob.glob", return_value=[str(temp_trace_empty), str(temp_trace_valid)])
        mocker.patch("pathlib.Path.unlink", side_effect=OSError("Simulated unlink error"))

        java_accessor.run_with_trace({"filter.*"})

        assert "Failed to delete empty temporary trace file" in caplog.text
        assert "Failed to delete temporary trace file" in caplog.text

    def test_filters_write_error(
        self, java_accessor: SimpleJavaAccessor, mock_popen: MagicMock, mocker: MockerFixture, caplog: LogCaptureFixture
    ) -> None:
        """Test error handling if writing the filters file fails."""
        caplog.set_level(logging.ERROR)
        mocker.patch("builtins.open", side_effect=OSError("Cannot write filters"))
        trace = java_accessor.run_with_trace({"filter.*"})

        assert trace == []
        assert "Failed to prepare trace command or write filters JSON" in caplog.text

    def test_files_delete_error(
        self, java_accessor: SimpleJavaAccessor, mock_popen: MagicMock, mocker: MockerFixture, caplog: LogCaptureFixture
    ) -> None:
        """Test warning log if deleting the filters file fails (when configured)."""

        original_filters_delete_flag = java_accessor.config.delete_filters_file
        original_trace_delete_flag = java_accessor.config.delete_trace_file
        object.__setattr__(java_accessor.config, "delete_filters_file", True)
        object.__setattr__(java_accessor.config, "delete_trace_file", True)
        caplog.set_level(logging.DEBUG)

        original_unlink = Path.unlink

        def mock_unlink_filters(self: Path) -> None:
            if self == java_accessor.filters_file or self == java_accessor.output_path:
                raise OSError(f"Simulated unlink error for {self}")
            original_unlink(self)

        mocker.patch("pathlib.Path.unlink", mock_unlink_filters)
        java_accessor.run_with_trace({"filter.*"})

        assert "Failed to delete filters file" in caplog.text
        assert "Failed to delete trace file" in caplog.text

        object.__setattr__(java_accessor.config, "delete_filters_file", original_filters_delete_flag)
        object.__setattr__(java_accessor.config, "delete_trace_file", original_trace_delete_flag)

    def test_filters_file_delete_error_after_crash(
        self, java_accessor: SimpleJavaAccessor, mock_popen: MagicMock, mocker: MockerFixture, caplog: LogCaptureFixture
    ) -> None:
        """Test warning log if deleting the filters file fails (when configured)."""
        filters_to_write = {"filter.*"}
        original_filters_delete_flag = java_accessor.config.delete_filters_file
        object.__setattr__(java_accessor.config, "delete_filters_file", True)
        invalid_agent_path = "/this/path/does/not/exist/agent.jar"

        try:
            object.__setattr__(java_accessor.config, "agent_jar_path", invalid_agent_path)
            java_accessor.agent_path = Path(invalid_agent_path)
        except Exception as e:
            pytest.fail(f"Failed to set invalid agent_jar_path for test: {e}")

        caplog.set_level(logging.DEBUG)

        original_unlink = Path.unlink
        filters_file_path = java_accessor.filters_file

        def mock_unlink_filters(self: Path) -> None:
            if self == filters_file_path:
                raise OSError(f"Simulated unlink error for {self}")
            original_unlink(self)

        mocker.patch("pathlib.Path.unlink", mock_unlink_filters)

        java_accessor.run_with_trace(filters_to_write)

        assert "Failed to delete filters file" in caplog.text

        object.__setattr__(java_accessor.config, "delete_filters_file", original_filters_delete_flag)

    def test_process_timeout(
        self, java_accessor: SimpleJavaAccessor, mock_popen: MagicMock, mocker: MockerFixture, caplog: LogCaptureFixture
    ) -> None:
        """Test handling of subprocess timeout."""
        caplog.set_level(logging.ERROR)
        mock_proc = mock_popen.return_value

        mock_proc.wait.side_effect = [
            subprocess.TimeoutExpired(cmd="fake", timeout=10),
            subprocess.TimeoutExpired(cmd="fake", timeout=5),
        ]

        trace = java_accessor.run_with_trace({"filter.*"})
        assert "Subprocess timed out after" in caplog.text
        assert "Terminating..." in caplog.text
        mock_proc.terminate.assert_called_once()
        assert "Subprocess did not terminate gracefully. Killing..." in caplog.text
        mock_proc.kill.assert_called_once()
        assert "Subprocess terminated due to timeout." in caplog.text
        assert trace == []

    def test_process_non_zero_exit(
        self, java_accessor: SimpleJavaAccessor, mock_popen: MagicMock, caplog: LogCaptureFixture
    ) -> None:
        """Test warning log for non-zero exit code."""
        caplog.set_level(logging.WARNING)
        mock_proc = mock_popen.return_value
        mock_proc.wait.return_value = 1
        java_accessor.run_with_trace({"filter.*"})

        assert "Test subprocess exited with non-zero code: 1." in caplog.text

    def test_subprocess_monitoring_error(
        self, java_accessor: SimpleJavaAccessor, mock_popen: MagicMock, mocker: MockerFixture, caplog: LogCaptureFixture
    ) -> None:
        """Test handling of errors during subprocess stream monitoring."""
        caplog.set_level(logging.ERROR)

        mocker.patch("threading.Thread.start", side_effect=RuntimeError("Thread start failed"))
        mock_proc = mock_popen.return_value
        mock_proc.poll.return_value = None
        trace = java_accessor.run_with_trace({"filter.*"})

        assert "Error executing or monitoring subprocess: Thread start failed" in caplog.text

        mock_proc.kill.assert_called_once()
        assert trace == []

    def test_trace_command_generation_error(
        self, java_accessor: SimpleJavaAccessor, mock_popen: MagicMock, mocker: MockerFixture, caplog: LogCaptureFixture
    ) -> None:
        """Test error handling if writing the filters file fails."""
        caplog.set_level(logging.ERROR)

        original_open = open

        def mock_open_fail_filters(path: str, mode: str, encoding: str = "utf-8") -> Any:
            if Path(path) == java_accessor.filters_file and mode == "w":
                raise Exception("Simulated filters file write error")
            return original_open(path, mode, encoding=encoding)

        mocker.patch("builtins.open", side_effect=mock_open_fail_filters)

        trace = java_accessor.run_with_trace({"filter.*"})

        assert trace == []
        assert "Unexpected error preparing trace command" in caplog.text
        mock_popen.assert_not_called()

    def test_pipe_closing_error(
        self, java_accessor: SimpleJavaAccessor, mock_popen: MagicMock, caplog: LogCaptureFixture
    ) -> None:
        """Test warning logs if reading from or closing subprocess streams fails."""
        mock_proc = mock_popen.return_value

        def mock_readline_fail(*args: Any, **kwargs: Any) -> None:
            raise IOError("Simulated readline error")

        assert isinstance(mock_proc.stdout, MagicMock), "stdout should be a MagicMock"
        assert isinstance(mock_proc.stderr, MagicMock), "stderr should be a MagicMock"
        mock_proc.stdout.readline.side_effect = mock_readline_fail
        mock_proc.stderr.readline.side_effect = mock_readline_fail

        def mock_close_fail(*args: Any, **kwargs: Any) -> None:
            raise OSError("Simulated pipe close error")

        mock_proc.stdout.close = mock_close_fail
        mock_proc.stderr.close = mock_close_fail

        caplog.set_level(logging.DEBUG)

        java_accessor.run_with_trace({"filter.*"})

        assert "Error reading subprocess stream: Simulated readline error" in caplog.text
        assert "Failed to close subprocess stream." in caplog.text


@pytest.mark.parametrize("loaded_config", [lazy_fixture("maven_config_dict")], indirect=True)
class TestSimpleJavaAccessorFileManagement:

    @pytest.fixture(autouse=True)
    def setup_files(
        self, java_accessor: SimpleJavaAccessor, tmp_path: Path, mocker: MockerFixture
    ) -> Generator[Any, Any, Any]:
        """Setup dummy trace files for merging tests."""
        self.accessor = java_accessor
        self.trace_dir = java_accessor.output_path.parent
        self.base_name = java_accessor.output_path.stem
        self.suffix = java_accessor.output_path.suffix

        p1 = self.trace_dir / f"{self.base_name}_p1{self.suffix}"
        with open(p1, "w") as f:
            json.dump(["a.A.m1()V", "b.B.m2()I", "a.A.m1()V"], f)

        p2 = self.trace_dir / f"{self.base_name}_p2{self.suffix}"
        with open(p2, "w") as f:
            json.dump(["c.C.m3()Z", "b.B.m2()I"], f)

        p_empty = self.trace_dir / f"{self.base_name}_empty{self.suffix}"
        p_empty.touch()

        p_invalid = self.trace_dir / f"{self.base_name}_invalid{self.suffix}"
        with open(p_invalid, "w") as f:
            f.write("[not valid json")

        p_object = self.trace_dir / f"{self.base_name}_object{self.suffix}"
        with open(p_object, "w") as f:
            json.dump({"key": "value"}, f)

        p_io_err = self.trace_dir / f"{self.base_name}_io_err{self.suffix}"
        with open(p_io_err, "w") as f:
            f.write("['IO Error']")

        p_exception = self.trace_dir / f"{self.base_name}_exception{self.suffix}"
        with open(p_exception, "w") as f:
            f.write("['Exception']")

        self.temp_files = [p1, p2, p_empty, p_invalid, p_object, p_io_err, p_exception]

        yield

    def test_files_deletion(
        self, java_accessor: SimpleJavaAccessor, mock_popen: MagicMock, caplog: LogCaptureFixture, mocker: MockerFixture
    ) -> None:
        """Test that the filters file deletion is logged when configured."""
        object.__setattr__(self.accessor.config, "delete_filters_file", True)
        object.__setattr__(self.accessor.config, "delete_trace_file", True)
        caplog.set_level(logging.DEBUG)
        original_open = open

        def mock_open(path: str, *args: Any, **kwargs: Any) -> Any:
            path = str(path)
            print(path)
            if "io_err" in path:
                raise IOError("Simulated IO error")
            elif "exception" in path:
                raise Exception("Simulated generic exception")
            return original_open(path, *args, **kwargs)

        mocker.patch("builtins.open", mock_open)
        trace = self.accessor.run_with_trace({"filter.*"})
        expected_trace = sorted(["a.A.m1()V", "b.B.m2()I", "c.C.m3()Z"])

        assert trace == expected_trace
        assert "Deleted empty temporary trace file" in caplog.text
        assert "Deleted temporary trace file" in caplog.text
        assert not self.temp_files[0].exists()
        assert not self.temp_files[1].exists()
        assert not self.temp_files[2].exists()
        assert not self.temp_files[4].exists()
        assert "Cleaned up filters file" in caplog.text
        assert "Cleaned up trace file" in caplog.text

    def test_file_deletion_after_crash(
        self, java_accessor: SimpleJavaAccessor, mock_popen: MagicMock, mocker: MockerFixture, caplog: LogCaptureFixture
    ) -> None:
        """Test warning log if deleting the filters file fails (when configured)."""
        filters_to_write = {"filter.*"}
        original_filters_delete_flag = java_accessor.config.delete_filters_file
        object.__setattr__(java_accessor.config, "delete_filters_file", True)
        invalid_agent_path = "/this/path/does/not/exist/agent.jar"

        try:
            object.__setattr__(java_accessor.config, "agent_jar_path", invalid_agent_path)
            java_accessor.agent_path = Path(invalid_agent_path)
        except Exception as e:
            pytest.fail(f"Failed to set invalid agent_jar_path for test: {e}")

        caplog.set_level(logging.DEBUG)

        java_accessor.run_with_trace(filters_to_write)

        assert "Cleaned up filters file" in caplog.text

        object.__setattr__(java_accessor.config, "delete_filters_file", original_filters_delete_flag)

    def test_merge_success(self, mock_popen: MagicMock, caplog: LogCaptureFixture, mocker: MockerFixture) -> None:
        """Test successful merging of multiple trace files."""
        caplog.set_level(logging.INFO)
        original_open = open

        def mock_open(path: str, *args: Any, **kwargs: Any) -> Any:
            path = str(path)
            print(path)
            if "io_err" in path:
                raise IOError("Simulated IO error")
            elif "exception" in path:
                raise Exception("Simulated generic exception")
            return original_open(path, *args, **kwargs)

        mocker.patch("builtins.open", mock_open)
        trace = self.accessor.run_with_trace({"filter.*"})
        expected_trace = sorted(["a.A.m1()V", "b.B.m2()I", "c.C.m3()Z"])

        assert trace == expected_trace
        assert f"Found {len(self.temp_files)} temporary trace files" in caplog.text
        assert f"Successfully merged 2 trace files ({len(expected_trace)} unique methods)" in caplog.text
        assert "Skipping empty temporary trace file" in caplog.text
        assert "Failed to decode JSON from temporary trace file" in caplog.text
        assert "Skipping invalid trace file (not a list)" in caplog.text
        assert "Failed to read temporary trace file" in caplog.text
        assert "Unexpected error processing temporary trace file" in caplog.text
        assert self.accessor.output_path.exists()
        with open(self.accessor.output_path, "r") as f:
            final_data = json.load(f)
            assert final_data == expected_trace

    def test_merge_keep_temp_files(self, mock_popen: MagicMock) -> None:
        """Test merging when configured to keep temporary files."""

        object.__setattr__(self.accessor.config, "delete_temp_trace_files", False)

        self.accessor.run_with_trace({"filter.*"})

        assert self.temp_files[0].exists()
        assert self.temp_files[1].exists()
        assert self.temp_files[2].exists()

        object.__setattr__(self.accessor.config, "delete_temp_trace_files", True)

    def test_merge_no_temp_files_found(
        self, mock_popen: MagicMock, mocker: MockerFixture, caplog: LogCaptureFixture
    ) -> None:
        """Test behavior when no temporary trace files are found."""
        caplog.set_level(logging.WARNING)
        mocker.patch("glob.glob", return_value=[])

        trace = self.accessor.run_with_trace({"filter.*"})

        assert trace == []
        assert "No temporary trace files found to merge." in caplog.text
        assert self.accessor.output_path.exists()
        with open(self.accessor.output_path, "r") as f:
            assert json.load(f) == []
