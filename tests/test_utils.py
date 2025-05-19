from pathlib import Path
from typing import Any

import pytest
from pytest_mock import MockerFixture

from surf.core.report import Severity
from surf.utils.conversions import (
    convert_csv_boolean,
    convert_import_severity,
    convert_severity_int,
)
from surf.utils.file_handlers import get_filename, load_json
from surf.utils.qol import clamp
from surf.utils.regex import get_effective_prefixes, is_covered
from tests.utils import create_temp_file


class TestConversions:
    def test_sonar_severity_conversions(self) -> None:
        assert convert_import_severity("BLOCKER") == Severity.CRITICAL
        assert convert_import_severity("CritiCal") == Severity.CRITICAL
        assert convert_import_severity("High") == Severity.HIGH
        assert convert_import_severity("major") == Severity.MEDIUM
        assert convert_import_severity("mediuM") == Severity.MEDIUM
        assert convert_import_severity("MiNOR") == Severity.LOW
        assert convert_import_severity("LOW") == Severity.LOW
        assert convert_import_severity("inFO") == Severity.INFO
        assert convert_import_severity("INVALID") == Severity.INFO

        with pytest.raises(AttributeError):
            convert_import_severity(42)  # type: ignore
        with pytest.raises(AttributeError):
            convert_import_severity(None)  # type: ignore

    def test_severity_int_conversions(self) -> None:
        assert convert_severity_int(Severity.CRITICAL) == 4
        assert convert_severity_int(Severity.HIGH) == 3
        assert convert_severity_int(Severity.MEDIUM) == 2
        assert convert_severity_int(Severity.LOW) == 1
        assert convert_severity_int(Severity.INFO) == 0
        assert convert_severity_int(None) == 0  # type: ignore
        assert convert_severity_int(42) == 0  # type: ignore

    def test_csv_boolean_conversions(self) -> None:
        assert convert_csv_boolean(True) == "TRUE"
        assert convert_csv_boolean(False) == "FALSE"
        assert convert_csv_boolean("true") == "TRUE"
        assert convert_csv_boolean("false") == "FALSE"
        assert convert_csv_boolean("TRUE") == "TRUE"
        assert convert_csv_boolean("FALSE") == "FALSE"
        assert convert_csv_boolean("True") == "TRUE"
        assert convert_csv_boolean("False") == "FALSE"
        assert convert_csv_boolean("trUe") == "TRUE"
        assert convert_csv_boolean("fAlsE") == "FALSE"
        assert convert_csv_boolean(None) is None
        assert convert_csv_boolean("invalid") is None
        assert convert_csv_boolean(42) is None  # type: ignore


class TestFileHandlers:
    def test_get_filename_simple(self) -> None:
        """Tests getting the filename from a simple path."""
        assert get_filename("file.txt") == "file.txt"

    def test_get_filename_complex(self) -> None:
        """Tests getting the filename from a complex path."""
        assert get_filename("/some/path/here/file.txt") == "file.txt"

    def test_get_filename_windows_path(self) -> None:
        """Tests getting the filename from a windows path."""
        assert get_filename("C:\\some\\path\\here\\file.txt") == "file.txt"

    def test_get_filename_no_path(self) -> None:
        """Tests getting the filename from a path that only contains the filename"""
        assert get_filename("file_name") == "file_name"

    class TestJSON:
        def test_load_json_valid(self, tmp_path: str) -> None:
            """Tests loading a valid JSON file."""
            tmp_file = create_temp_file('{"key": "value"}', tmp_path, "test_valid.json")
            result = load_json(tmp_file)
            assert result == {"key": "value"}

        def test_load_json_invalid_json(self, tmp_path: str) -> None:
            """Tests loading an invalid JSON file."""
            tmp_file = create_temp_file('{"key": "value",}', tmp_path, "test_invalid.json")
            result = load_json(tmp_file)
            assert result is None

        def test_load_json_non_existent_file(self) -> None:
            """Tests loading a non-existent file."""
            result = load_json("non_existent.json")
            assert result is None

        def test_load_json_empty_file(self, tmp_path: str) -> None:
            """Tests loading an empty file."""
            tmp_file = create_temp_file("", tmp_path, "test_empty.json")
            result = load_json(tmp_file)
            assert result is None

        def test_load_json_not_a_file(self, tmp_path: str) -> None:
            """Tests loading a directory instead of a file."""
            temp_dir = Path(tmp_path, "test_dir")
            temp_dir.mkdir(exist_ok=True)
            result = load_json(str(temp_dir))
            assert result is None

        def test_load_json_not_a_dict(self, tmp_path: str) -> None:
            """Tests loading a json file that does not contain a dict"""
            tmp_file = create_temp_file('"string"', tmp_path, "test_string.json")
            result = load_json(tmp_file)
            assert result is None

        def test_load_json_os_error(self, tmp_path: str, mocker: MockerFixture) -> None:
            """Tests handling of OSError during file opening."""

            def mock_open(config_path: str, mode: str, encoding: str) -> Any:
                raise OSError("Simulated OSError")

            tmp_file = create_temp_file('{"key": "value"}', tmp_path, "test_valid.json")
            mocker.patch("builtins.open", side_effect=mock_open)
            result = load_json(tmp_file)
            assert result is None


class TestQol:
    def test_clamp(self) -> None:
        """Tests the clamp function."""
        assert clamp(5, 0, 10) == 5
        assert clamp(-5, 0, 10) == 0
        assert clamp(15, 0, 10) == 10
        assert clamp(0, 0, 10) == 0
        assert clamp(10, 0, 10) == 10
        assert clamp(5.5, 0.0, 10.5) == 5.5
        assert clamp(-5.5, 0.5, 10.5) == 0.5
        assert clamp(15.5, 0.5, 10.5) == 10.5
        assert clamp(0.0, 0.5, 10.5) == 0.5
        assert clamp(10.5, 0.5, 10.5) == 10.5


class TestRegex:
    def test_get_effective_prefixes(self) -> None:
        """Tests the get_effective_prefixes function."""
        assert get_effective_prefixes("test.*") == {"test"}
        assert get_effective_prefixes("test.sub.*") == {"test.sub"}
        assert get_effective_prefixes("(test|example)\\..*") == {"test", "example"}
        assert get_effective_prefixes("(test|example.sub)\\..*") == {"test", "example.sub"}
        assert get_effective_prefixes("()\\..*") == {""}

    def test_is_covered(self) -> None:
        """Tests the is_covered function."""
        assert is_covered({"test"}, {"test"})
        assert is_covered({"test"}, {"test", "example"})
        assert not is_covered({"test"}, {"example"})
        assert not is_covered({"test", "example"}, {"example"})
        assert not is_covered({"test"}, set())
        assert is_covered(set(), set())
        assert is_covered(set(), {"test"})
