import pytest

from surf.utils.severity import Severity, convert_import_severity, convert_severity_int


def test_sonar_severity_conversions() -> None:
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


def test_severity_int_conversions() -> None:
    assert convert_severity_int(Severity.CRITICAL) == 4
    assert convert_severity_int(Severity.HIGH) == 3
    assert convert_severity_int(Severity.MEDIUM) == 2
    assert convert_severity_int(Severity.LOW) == 1
    assert convert_severity_int(Severity.INFO) == 0
    assert convert_severity_int(None) == 0  # type: ignore
    assert convert_severity_int(42) == 0  # type: ignore
