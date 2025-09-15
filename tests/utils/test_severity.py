import pytest

from surf.utils.severity import Severity


class TestSeverity:
    def test_ordering(self) -> None:
        assert Severity.CRITICAL > Severity.HIGH
        assert Severity.HIGH > Severity.MEDIUM
        assert Severity.MEDIUM > Severity.LOW
        assert Severity.LOW > Severity.INFO
        assert Severity.CRITICAL >= Severity.CRITICAL
        assert Severity.INFO <= Severity.LOW
        assert not (Severity.LOW > Severity.HIGH)
        assert not (Severity.INFO > Severity.CRITICAL)

    def test_ordering_with_strings(self) -> None:
        assert Severity.CRITICAL > "High"
        assert Severity.HIGH < "Critical"
        assert Severity.MEDIUM >= "major"
        assert Severity.LOW <= "minor"
        assert Severity.INFO < "Low"
        assert Severity.MEDIUM == "major"
        assert Severity.CRITICAL == "blocker"
        assert Severity.LOW == "minor"
        assert Severity.HIGH == "high"
        assert Severity.INFO == "info"

    def test_equality(self) -> None:
        assert Severity.CRITICAL == Severity.CRITICAL
        assert Severity.HIGH != Severity.LOW
        assert Severity.INFO == "Info"
        assert Severity.LOW != "High"
        assert not (Severity.MEDIUM == "Low")
        assert Severity.INFO != object()
        assert not (Severity.INFO == object())

    def test_from_string(self) -> None:
        assert Severity.from_string("blocker") == Severity.CRITICAL
        assert Severity.from_string("critical") == Severity.CRITICAL
        assert Severity.from_string("major") == Severity.MEDIUM
        assert Severity.from_string("minor") == Severity.LOW
        assert Severity.from_string("high") == Severity.HIGH
        assert Severity.from_string("medium") == Severity.MEDIUM
        assert Severity.from_string("low") == Severity.LOW
        assert Severity.from_string("info") == Severity.INFO
        assert Severity.from_string("unknown") == Severity.INFO

    def test_to_int(self) -> None:
        assert Severity.CRITICAL.to_int() == 4
        assert Severity.HIGH.to_int() == 3
        assert Severity.MEDIUM.to_int() == 2
        assert Severity.LOW.to_int() == 1
        assert Severity.INFO.to_int() == 0

    def test_invalid_comparison(self) -> None:
        with pytest.raises(TypeError):
            _ = Severity.CRITICAL > object()
        with pytest.raises(TypeError):
            _ = Severity.HIGH < object()
        with pytest.raises(TypeError):
            _ = Severity.MEDIUM >= object()
        with pytest.raises(TypeError):
            _ = Severity.LOW <= object()

    def test_add(self) -> None:
        assert Severity.LOW + 1 == Severity.MEDIUM
        assert Severity.MEDIUM + 2 == Severity.CRITICAL
        assert Severity.HIGH + 10 == Severity.CRITICAL
        assert Severity.CRITICAL + 1 == Severity.CRITICAL

    def test_sub(self) -> None:
        assert Severity.LOW - 1 == Severity.INFO
        assert Severity.MEDIUM - 2 == Severity.INFO
        assert Severity.INFO - 1 == Severity.INFO
        assert Severity.INFO - 10 == Severity.INFO

    def test_from_int(self) -> None:
        assert Severity.from_int(4) == Severity.CRITICAL
        assert Severity.from_int(3) == Severity.HIGH
        assert Severity.from_int(2) == Severity.MEDIUM
        assert Severity.from_int(1) == Severity.LOW
        assert Severity.from_int(0) == Severity.INFO
        assert Severity.from_int(-1) == Severity.INFO
        assert Severity.from_int(99) == Severity.CRITICAL
