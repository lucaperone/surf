import uuid
from typing import List

import pytest

from surf.core.report import SurfReport, Warning, WarningPrediction


def test_warning_validation() -> None:
    """Test that the Warning model enforces data type and constraint validation."""
    with pytest.raises(ValueError):
        Warning(
            tool="Bandit",
            file="test.py",
            line="abc",  # Invalid line number
            message="Test warning",
            severity="High",
            cwe="123",
            confidence="High",
            rule_id="B101",
        )

    warning = Warning(
        tool="Bandit",
        file="test.py",
        line=10,
        message="Test warning",
        severity="High",
        cwe="123",
        confidence="High",
        rule_id="B101",
    )
    assert warning.line == 10


def test_warning_unique_id() -> None:
    """Test that each Warning instance has a unique UUID."""
    warning1 = Warning(
        tool="Bandit",
        file="test.py",
        line=10,
        message="Test warning",
        severity="High",
        cwe="123",
        confidence="High",
        rule_id="B101",
    )
    warning2 = Warning(
        tool="Bandit",
        file="test.py",
        line=10,
        message="Test warning",
        severity="High",
        cwe="123",
        confidence="High",
        rule_id="B101",
    )
    assert warning1.id != warning2.id
    assert isinstance(warning1.id, uuid.UUID)


def test_warning_fpm_score_validation() -> None:
    """Test the fpm_score property's validation."""
    warning = Warning(
        tool="Bandit",
        file="test.py",
        line=10,
        message="Test warning",
        severity="High",
        cwe="123",
        confidence="High",
        rule_id="B101",
    )

    warning.fpm_score = 0.5
    assert warning.fpm_score == 0.5

    with pytest.raises(ValueError):
        warning.fpm_score = 1.5

    with pytest.raises(ValueError):
        warning.fpm_score = -0.5


def test_surf_report_warnings_setter() -> None:
    """Test setting warnings in SurfReport."""
    warning1 = Warning(tool="Bandit", file="test.py", line=1, message="Warning 1")
    warning2 = Warning(tool="Semgrep", file="test2.py", line=2, message="Warning 2")
    report = SurfReport(warnings=[warning1, warning2])

    assert len(report.warnings) == 2
    assert report.warnings[warning1.id] == warning1
    assert report.warnings[warning2.id] == warning2


def test_warning_id_immutability() -> None:
    """Test that the 'id' attribute of a Warning instance cannot be modified."""
    warning = Warning(
        tool="Bandit",
        file="test.py",
        line=10,
        message="Test warning",
        severity="High",
        cwe="123",
        confidence="High",
        rule_id="B101",
    )
    initial_id = warning.id

    with pytest.raises(AttributeError, match="Cannot change the 'id' attribute."):
        warning.id = uuid.uuid4()  # Attempt to modify the 'id'

    assert warning.id == initial_id  # Ensure the 'id' remains unchanged


def test_warning_fpm_individual_scores() -> None:
    """Test the fpm_individual_scores attribute."""
    warning = Warning(tool="Bandit", file="test.py", line=10, message="Test warning")
    scores: List[WarningPrediction] = [
        {"name": "model1", "weight": 0.5, "score": 0.8},
        {"name": "model2", "weight": 0.5, "score": 0.6},
    ]
    warning.fpm_individual_scores = scores
    assert warning.fpm_individual_scores == scores


def test_surf_report_empty_initialization() -> None:
    """Test SurfReport initialization with an empty list."""
    report = SurfReport()
    assert len(report.warnings) == 0


def test_surf_report_invalid_setter() -> None:
    """Test SurfReport warnings setter with invalid input."""
    report = SurfReport()
    with pytest.raises(AttributeError):
        report.warnings = {"invalid": "input"}  # type: ignore


def test_warning_initialization_with_kwargs() -> None:
    """Test Warning initialization with keyword arguments."""
    warning = Warning(
        tool="Bandit",
        file="test.py",
        line=10,
        message="Test warning",
        severity="High",
        cwe="123",
        confidence="High",
        rule_id="B101",
        tags=["tag1", "tag2"],
        extra={"key": "value"},
    )
    assert warning.tool == "Bandit"
    assert warning.file == "test.py"
    assert warning.line == 10
    assert warning.message == "Test warning"
    assert warning.severity == "High"
    assert warning.tags == ["tag1", "tag2"]
    assert warning.extra == {"key": "value"}
