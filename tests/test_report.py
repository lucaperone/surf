import uuid
from datetime import datetime
from typing import List

import pytest
from pydantic import ValidationError

from surf.core.report import SurfReport, Warning, WarningPrediction


def test_warning_validation() -> None:
    """Test that the Warning model enforces data type and constraint validation."""
    with pytest.raises(ValueError):
        Warning(
            title="Example Warning",
            file_path="example.py",
            line_number="INVALID LINE NUMBER",
            description="A test warning.",
            scanner="TestScanner",
            date=datetime.now(),
        )

    warning = Warning(
        title="Example Warning",
        file_path="example.py",
        line_number=10,
        description="A test warning.",
        scanner="TestScanner",
        date=datetime.now(),
    )
    assert warning.line_number == 10


def test_warning_id_immutability() -> None:
    """Test that the 'id' attribute of a Warning instance cannot be modified."""
    warning = Warning(
        title="Example Warning",
        file_path="example.py",
        line_number=10,
        description="A test warning.",
        scanner="TestScanner",
        date=datetime.now(),
    )
    initial_id = warning.unique_id

    with pytest.raises(AttributeError, match="Cannot change the 'unique_id' attribute."):
        warning.unique_id = uuid.uuid4()

    assert warning.unique_id == initial_id


def test_warning_unique_id() -> None:
    """Test that each Warning instance has a unique UUID."""
    warning1 = Warning(
        title="Example Warning",
        file_path="example.py",
        line_number=10,
        description="A test warning.",
        scanner="TestScanner",
        date=datetime.now(),
    )
    warning2 = Warning(
        title="Example Warning",
        file_path="example.py",
        line_number=10,
        description="A test warning.",
        scanner="TestScanner",
        date=datetime.now(),
    )
    assert warning1.unique_id != warning2.unique_id
    assert isinstance(warning1.unique_id, uuid.UUID)


def test_warning_fpm_score_validation() -> None:
    """Test the fpm_score property's validation."""
    warning = Warning(
        title="Example Warning",
        file_path="example.py",
        line_number=10,
        description="A test warning.",
        scanner="TestScanner",
        date=datetime.now(),
        fpm_score=0.0,
    )

    warning.fpm_score = 0.5
    assert warning.fpm_score == 0.5

    with pytest.raises(ValueError):
        warning.fpm_score = 1.5

    with pytest.raises(ValueError):
        warning.fpm_score = -0.5


def test_surf_report_warnings_setter() -> None:
    """Test setting warnings in SurfReport."""
    warning1 = Warning(
        title="Example Warning 1",
        file_path="example1.py",
        line_number=1,
        description="A test warning 1.",
        scanner="TestScanner1",
        date=datetime.now(),
    )
    warning2 = Warning(
        title="Example Warning 2",
        file_path="example2.py",
        line_number=2,
        description="A test warning 2.",
        scanner="TestScanner2",
        date=datetime.now(),
    )
    report = SurfReport(warnings=[warning1, warning2])

    assert len(report.warnings) == 2
    assert report.warnings[0] == warning1
    assert report.warnings[1] == warning2


def test_warning_fpm_individual_scores() -> None:
    """Test the fpm_individual_scores attribute."""
    warning = Warning(
        title="Example Warning",
        file_path="example.py",
        line_number=10,
        description="A test warning.",
        scanner="TestScanner",
        date=datetime.now(),
    )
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
        report.warnings = []

    with pytest.raises(ValidationError):
        SurfReport({"invalid": "input"})  # type: ignore
