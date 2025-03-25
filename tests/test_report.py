import uuid
from datetime import datetime
from typing import Dict

import pytest
from pydantic import ValidationError

from surf.core.report import SurfReport, SurfWarning, SurfWarningPrediction


class TestSurfWarning:
    def test_warning_validation(self) -> None:
        """Test that the SurfWarning model enforces data type and constraint validation."""
        with pytest.raises(ValueError):
            SurfWarning(
                title="Example SurfWarning",
                file_path="example.py",
                line_number="INVALID LINE NUMBER",
                description="A test warning.",
                scanner="TestScanner",
                date=datetime.now(),
            )

        warning = SurfWarning(
            title="Example SurfWarning",
            file_path="example.py",
            line_number=10,
            description="A test warning.",
            scanner="TestScanner",
            date=datetime.now(),
        )
        assert warning.line_number == 10

    def test_warning_id_immutability(self) -> None:
        """Test that the 'id' attribute of a SurfWarning instance cannot be modified."""
        warning = SurfWarning(
            title="Example SurfWarning",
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

    def test_warning_unique_id(self) -> None:
        """Test that each SurfWarning instance has a unique UUID."""
        warning1 = SurfWarning(
            title="Example SurfWarning",
            file_path="example.py",
            line_number=10,
            description="A test warning.",
            scanner="TestScanner",
            date=datetime.now(),
        )
        warning2 = SurfWarning(
            title="Example SurfWarning",
            file_path="example.py",
            line_number=10,
            description="A test warning.",
            scanner="TestScanner",
            date=datetime.now(),
        )
        assert warning1.unique_id != warning2.unique_id
        assert isinstance(warning1.unique_id, uuid.UUID)

    def test_warning_fpm_score_validation(self) -> None:
        """Test the fpm_score property's validation."""
        warning = SurfWarning(
            title="Example SurfWarning",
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

    def test_warning_fpm_individual_scores(self) -> None:
        """Test the fpm_individual_scores attribute."""
        warning = SurfWarning(
            title="Example SurfWarning",
            file_path="example.py",
            line_number=10,
            description="A test warning.",
            scanner="TestScanner",
            date=datetime.now(),
        )
        scores: Dict[str, SurfWarningPrediction] = {
            "model1": {"weight": 0.5, "score": 0.8},
            "model2": {"weight": 0.5, "score": 0.6},
        }
        warning.fpm_individual_scores = scores
        assert warning.fpm_individual_scores == scores

    def test_setting_invalid_fpm_score(self) -> None:
        """Test setting an invalid fpm_score."""
        with pytest.raises(ValueError):
            warning = SurfWarning(
                title="Example SurfWarning",
                file_path="example.py",
                line_number=10,
                description="A test warning.",
                scanner="TestScanner",
                date=datetime.now(),
                fpm_score=2.0,
            )

        warning = SurfWarning(
            title="Example SurfWarning",
            file_path="example.py",
            line_number=10,
            description="A test warning.",
            scanner="TestScanner",
            date=datetime.now(),
        )
        with pytest.raises(ValueError):
            warning.fpm_score = 2.0
        assert warning.fpm_score is None


class TestReport:
    def test_surf_report_warnings_setter(self) -> None:
        """Test setting warnings in SurfReport."""
        warning1 = SurfWarning(
            title="Example SurfWarning 1",
            file_path="example1.py",
            line_number=1,
            description="A test warning 1.",
            scanner="TestScanner1",
            date=datetime.now(),
        )
        warning2 = SurfWarning(
            title="Example SurfWarning 2",
            file_path="example2.py",
            line_number=2,
            description="A test warning 2.",
            scanner="TestScanner2",
            date=datetime.now(),
        )
        report = SurfReport(title="Title", warnings=[warning1, warning2])
        report.title = "New title"

        assert len(report.warnings) == 2
        assert report.warnings[0] == warning1
        assert report.warnings[1] == warning2

    def test_surf_report_empty_initialization(self) -> None:
        """Test SurfReport initialization with an empty list."""
        report = SurfReport(title="Empty report")
        assert len(report.warnings) == 0

    def test_surf_report_invalid_setter(self) -> None:
        """Test SurfReport warnings setter with invalid input."""
        report = SurfReport(title="Empty report")
        with pytest.raises(AttributeError):
            report.warnings = []

        with pytest.raises(ValidationError):
            SurfReport({"invalid": "input"})  # type: ignore
