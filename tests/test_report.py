import logging
import uuid
from datetime import datetime
from typing import Dict

import pytest
from pydantic import ValidationError
from pytest import LogCaptureFixture

from surf.core.report import SurfReport, SurfWarning, SurfWarningPrediction

logger = logging.getLogger(__name__)


class TestSurfWarning:
    def test_validation(self) -> None:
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
        with pytest.raises(ValueError):
            SurfWarning(
                title="Example SurfWarning",
                file_path="example.py",
                description="A test warning.",
                scanner="TestScanner",
                date=datetime.now(),
                fpm_score=1.5,
            )
        with pytest.raises(ValueError):
            SurfWarning(
                title="Example SurfWarning",
                file_path="example.py",
                description="A test warning.",
                scanner="TestScanner",
                date=datetime.now(),
                fpm_individual_scores={
                    "model1": {"weight": 0.5, "score": 1.2},
                },
            )
        with pytest.raises(ValueError):
            SurfWarning(
                title="Example SurfWarning",
                file_path="example.py",
                description="A test warning.",
                scanner="TestScanner",
                date=datetime.now(),
                fpm_individual_scores={
                    "model1": {"weight": 0.5},
                },
            )

    def test_immutable_id(self) -> None:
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

        with pytest.raises(ValidationError, match="unique_id\n  Instance is frozen"):
            warning.unique_id = uuid.uuid4()

        assert warning.unique_id == initial_id

    def test_unique_id(self) -> None:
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

    def test_fpm_individual_scores(self) -> None:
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
        for name, score in scores.items():
            warning.score(name, score["weight"], score["score"])
        assert warning.fpm_individual_scores == scores

    def test_skip_weightless_fpm(self, caplog: LogCaptureFixture) -> None:
        """Test that the fpm_individual_scores attribute can be skipped if weight is not provided."""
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
            "model3": {"weight": 0, "score": 0.1},
        }

        caplog.set_level(logging.WARNING)
        for name, score in scores.items():
            warning.score(name, score["weight"], score["score"])

        assert "Skipping 'model3' because weight is 0 or negative" in caplog.text
        assert warning.fpm_individual_scores == {
            "model1": {"weight": 0.5, "score": 0.8},
            "model2": {"weight": 0.5, "score": 0.6},
        }

    def test_compute_fpm_score(self, caplog: LogCaptureFixture) -> None:
        """Test the compute_fpm_score method."""
        warning = SurfWarning(
            title="Example SurfWarning",
            file_path="example.py",
            line_number=10,
            description="A test warning.",
            scanner="TestScanner",
            date=datetime.now(),
        )

        caplog.set_level(logging.WARNING)

        warning.compute_fpm_score()
        assert warning.fpm_score is None
        assert f"Warning '{warning.unique_id}' has no FPM scores to compute." in caplog.text

        scores: Dict[str, SurfWarningPrediction] = {
            "model1": {"weight": 0.5, "score": 0.8},
            "model2": {"weight": 0.5, "score": 0.6},
            "model3": {"weight": 10, "score": None},
        }

        for name, score in scores.items():
            warning.score(name, score["weight"], score["score"])
        warning.compute_fpm_score()

        assert warning.fpm_score == 0.7

        warning.fpm_individual_scores["model1"]["weight"] = 0.0
        warning.fpm_individual_scores["model2"]["weight"] = -2.0
        warning.compute_fpm_score()

        assert warning.fpm_score == 0.7
        assert f"Warning '{warning.unique_id}' has no valid weights or scores to compute FPM score." in caplog.text

    def test_flat_tags(self) -> None:
        """Test the flat_tags property."""
        warning = SurfWarning(
            title="Example SurfWarning",
            file_path="example.py",
            line_number=10,
            description="A test warning.",
            scanner="TestScanner",
            date=datetime.now(),
            tags={"cat1": ["tag1", "tag2"], "cat2": ["tag1"]},
        )
        assert warning.flat_tags == ["cat1:tag1", "cat1:tag2", "cat2:tag1"]


class TestSurfReport:
    def test_warnings_setter(self) -> None:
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

        assert len(report.warnings) == 2
        assert report.warnings[0] == warning1
        assert report.warnings[1] == warning2

    def test_empty_initialization(self) -> None:
        """Test SurfReport initialization with an empty list."""
        report = SurfReport(title="Empty report")
        assert len(report.warnings) == 0

    def test_immutable_title(self) -> None:
        """Test that the 'title' attribute of a SurfReport instance cannot be modified."""
        report = SurfReport(title="Initial Title")
        initial_title = report.title

        with pytest.raises(ValidationError, match="title\n  Instance is frozen"):
            report.title = "New Title"

        assert report.title == initial_title
