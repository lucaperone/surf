# Inconsistent sources
# https://github.com/DefectDojo/django-DefectDojo/blob/00773380c60b52d7f86e81612a3bc09f40e8e92e/dojo/tools/sonarqube/sonarqube_restapi_json.py#L236
# https://github.com/DefectDojo/django-DefectDojo/blob/00773380c60b52d7f86e81612a3bc09f40e8e92e/dojo/tools/api_sonarqube/importer.py#L360
# https://github.com/DefectDojo/django-DefectDojo/blob/00773380c60b52d7f86e81612a3bc09f40e8e92e/dojo/tools/sonarqube/soprasteria_helper.py#L13
from enum import Enum


class Severity(str, Enum):
    INFO = "Info"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

    def __gt__(self, other: object) -> bool:
        if isinstance(other, str):
            other = Severity.from_string(other)
        elif not isinstance(other, Severity):
            return NotImplemented
        return self._to_int() > other._to_int()

    def __lt__(self, other: object) -> bool:
        if isinstance(other, str):
            other = Severity.from_string(other)
        elif not isinstance(other, Severity):
            return NotImplemented
        return self._to_int() < other._to_int()

    def __ge__(self, other: object) -> bool:
        if isinstance(other, str):
            other = Severity.from_string(other)
        elif not isinstance(other, Severity):
            return NotImplemented
        return self._to_int() >= other._to_int()

    def __le__(self, other: object) -> bool:
        if isinstance(other, str):
            other = Severity.from_string(other)
        elif not isinstance(other, Severity):
            return NotImplemented
        return self._to_int() <= other._to_int()

    def __eq__(self, other: object) -> bool:
        if isinstance(other, str):
            other = Severity.from_string(other)
        elif not isinstance(other, Severity):
            return False
        return self._to_int() == other._to_int()

    def _to_int(self) -> int:
        """Convert severity to integer for comparison"""
        if self is Severity.CRITICAL:
            return 4
        if self is Severity.HIGH:
            return 3
        if self is Severity.MEDIUM:
            return 2
        if self is Severity.LOW:
            return 1
        return 0

    @classmethod
    def from_string(cls, value: str) -> "Severity":
        """Convert string to Severity, handling case variations and aliases"""
        sev = value.lower()
        if sev == "blocker":
            return cls.CRITICAL
        if sev == "critical":
            return cls.CRITICAL
        if sev == "major":
            return cls.MEDIUM
        if sev == "minor":
            return cls.LOW
        if sev in {"high", "medium", "low"}:
            return cls[sev.upper()]
        return cls.INFO
