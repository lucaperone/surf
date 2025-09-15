from enum import Enum

from surf.utils.qol import clamp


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
        return self.to_int() > other.to_int()

    def __lt__(self, other: object) -> bool:
        if isinstance(other, str):
            other = Severity.from_string(other)
        elif not isinstance(other, Severity):
            return NotImplemented
        return self.to_int() < other.to_int()

    def __ge__(self, other: object) -> bool:
        if isinstance(other, str):
            other = Severity.from_string(other)
        elif not isinstance(other, Severity):
            return NotImplemented
        return self.to_int() >= other.to_int()

    def __le__(self, other: object) -> bool:
        if isinstance(other, str):
            other = Severity.from_string(other)
        elif not isinstance(other, Severity):
            return NotImplemented
        return self.to_int() <= other.to_int()

    def __eq__(self, other: object) -> bool:
        if isinstance(other, str):
            other = Severity.from_string(other)
        elif not isinstance(other, Severity):
            return False
        return self.to_int() == other.to_int()

    def __add__(self, other: object) -> "Severity":
        if not isinstance(other, int):
            return NotImplemented
        return self.from_int(clamp(self.to_int() + other, 0, 4))

    def __sub__(self, other: object) -> "Severity":
        if not isinstance(other, int):
            return NotImplemented
        return self.from_int(clamp(self.to_int() - other, 0, 4))

    def to_int(self) -> int:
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
    def from_int(cls, value: int) -> "Severity":
        """Convert integer to Severity"""
        if value >= 4:
            return cls.CRITICAL
        if value == 3:
            return cls.HIGH
        if value == 2:
            return cls.MEDIUM
        if value == 1:
            return cls.LOW
        return cls.INFO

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
