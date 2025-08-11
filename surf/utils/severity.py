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

    def __gt__(self, value: str) -> bool:
        return convert_severity_int(self) > convert_severity_int(Severity(value))

    def __lt__(self, value: str) -> bool:
        return convert_severity_int(self) < convert_severity_int(Severity(value))


def convert_import_severity(severity: str) -> Severity:
    sev = severity.lower()
    if sev == "blocker":
        return Severity.CRITICAL
    if sev == "critical":
        return Severity.CRITICAL
    if sev == "major":
        return Severity.MEDIUM
    if sev == "minor":
        return Severity.LOW
    if sev in {"high", "medium", "low"}:
        return Severity[sev.upper()]
    return Severity.INFO


def convert_severity_int(severity: Severity) -> int:
    if severity == Severity.CRITICAL:
        return 4
    if severity == Severity.HIGH:
        return 3
    if severity == Severity.MEDIUM:
        return 2
    if severity == Severity.LOW:
        return 1
    return 0
