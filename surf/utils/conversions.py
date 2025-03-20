from surf.core.report import Severity


def convert_sonar_severity(sonar_severity: str) -> Severity:
    sev = sonar_severity.lower()
    if sev == "blocker":
        return Severity["CRITICAL"]
    if sev == "critical":
        return Severity["HIGH"]
    if sev == "major":
        return Severity["MEDIUM"]
    if sev == "minor":
        return Severity["LOW"]
    if sev in {"high", "medium", "low"}:
        return Severity[sev.upper()]
    return Severity["INFO"]


def convert_severity_int(severity: Severity) -> int:
    if severity == Severity["CRITICAL"]:
        return 4
    if severity == Severity["HIGH"]:
        return 3
    if severity == Severity["MEDIUM"]:
        return 2
    if severity == Severity["LOW"]:
        return 1
    return 0


def convert_csv_boolean(value: bool | str | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, str) and (value.lower() == "true" or value.lower() == "false"):
        return value.upper()
    return None
