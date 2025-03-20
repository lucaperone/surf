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
