from surf.core.report import Severity


def convert_sonar_severity(self, sonar_severity: str) -> Severity:
    sev = sonar_severity.lower()
    if sev == "blocker":
        return "Critical"
    if sev == "critical":
        return "High"
    if sev == "major":
        return "Medium"
    if sev == "minor":
        return "Low"
    if sev in {"high", "medium", "low"}:
        return sev.capitalize()
    return "Info"
