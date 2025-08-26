import hashlib
from datetime import datetime

from surf.core.report import SurfWarning
from surf.utils.severity import Severity
from surf.utils.snyk import fill_finding, get_warning_info
from surf.utils.typing import MatchedVulnerability


class TestGetWarningInfo:
    def test_basic(self) -> None:
        desc = "Some description\n## Remediation\nDo this"
        extra = {"vuln_id_from_tool": "VULN-123", "language": "Python", "packageName": "foo:1.0.0"}
        warning = SurfWarning(
            title="Example SurfWarning",
            description=desc,
            scanner="TestScanner",
            date=datetime.now(),
            extra=extra,
        )
        description, id, package, language = get_warning_info(warning)
        assert description == "Some description"
        assert id == "VULN-123"
        assert package == "foo"
        assert language == "Python"

    def test_no_vuln_id(self) -> None:
        desc = "desc2\n## Remediation\n..."
        extra = {"language": "Java", "packageName": "bar:2.0.0"}
        warning = SurfWarning(
            title="Example SurfWarning",
            description=desc,
            scanner="TestScanner",
            date=datetime.now(),
            extra=extra,
        )
        description, id, package, language = get_warning_info(warning)
        expected_id = hashlib.sha256("desc2".encode()).hexdigest()
        assert id == expected_id
        assert description == "desc2"
        assert package == "bar"
        assert language == "Java"

    def test_empty_description(self) -> None:
        warning = SurfWarning(
            title="Example SurfWarning",
            description="",
            scanner="TestScanner",
            date=datetime.now(),
        )
        description, id, package, language = get_warning_info(warning)
        assert description == ""
        assert id == ""
        assert package == ""
        assert language is None


class TestFillFinding:
    def test_fill_finding(self) -> None:
        date = datetime.now()
        warning = SurfWarning(
            title="Example SurfWarning",
            description="A test warning.",
            scanner="TestScanner",
            date=date,
            severity=Severity("High"),
            tags={"cat1": ["tag1", "tag2"], "cat2": ["tag1"]},
            fpm_score=1.0,
        )
        snyk_vuln = {
            "identifiers": {"CWE": "CWE-79", "CVE": "CVE-2025-0001"},
            "epssDetails": {"probability": "0.5", "percentile": "0.9"},
            "cvssSources": [{"baseScore": "7.5"}],
            "CVSSv3": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "references": ["https://example.com/vuln"],
            "id": "SNYK-123",
            "publicationTime": "2025-01-01T00:00:00Z",
        }
        matched_vuln: MatchedVulnerability = {
            "warning": warning,
            "tool_vulnerability": snyk_vuln,
            "original_project_name": "test_project",
            "extra": {},
        }
        title = "Test Vuln"
        finding = fill_finding(matched_vuln, title)
        assert finding.title == title
        assert finding.description == "A test warning."
        assert finding.severity == "High"
        assert finding.date == str(date)
        assert finding.cwe == 79
        assert finding.cve == "CVE-2025-0001"
        assert finding.epss_score == 0.5
        assert finding.epss_percentile == 0.9
        assert finding.cvssv3_score == 7.5
        assert finding.cvssv3 == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        assert finding.references == str(["https://example.com/vuln"])
        assert finding.false_p is True
        assert finding.component_name == "Snyk Open-Source"
        assert finding.static_finding is True
        assert finding.dynamic_finding is True
        assert finding.unique_id_from_tool == "SNYK-123"
        assert finding.vuln_id_from_tool == "SNYK-123"
        assert finding.publish_date == "2025-01-01T00:00:00Z"
        assert finding.tags == ["cat1:tag1", "cat1:tag2", "cat2:tag1"]

    def test_invalid_cwe(self) -> None:
        date = datetime.now()
        warning = SurfWarning(
            title="Example SurfWarning",
            description="A test warning.",
            scanner="TestScanner",
            date=date,
            severity=Severity("High"),
            tags={"cat1": ["tag1", "tag2"], "cat2": ["tag1"]},
            fpm_score=1.0,
        )
        snyk_vuln = {
            "identifiers": {"CWE": "CWE-INVALID", "CVE": "CVE-2025-0001"},
            "epssDetails": {"probability": "0.5", "percentile": "0.9"},
            "cvssSources": [{"baseScore": "7.5"}],
            "CVSSv3": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "references": ["https://example.com/vuln"],
            "id": "SNYK-123",
            "publicationTime": "2025-01-01T00:00:00Z",
        }
        matched_vuln: MatchedVulnerability = {
            "warning": warning,
            "tool_vulnerability": snyk_vuln,
            "original_project_name": "test_project",
            "extra": {},
        }
        title = "Test Vuln"
        finding = fill_finding(matched_vuln, title)
        assert finding.title == title
        assert finding.description == "A test warning."
        assert finding.severity == "High"
        assert finding.date == str(date)
        assert finding.cwe is None
