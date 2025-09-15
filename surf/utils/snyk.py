import hashlib
from datetime import datetime
from typing import Optional, Tuple

from surf.core.report import SurfWarning
from surf.utils.qol import safe_float_parse
from surf.utils.typing import DefectDojoFinding, MatchedVulnerability


def get_warning_info(warning: SurfWarning) -> Tuple[str, str, str, Optional[str]]:
    """
    Extracts warning information for method ID extraction.

    Args:
        warning (SurfWarning): The warning to extract information from.

    Returns:
        tuple: A tuple containing the warning description, vulnerability ID, package name, and language.
    """
    description: Optional[str] = warning.description.split("\n## Remediation")[0]
    if not description:
        return "", "", "", None

    id: str = warning.extra.get("vuln_id_from_tool", hashlib.sha256(description.encode()).hexdigest())
    language: Optional[str] = warning.extra.get("language")
    package: str = warning.extra.get("packageName", "")

    return description, id, package, language


def fill_finding(matched_vuln: MatchedVulnerability, title: str) -> DefectDojoFinding:
    warning = matched_vuln["warning"]
    snyk_vuln = matched_vuln["tool_vulnerability"]

    cwe_raw: Optional[str] = snyk_vuln.get("identifiers", {}).get("CWE", [None])[0]
    cwe_int: Optional[int] = None
    if cwe_raw and cwe_raw.startswith("CWE-"):
        try:
            cwe_int = int(cwe_raw[4:])
        except ValueError:
            pass

    publish_date_raw = snyk_vuln.get("publicationTime")
    publish_date = None
    if publish_date_raw:
        try:
            parsed_date = datetime.fromisoformat(publish_date_raw.replace("Z", "+00:00"))
            publish_date = parsed_date.strftime("%Y-%m-%d")
        except (ValueError, AttributeError):
            pass

    return DefectDojoFinding(
        title=title,
        description=warning.description,
        severity=snyk_vuln.get("severity", "Info"),
        date=warning.date.strftime("%Y-%m-%d") if warning.date else None,
        cwe=cwe_int,
        cve=snyk_vuln.get("identifiers", {}).get("CVE")[0] if snyk_vuln.get("identifiers", {}).get("CVE") else None,
        epss_score=safe_float_parse((snyk_vuln.get("epssDetails") or {}).get("probability", None)),
        epss_percentile=safe_float_parse((snyk_vuln.get("epssDetails") or {}).get("percentile", None)),
        cvssv3_score=safe_float_parse(snyk_vuln.get("cvssSources", [{}])[0].get("baseScore", None)),
        cvssv3=snyk_vuln.get("CVSSv3"),
        references=str(snyk_vuln.get("references", [])),
        false_p=warning.fpm_score == 1.0,
        component_name=snyk_vuln.get("packageName", ""),
        component_version=(
            snyk_vuln.get("packageName", "").split("@")[1] if "@" in snyk_vuln.get("packageName", "") else None
        ),
        static_finding=True,
        dynamic_finding=True,  # TODO: Keep track during pipeline according to modules used
        unique_id_from_tool=snyk_vuln.get("id", "unknown"),
        vuln_id_from_tool=snyk_vuln.get("id", "unknown"),
        # nb_occurences=1,
        publish_date=publish_date,
        tags=warning.flat_tags,
    )
