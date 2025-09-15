import dataclasses
import json
import logging
from typing import Any, Dict, List, Literal, Optional, Set, Type

from pydantic import Field

from surf.core.exceptions import EmptyReportError
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfReport
from surf.modules.accessors.trace import TraceAccessor
from surf.modules.exporters.base import Exporter
from surf.modules.exporters.surf_json import SurfJsonExporter, SurfJsonExporterConfig
from surf.modules.importers.snyk_opensource_json import SnykOpenSourceJsonImporterConfig
from surf.utils.file_handlers import load_json
from surf.utils.fpm import FpmSeverityMap
from surf.utils.qol import safe_float_parse
from surf.utils.severity import Severity
from surf.utils.snyk import fill_finding
from surf.utils.typing import (
    DefectDojoFinding,
    DefectDojoGenericFindingsImport,
    MatchedVulnerability,
    ProprietaryConfig,
    SnykRemediationField,
    SnykUpgradeField,
)

logger = logging.getLogger(__name__)


class SnykOpenSourceJsonExporterConfig(ProprietaryConfig):
    """Configuration for Snyk Open-Source JSON exporter."""

    merge_subprojects: bool = Field(
        default=False,
        description="Whether to merge subprojects into a single project in the output JSON.",
    )

    merged_project_name: Optional[str] = Field(
        default=None,
        description="The name of the merged project when merging subprojects. "
        "If not set, is the biggest common prefix of all project names. "
        "Defaults to 'Merged Project' if no common prefix is found.",
    )

    merge_vulnerabilities_mode: Literal["no_merge", "snyk_id", "package_name", "package_name_version", "upgrade"] = (
        Field(
            default="no_merge",
            description="""
        The mode for merging vulnerabilities. The severities are set as the highest of the merged vulnerabilities.
        - 'no_merge': Do not merge vulnerabilities. This returns a classic snyk report.
        - 'snyk_id': Merge vulnerabilities by Snyk ID. Only useful if subprojects are merged.
                     Note: Useless if not merging subprojects.
        - 'package_name': Merge vulnerabilities by package name.
        - 'package_name_version': Merge vulnerabilities by package name and version.
        """,
        )
    )

    use_upgrade_remediation: bool = Field(
        default=True,
        description="Whether to use the 'upgrade' remediation field from Snyk. "
        "Concerned vulnerabilities won't be affected by the merge mode.",
    )

    java_ignore_artifacts: bool = Field(
        default=False,
        description="Whether to ignore Java artifacts when merging vulnerabilities.",
    )

    fpm_remap_severities: bool = Field(
        default=False,
        description="Whether to remap vulnerability severities according to FPM. "
        "This will override the original Snyk severities.",
    )

    force_custom_format: bool = Field(
        default=False,
        description="Whether to force the custom Snyk Open-Source JSON format. "
        "If set to True, the exporter will always output in the custom format, "
        "even if the input is in Snyk native format.",
    )

    custom_format: Literal["DefectDojo"] = Field(
        default="DefectDojo",
        description="The format of the output report. Currently, only 'DefectDojo' is supported.",
    )

    output_file: str = Field(..., description="Path to the output JSON file.")


class SnykOpenSourceJsonExporter(Exporter):
    """Exports a SurfReport to a Snyk Open-Source compatible JSON format."""

    config: SnykOpenSourceJsonExporterConfig

    def __init__(self, pipeline: PipelineProxy, config: SnykOpenSourceJsonExporterConfig):
        super().__init__(pipeline=pipeline, config=config)
        self.original_severities: Dict[Literal["Critical", "High", "Medium", "Low", "Info"], int] = {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "Info": 0,
        }
        self.remapped_severities: Dict[Literal["Critical", "High", "Medium", "Low", "Info"], int] = {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "Info": 0,
        }

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return SnykOpenSourceJsonExporterConfig

    def export_report(self, surf_report: SurfReport) -> None:
        if not isinstance(self.pipeline.config.importer.config, SnykOpenSourceJsonImporterConfig):
            logger.error("The importer is not a Snyk Open-Source JSON importer, defaulting to the SURF JSON exporter.")
            SurfJsonExporter(
                pipeline=self.pipeline, config=SurfJsonExporterConfig(output_file=self.config.output_file)
            ).export_pipeline_report()
            return

        report_json: Dict[str, Any] | List[Dict[str, Any]] | None = None
        for file in self.pipeline.config.importer.config.files:
            file_report = load_json(file)
            if not file_report:
                raise EmptyReportError(f"Report file '{file}' is empty or invalid JSON.")
            if report_json is None:
                report_json = file_report
            else:
                # If we have multiple files, we need to merge them
                if isinstance(report_json, list) and isinstance(file_report, list):
                    report_json.extend(file_report)
                elif isinstance(report_json, dict) and isinstance(file_report, dict):
                    report_json = [report_json, file_report]
                elif isinstance(report_json, list) and isinstance(file_report, dict):
                    report_json.append(file_report)
                elif isinstance(report_json, dict) and isinstance(file_report, list):
                    report_json = [report_json] + file_report

        if report_json is None:
            raise EmptyReportError("No valid report data found.")

        # --- Determine the processing strategy based on configuration ---

        # Condition for the "no_merge" strategy: output Snyk format and exit early.
        # This applies to single projects or multiple projects where subprojects are NOT merged.
        # However, if force_custom_format is True, we always use custom format.
        is_snyk_native_output = (
            not self.config.force_custom_format  # NOTE: Make sure that this works
            and self.config.merge_vulnerabilities_mode == "no_merge"
            and (isinstance(report_json, dict) or not self.config.merge_subprojects)
        )

        # --- Path 1: Handle Snyk Native Format Output (and exit) ---

        if is_snyk_native_output:
            output_report: Dict[str, Any] | List[Dict[str, Any]]

            if isinstance(report_json, dict):
                output_report = self._filter_project_vulnerabilities(report_json, surf_report)
            else:
                output_report = [self._filter_project_vulnerabilities(project, surf_report) for project in report_json]

            with open(self.config.output_file, "w", encoding="utf-8") as f:
                json.dump(output_report, f, indent=2)
            print(f"Original severities: {self.original_severities}")
            print(f"Remapped severities: {self.remapped_severities}")
            return

        # --- Path 2: Handle Custom Format Output ---

        projects_to_process: list[Dict[str, Any]] = []

        if isinstance(report_json, list):
            if self.config.merge_subprojects:
                projects_to_process = [self._merge_subprojects(report_json)]
            else:
                projects_to_process = [project for project in report_json if "projectName" in project]
        else:
            projects_to_process = [report_json]

        matched_vulnerabilities: Dict[str, List[MatchedVulnerability]] = {}
        upgrades: Dict[str, Dict[str, SnykUpgradeField]] = {}
        for project in projects_to_process:
            matched_vulnerabilities[project["projectName"]] = self._match_vulnerabilities(project, surf_report)
            upgrades[project["projectName"]] = project.get("remediation", {}).get("upgrade", {})

        # Process the matched vulnerabilities
        if not matched_vulnerabilities:
            raise EmptyReportError("No matched vulnerabilities found in the report.")

        output = self._merge_vulnerabilities(matched_vulnerabilities, upgrades)
        output_dict = dataclasses.asdict(output)
        output_dict["findings"] = []
        for finding in output.findings:
            # Remove null values from dict
            finding_dict = dataclasses.asdict(finding)
            finding_dict = {k: v for k, v in finding_dict.items() if v is not None}
            output_dict["findings"].append(finding_dict)

        with open(self.config.output_file, "w", encoding="utf-8") as f:
            json.dump(output_dict, f, indent=2)

    def _filter_project_vulnerabilities(self, project: Dict[str, Any], surf_report: SurfReport) -> Dict[str, Any]:
        filtered_project = project.copy()
        filtered_project["vulnerabilities"] = [
            m["tool_vulnerability"] for m in self._match_vulnerabilities(project, surf_report)
        ]
        return filtered_project

    def _merge_subprojects(self, projects: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Merges multiple Snyk projects into a single project."""
        common_prefix = None

        merged_project: Dict[str, Any] = {
            "projectName": self.config.merged_project_name,
            "vulnerabilities": [],
            "remediation": {},
        }

        remediation: SnykRemediationField = {
            "unresolved": [],
            "upgrade": {},
            "patch": {},
            "ignore": {},
            "pin": {},
        }
        for project in projects:
            logger.debug(f"Merging project '{project.get('projectName', 'Unknown')}'.")
            if "vulnerabilities" in project:
                if (
                    self.config.merged_project_name is None
                    and "projectName" in project
                    and len(project["vulnerabilities"]) > 0
                ):
                    if common_prefix is None:
                        common_prefix = project["projectName"]
                    else:
                        while not project["projectName"].startswith(common_prefix):
                            common_prefix = common_prefix[:-1]

                logger.debug(
                    f"Found {len(project['vulnerabilities'])} vulnerabilities in project '{project['projectName']}'."
                )
                for vuln in project["vulnerabilities"]:
                    vuln["original_subproject_name"] = project["projectName"]
                merged_project["vulnerabilities"].extend(project["vulnerabilities"])

            if "remediation" in project:
                project_remediation = project["remediation"]
                remediation["unresolved"].extend(project_remediation.get("unresolved", []))
                remediation["upgrade"].update(project_remediation.get("upgrade", {}))
                remediation["patch"].update(project_remediation.get("patch", {}))
                remediation["ignore"].update(project_remediation.get("ignore", {}))
                remediation["pin"].update(project_remediation.get("pin", {}))

        merged_project["remediation"] = remediation

        # Remove special characters from the end of the prefix
        if common_prefix:
            common_prefix = common_prefix.rstrip("_-.,;:|/\\()[]{}!@#$%^&*+=~`\"'<>?")
        merged_project["projectName"] = common_prefix or "Merged Project"

        logger.debug(
            f"Merged project '{merged_project['projectName']}' "
            f"with {len(merged_project['vulnerabilities'])} vulnerabilities."
        )

        return merged_project

    def _match_vulnerabilities(self, project_data: Dict[str, Any], report: SurfReport) -> List[MatchedVulnerability]:
        snyk_vulnerabilities = project_data.get("vulnerabilities", [])
        project_name = project_data.get("projectName", "Unknown Project")
        logger.debug(f"Processing project '{project_name}' with {len(snyk_vulnerabilities)} vulnerabilities.")

        # Create a lookup dictionary for warnings by key
        # Acts as a filter to remove Snyk vulnerabilities that do not have a corresponding warning
        warning_lookup = {warning.extra.get("key"): warning for warning in report.warnings if warning.extra.get("key")}

        remediation: Optional[SnykRemediationField] = project_data.get("remediation", None)
        if remediation is None:
            logger.warning(f"No remediation data found for project '{project_name}'.")

        vulnerabilities: List[MatchedVulnerability] = []
        for snyk_vuln in snyk_vulnerabilities:
            id = snyk_vuln.get("id", "unknown")
            key = f"{snyk_vuln.get("original_subproject_name", project_name)}-{id}"
            upgradable: bool = False
            upgrade_key: Optional[str] = None
            if remediation:
                for k, upgrade in remediation["upgrade"].items():
                    if id in upgrade["vulns"]:
                        upgradable = True
                        upgrade_key = k
                        break

            if key in warning_lookup:
                if self.config.fpm_remap_severities and warning_lookup[key].fpm_score:
                    self.original_severities[snyk_vuln.get("severity", "Info").capitalize()] += 1
                    surf_sev = Severity(FpmSeverityMap.from_score(warning_lookup[key].fpm_score))
                    snyk_sev = Severity.from_string(snyk_vuln.get("severity", "Info"))

                    if surf_sev == "Info" and snyk_sev != "Critical":
                        # Undetected by FPM -> Info (except for Critical)
                        snyk_vuln["severity"] = "Info"
                    elif snyk_sev == surf_sev + 1:
                        # Only one level higher than FPM result -> Keep the same
                        pass
                    elif snyk_sev > surf_sev + 1:
                        # More than one level higher than FPM result -> Boost FPM result by one
                        snyk_vuln["severity"] = (surf_sev + 1).value
                    elif snyk_sev <= surf_sev:
                        # Always at least FPM level
                        snyk_vuln["severity"] = surf_sev.value
                    else:
                        # Unreachable
                        snyk_vuln["severity"] = surf_sev.value

                    self.remapped_severities[snyk_vuln.get("severity", "Info").capitalize()] += 1

                vulnerabilities.append(
                    {
                        "warning": warning_lookup[key],
                        "tool_vulnerability": snyk_vuln,
                        "original_project_name": snyk_vuln.get("original_subproject_name", project_name),
                        "extra": {"upgradable": upgradable, "upgrade_key": upgrade_key},
                    }
                )

        if not vulnerabilities:
            logger.warning(f"No matching warnings found for project '{project_name}'.")
        else:
            logger.debug(f"Matched {len(vulnerabilities)} vulnerabilities for project '{project_name}'.")

        return vulnerabilities

    def _merge_vulnerabilities(
        self,
        matched_vulnerabilities: Dict[str, List[MatchedVulnerability]],
        upgrades: Dict[str, Dict[str, SnykUpgradeField]],
    ) -> DefectDojoGenericFindingsImport:
        """
        Merge and export the matched vulnerabilities.
        Done in the same method, as export format is dependent on the merge mode.
        """

        output = DefectDojoGenericFindingsImport(
            name=self.pipeline.report.title,
            type="Snyk Open-Source - SURF",
            static_tool=True,
            dynamic_tool=isinstance(self.pipeline.accessor, TraceAccessor),
            findings=[],
        )

        for project_name, vulnerabilities in matched_vulnerabilities.items():
            if not vulnerabilities:
                logger.warning(f"No vulnerabilities to export for project '{project_name}'.")
                continue

            # Case 1: No merging
            if self.config.merge_vulnerabilities_mode == "no_merge":
                for matched_vuln in vulnerabilities:
                    snyk_vuln = matched_vuln["tool_vulnerability"]
                    original_project_name = matched_vuln["original_project_name"]

                    title = f"{snyk_vuln.get('id', 'unknown')} - {snyk_vuln['title']}"
                    if len(matched_vulnerabilities) > 1:
                        title += f" ({original_project_name})"

                    finding = fill_finding(matched_vuln, title)
                    output.findings.append(finding)

            # Case 2: Handle all merge modes (snyk_id, package_name, etc.)
            else:
                aggregated_findings: Dict[str, DefectDojoFinding] = {}
                original_projects: Dict[str, Set[str]] = {}  # For 'snyk_id' mode
                ids_per_project: Dict[str, Dict[str, Set[str]]] = {}  # For 'package_name' modes
                aggregated_update_findings: Dict[str, DefectDojoFinding] = {}  # For 'upgrade' option

                # --- Phase 1: Aggregation Loop ---
                for matched_vuln in vulnerabilities:
                    snyk_vuln = matched_vuln["tool_vulnerability"]
                    original_project_name = matched_vuln["original_project_name"]
                    key = ""

                    if self.config.use_upgrade_remediation and matched_vuln["extra"].get("upgradable", False):
                        key = snyk_vuln.get("id", "unknown")
                        original_projects.setdefault(key, set()).add(original_project_name)

                        if matched_vuln["extra"]["upgrade_key"] not in aggregated_update_findings:
                            aggregated_update_findings[matched_vuln["extra"]["upgrade_key"]] = fill_finding(
                                matched_vuln,
                                f"Upgrade to "
                                f"{upgrades[project_name][matched_vuln['extra']['upgrade_key']]['upgradeTo']}"
                                f"{f" in {project_name}" if len(matched_vulnerabilities) > 1 else ""}",
                            )
                        else:
                            aggregated_update_findings[matched_vuln["extra"]["upgrade_key"]] = self._merge_finding(
                                aggregated_update_findings[matched_vuln["extra"]["upgrade_key"]], matched_vuln
                            )
                        continue

                    # Determine the aggregation key based on the merge mode
                    if self.config.merge_vulnerabilities_mode == "snyk_id":
                        key = snyk_vuln.get("id", "unknown")
                        original_projects.setdefault(key, set()).add(original_project_name)

                    elif self.config.merge_vulnerabilities_mode in ("package_name", "package_name_version"):
                        key = snyk_vuln.get("packageName", "unknown")

                        if self.config.java_ignore_artifacts and snyk_vuln.get("language") == "java" and ":" in key:
                            key = key.split(":")[0]
                        if self.config.merge_vulnerabilities_mode == "package_name_version" and snyk_vuln.get(
                            "version"
                        ):
                            key += f"@{snyk_vuln['version']}"

                        project_map = ids_per_project.setdefault(key, {})
                        vuln_ids = project_map.setdefault(original_project_name, set())
                        vuln_ids.add(snyk_vuln.get("id", "unknown"))

                    # Create or update the merged finding
                    if key not in aggregated_findings:
                        # Use a temporary title; it will be finalized after the loop.
                        # Current Snyk title useful for 'snyk_id' mode
                        aggregated_findings[key] = fill_finding(matched_vuln, snyk_vuln.get("title", "Unknown"))
                    else:
                        aggregated_findings[key] = self._merge_finding(aggregated_findings[key], matched_vuln)

                # --- Phase 2: Finalization ---
                # Process the aggregated findings to set final details
                for key, finding in aggregated_findings.items():
                    finding.unique_id_from_tool = key
                    if self.config.merge_vulnerabilities_mode == "snyk_id":
                        finding.vuln_id_from_tool = key
                        finding.title = f"{key} - {finding.title}"

                        description = "## Projects affected\n- " + "\n- ".join(original_projects[key])
                        finding.description = f"{description}\n\n{finding.description}"
                        finding.nb_occurences = len(original_projects[key])
                        finding.component_name = key

                    elif self.config.merge_vulnerabilities_mode in ("package_name", "package_name_version"):
                        finding.title = key
                        if not self.config.merge_subprojects and len(matched_vulnerabilities) > 1:
                            finding.title += f" ({project_name})"

                        description = f"## Vulnerabilities affecting package '{key}'\n"
                        ids_count = 0
                        # all_ids = set()
                        for project, ids in ids_per_project[key].items():
                            if len(ids_per_project[key].keys()) > 1:
                                description += f"### {project}\n"
                            description += (
                                "- " + "\n- ".join([f"[{id}](https://snyk.io/vuln/{id})" for id in ids]) + "\n"
                            )
                            ids_count += len(ids)
                            # all_ids.update(ids)
                        finding.description = description
                        finding.nb_occurences = ids_count
                        finding.vuln_id_from_tool = None
                        # finding.vulnerability_ids = list(all_ids)
                        if self.config.merge_vulnerabilities_mode == "package_name":
                            finding.component_version = None

                    output.findings.append(finding)

                if self.config.use_upgrade_remediation:
                    # Add upgrade remediation findings
                    for upgrade_key, finding in aggregated_update_findings.items():
                        project_upgrades = upgrades[project_name]
                        if upgrade_key in project_upgrades:
                            upgrade_data = project_upgrades[upgrade_key]
                            finding.unique_id_from_tool = upgrade_data["upgradeTo"]
                            finding.vuln_id_from_tool = None
                            # finding.vulnerability_ids = upgrade_data.get("vulns", [])
                            description = f"## Upgrading to\n`{upgrade_data['upgradeTo']}`"
                            description += "\n\n## Upgrades:\n- " + "\n- ".join(upgrade_data.get("upgrades", []))
                            description += "\n\n## Solves:\n- " + "\n- ".join(upgrade_data.get("vulns", []))

                            projects: set[str] = set()
                            count = 0
                            for snyk_id in upgrade_data.get("vulns", []):
                                projects.update(original_projects.get(f"{snyk_id}", []))
                                count += len(original_projects.get(f"{snyk_id}", []))
                            description += "\n\n## Projects affected\n- " + "\n- ".join(projects)

                            finding.description = description
                            finding.nb_occurences = count
                            finding.component_version = None

                            output.findings.append(finding)

        return output

    def _merge_finding(self, finding: DefectDojoFinding, matched_vuln: MatchedVulnerability) -> DefectDojoFinding:
        """
        Merges a finding with a matched vulnerability.
        """
        snyk_vuln = matched_vuln["tool_vulnerability"]
        warning = matched_vuln["warning"]

        finding.epss_score = max(
            finding.epss_score if finding.epss_score else 0.0,
            safe_float_parse((snyk_vuln.get("epssDetails") or {}).get("probability")) or 0.0,
        )
        finding.epss_percentile = max(
            finding.epss_percentile if finding.epss_percentile else 0.0,
            safe_float_parse((snyk_vuln.get("epssDetails") or {}).get("percentile")) or 0.0,
        )
        finding.cvssv3_score = max(
            finding.cvssv3_score if finding.cvssv3_score else 0.0,
            safe_float_parse(snyk_vuln.get("cvssSources", [{}])[0].get("baseScore")) or 0.0,
        )
        finding.severity = max(
            Severity.from_string(finding.severity), Severity.from_string(snyk_vuln.get("severity", "Info"))
        ).value
        finding.false_p = finding.false_p or (warning.fpm_score == 1.0)
        finding.static_finding = finding.static_finding or True  # TODO: Implement static finding logic
        finding.dynamic_finding = finding.dynamic_finding or True  # TODO: Implement dynamic finding logic
        finding.tags.extend(warning.flat_tags)

        return finding
