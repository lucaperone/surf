# import json
# from pathlib import Path
# from typing import Any, Dict, List, cast
# from unittest.mock import MagicMock, patch

# import pytest
# from pytest import LogCaptureFixture
# from pytest_mock import MockerFixture

# from surf.modules.accessors.callgraph import TraceAccessor
# from surf.core.config import ConfigModel
# from surf.core.exceptions import EmptyReportError
# from surf.core.pipeline_proxy import FakePipelineProxy
# from surf.core.report import SurfReport, SurfWarning
# from surf.modules.exporters.snyk_opensource_json import (
#     SnykOpenSourceJsonExporter,
#     SnykOpenSourceJsonExporterConfig,
# )
# from surf.modules.importers.snyk_opensource_json import SnykOpenSourceJsonImporterConfig
# from surf.utils.severity import Severity
# from surf.utils.typing import (
#     DefectDojoFinding,
#     MatchedVulnerability,
#     ProprietaryConfig,
#     SnykUpgradeField,
# )
# from tests.utils_for_tests import create_temp_file

# # --- Test Data ---

# sample_warning_base: Dict[str, Any] = {
#     "title": "Test Vulnerability",
#     "file_path": "src/main/java/com/example/App.java",
#     "line_number": 10,
#     "description": "## Overview\nVulnerable package detected.",
#     "scanner": "Snyk Open-Source",
#     "severity": Severity.HIGH,
#     "extra": {
#         "key": "project1-SNYK-JAVA-ORGEXAMPLE-12345",
#         "vuln_id_from_tool": "SNYK-JAVA-ORGEXAMPLE-12345",
#         "language": "java",
#         "packageName": "org.example.vuln",
#     },
# }

# sample_snyk_vulnerability = {
#     "id": "SNYK-JAVA-ORGEXAMPLE-12345",
#     "title": "Arbitrary Code Execution",
#     "description": "Vulnerable method call detected",
#     "packageName": "org.example.vuln",
#     "version": "1.0.0",
#     "severity": "high",
#     "language": "java",
#     "identifiers": {"cwe": [78], "cve": ["CVE-2023-1234"]},
#     "epssDetails": {"probability": 0.8, "percentile": 0.9},
#     "cvssDetails": {"cvssV3BaseScore": 8.5},
#     "CVSSv3": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
#     "references": ["https://example.com/vuln"],
#     "publicationTime": "2023-01-01T00:00:00Z",
# }

# sample_project_data = {
#     "projectName": "test-project",
#     "vulnerabilities": [sample_snyk_vulnerability],
#     "remediation": {
#         "unresolved": [],
#         "upgrade": {
#             "org.example.vuln@2.0.0": {
#                 "upgradeTo": ["org.example.vuln@2.0.0"],
#                 "upgrades": ["org.example.vuln@1.0.0"],
#                 "vulns": ["SNYK-JAVA-ORGEXAMPLE-12345"],
#             }
#         },
#         "patch": {},
#         "ignore": {},
#         "pin": {},
#     },
# }

# sample_multi_project_data = [
#     {
#         "projectName": "common-prefix-project1",
#         "vulnerabilities": [sample_snyk_vulnerability],
#         "remediation": {"unresolved": [], "upgrade": {}, "patch": {}, "ignore": {}, "pin": {}},
#     },
#     {
#         "projectName": "common-prefix-project2",
#         "vulnerabilities": [
#             {
#                 **sample_snyk_vulnerability,
#                 "id": "SNYK-JAVA-ORGEXAMPLE-67890",
#                 "title": "Another Vulnerability",
#             }
#         ],
#         "remediation": {"unresolved": [], "upgrade": {}, "patch": {}, "ignore": {}, "pin": {}},
#     },
# ]


# # --- Mock Classes ---


# class MockImporterConfig(ProprietaryConfig):
#     """Mock configuration for testing importers."""

#     file: str


# # --- Fixtures ---


# @pytest.fixture
# def temp_json_file(tmp_path: Path) -> str:
#     """Create a temporary JSON file with sample data."""
#     return create_temp_file(json.dumps(sample_project_data), str(tmp_path), "test.json")


# @pytest.fixture
# def temp_multi_project_file(tmp_path: Path) -> str:
#     """Create a temporary JSON file with multi-project data."""
#     return create_temp_file(json.dumps(sample_multi_project_data), str(tmp_path), "multi_project.json")


# @pytest.fixture
# def temp_output_file(tmp_path: Path) -> str:
#     """Create a temporary output file path."""
#     return str(tmp_path / "output.json")


# @pytest.fixture
# def basic_config(temp_output_file: str) -> SnykOpenSourceJsonExporterConfig:
#     """Create a basic configuration."""
#     return SnykOpenSourceJsonExporterConfig(output_file=temp_output_file)


# @pytest.fixture
# def merge_config(temp_output_file: str) -> SnykOpenSourceJsonExporterConfig:
#     """Create a configuration with merging enabled."""
#     return SnykOpenSourceJsonExporterConfig(
#         output_file=temp_output_file,
#         merge_subprojects=True,
#         merge_vulnerabilities_mode="package_name",
#         force_custom_format=True,
#     )


# @pytest.fixture
# def pipeline_proxy(temp_json_file: str) -> FakePipelineProxy:
#     """Create a fake pipeline proxy with basic configuration."""
#     proxy = FakePipelineProxy()

#     # Mock importer config
#     importer_config = SnykOpenSourceJsonImporterConfig(files=[temp_json_file])
#     proxy.config = cast(ConfigModel, MagicMock())
#     proxy.config.importer = MagicMock()
#     proxy.config.importer.config = importer_config

#     # Create a warning that matches the sample data
#     warning = SurfWarning(**sample_warning_base)
#     proxy.report = SurfReport(title="Test Report", warnings=[warning])

#     return proxy


# @pytest.fixture
# def pipeline_proxy_with_accessor(pipeline_proxy: FakePipelineProxy) -> FakePipelineProxy:
#     """Create a pipeline proxy with a TraceAccessor."""
#     mock_accessor = MagicMock(spec=TraceAccessor)
#     pipeline_proxy.accessor = mock_accessor
#     return pipeline_proxy


# @pytest.fixture
# def exporter(
#     pipeline_proxy: FakePipelineProxy, basic_config: SnykOpenSourceJsonExporterConfig
# ) -> SnykOpenSourceJsonExporter:
#     """Create a basic exporter instance."""
#     return SnykOpenSourceJsonExporter(pipeline=pipeline_proxy, config=basic_config)


# # --- Configuration Tests ---


# class TestSnykOpenSourceJsonExporterConfig:
#     """Test the SnykOpenSourceJsonExporter configuration."""

#     def test_config_valid_defaults(self, temp_output_file: str) -> None:
#         """Test configuration with valid default values."""
#         config = SnykOpenSourceJsonExporterConfig(output_file=temp_output_file)

#         assert config.merge_subprojects is False
#         assert config.merged_project_name is None
#         assert config.merge_vulnerabilities_mode == "no_merge"
#         assert config.use_upgrade_remediation is True
#         assert config.java_ignore_artifacts is False
#         assert config.fpm_remap_severities is False
#         assert config.force_custom_format is False
#         assert config.custom_format == "DefectDojo"
#         assert config.output_file == temp_output_file

#     def test_config_custom_values(self, temp_output_file: str) -> None:
#         """Test configuration with custom values."""
#         config = SnykOpenSourceJsonExporterConfig(
#             output_file=temp_output_file,
#             merge_subprojects=True,
#             merged_project_name="Custom Project",
#             merge_vulnerabilities_mode="snyk_id",
#             use_upgrade_remediation=False,
#             java_ignore_artifacts=True,
#             fpm_remap_severities=True,
#             force_custom_format=True,
#         )

#         assert config.merge_subprojects is True
#         assert config.merged_project_name == "Custom Project"
#         assert config.merge_vulnerabilities_mode == "snyk_id"
#         assert config.use_upgrade_remediation is False
#         assert config.java_ignore_artifacts is True
#         assert config.fpm_remap_severities is True
#         assert config.force_custom_format is True

#     def test_config_missing_output_file(self) -> None:
#         """Test configuration with missing output file."""
#         with pytest.raises(TypeError):  # Pydantic will raise TypeError for missing required field
#             SnykOpenSourceJsonExporterConfig()  # type: ignore


# # --- Initialization Tests ---


# class TestSnykOpenSourceJsonExporterInit:
#     """Test SnykOpenSourceJsonExporter initialization."""

#     def test_init_success(
#         self, pipeline_proxy: FakePipelineProxy, basic_config: SnykOpenSourceJsonExporterConfig
#     ) -> None:
#         """Test successful initialization."""
#         exporter = SnykOpenSourceJsonExporter(pipeline=pipeline_proxy, config=basic_config)

#         assert exporter.pipeline == pipeline_proxy
#         assert exporter.config == basic_config

#     def test_get_proprietary_config(self) -> None:
#         """Test getting the proprietary configuration type."""
#         config_type = SnykOpenSourceJsonExporter.get_proprietary_config()
#         assert config_type == SnykOpenSourceJsonExporterConfig


# # --- Export Report Tests ---


# class TestExportReport:
#     """Test the main export_report functionality."""

#     @patch("surf.utils.file_handlers.load_json")
#     def test_export_report_wrong_importer_fallback(
#         self,
#         mock_load_json: MagicMock,
#         pipeline_proxy: FakePipelineProxy,
#         basic_config: SnykOpenSourceJsonExporterConfig,
#     ) -> None:
#         """Test export with wrong importer type falls back to SURF JSON exporter."""
#         # Set up wrong importer type
#         pipeline_proxy.config.importer.config = MockImporterConfig(file="test.json")

#         exporter = SnykOpenSourceJsonExporter(pipeline=pipeline_proxy, config=basic_config)

#         with patch("surf.modules.exporters.snyk_opensource_json.SurfJsonExporter") as mock_surf_exporter:
#             mock_instance = MagicMock()
#             mock_surf_exporter.return_value = mock_instance

#             exporter.export_pipeline_report()

#             mock_surf_exporter.assert_called_once()
#             mock_instance.export_pipeline_report.assert_called_once()

#     @patch("surf.utils.file_handlers.load_json")
#     def test_export_report_empty_json(
#         self,
#         mock_load_json: MagicMock,
#         pipeline_proxy: FakePipelineProxy,
#         basic_config: SnykOpenSourceJsonExporterConfig,
#     ) -> None:
#         """Test export with empty JSON file raises EmptyReportError."""
#         mock_load_json.return_value = None

#         exporter = SnykOpenSourceJsonExporter(pipeline=pipeline_proxy, config=basic_config)

#         with pytest.raises(EmptyReportError, match="Report file .* is empty or invalid JSON"):
#             exporter.export_pipeline_report()

#     @patch("surf.utils.file_handlers.load_json")
#     def test_export_report_snyk_native_output_single_project(
#         self,
#         mock_load_json: MagicMock,
#         pipeline_proxy: FakePipelineProxy,
#         basic_config: SnykOpenSourceJsonExporterConfig,
#     ) -> None:
#         """Test export with Snyk native output for single project."""
#         mock_load_json.return_value = sample_project_data

#         exporter = SnykOpenSourceJsonExporter(pipeline=pipeline_proxy, config=basic_config)
#         exporter.export_pipeline_report()

#         # Check output file was created
#         assert Path(basic_config.output_file).exists()

#         # Check content
#         with open(basic_config.output_file, "r") as f:
#             output = json.load(f)

#         assert "projectName" in output
#         assert "vulnerabilities" in output
#         assert len(output["vulnerabilities"]) == 1

#     @patch("surf.utils.file_handlers.load_json")
#     def test_export_report_snyk_native_output_multi_project(
#         self,
#         mock_load_json: MagicMock,
#         pipeline_proxy: FakePipelineProxy,
#         basic_config: SnykOpenSourceJsonExporterConfig,
#         temp_multi_project_file: str,
#     ) -> None:
#         """Test export with Snyk native output for multiple projects."""
#         mock_load_json.return_value = sample_multi_project_data
#         # Create new importer config with the multi-project file
#         pipeline_proxy.config.importer.config = SnykOpenSourceJsonImporterConfig(files=[temp_multi_project_file])

#         exporter = SnykOpenSourceJsonExporter(pipeline=pipeline_proxy, config=basic_config)
#         exporter.export_pipeline_report()

#         # Check output file was created
#         assert Path(basic_config.output_file).exists()

#         # Check content
#         with open(basic_config.output_file, "r") as f:
#             output = json.load(f)

#         assert isinstance(output, list)
#         assert len(output) == 2

#     @patch("surf.utils.file_handlers.load_json")
#     def test_export_report_custom_format_single_project(
#         self,
#         mock_load_json: MagicMock,
#         pipeline_proxy: FakePipelineProxy,
#         merge_config: SnykOpenSourceJsonExporterConfig,
#     ) -> None:
#         """Test export with custom format for single project."""
#         mock_load_json.return_value = sample_project_data

#         exporter = SnykOpenSourceJsonExporter(pipeline=pipeline_proxy, config=merge_config)
#         exporter.export_pipeline_report()

#         # Check output file was created
#         assert Path(merge_config.output_file).exists()

#         # Check content
#         with open(merge_config.output_file, "r") as f:
#             output = json.load(f)

#         assert output["name"] == "Test Report"
#         assert output["type"] == "Snyk Open-Source Custom JSON Export"
#         assert "findings" in output
#         assert len(output["findings"]) >= 1

#     @patch("surf.utils.file_handlers.load_json")
#     def test_export_report_custom_format_merged_projects(
#         self,
#         mock_load_json: MagicMock,
#         pipeline_proxy: FakePipelineProxy,
#         merge_config: SnykOpenSourceJsonExporterConfig,
#         temp_multi_project_file: str,
#     ) -> None:
#         """Test export with custom format and merged projects."""
#         mock_load_json.return_value = sample_multi_project_data
#         # Create new importer config with the multi-project file
#         pipeline_proxy.config.importer.config = SnykOpenSourceJsonImporterConfig(files=[temp_multi_project_file])

#         # Add warnings for both projects
#         warning2 = SurfWarning(
#             **{
#                 **sample_warning_base,
#                 "extra": {
#                     "key": "common-prefix-project2-SNYK-JAVA-ORGEXAMPLE-67890",
#                     "vuln_id_from_tool": "SNYK-JAVA-ORGEXAMPLE-67890",
#                     "language": "java",
#                     "packageName": "org.example.vuln",
#                 },
#             }
#         )
#         pipeline_proxy.report.warnings.append(warning2)

#         exporter = SnykOpenSourceJsonExporter(pipeline=pipeline_proxy, config=merge_config)
#         exporter.export_pipeline_report()

#         # Check output file was created
#         assert Path(merge_config.output_file).exists()

#         # Check content
#         with open(merge_config.output_file, "r") as f:
#             output = json.load(f)

#         assert output["name"] == "Test Report"
#         assert "findings" in output

#     @patch("surf.utils.file_handlers.load_json")
#     def test_export_report_no_matched_vulnerabilities(
#         self,
#         mock_load_json: MagicMock,
#         pipeline_proxy: FakePipelineProxy,
#         merge_config: SnykOpenSourceJsonExporterConfig,
#     ) -> None:
#         """Test export with no matched vulnerabilities raises EmptyReportError."""
#         mock_load_json.return_value = sample_project_data

#         # Clear warnings so no matches are found
#         pipeline_proxy.report.warnings = []

#         exporter = SnykOpenSourceJsonExporter(pipeline=pipeline_proxy, config=merge_config)

#         with pytest.raises(EmptyReportError, match="No matched vulnerabilities found in the report"):
#             exporter.export_pipeline_report()


# # --- Filter Project Vulnerabilities Tests ---


# class TestFilterProjectVulnerabilities:
#     """Test the _filter_project_vulnerabilities method."""

#     def test_filter_project_vulnerabilities_success(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test successful filtering of project vulnerabilities."""
#         result = exporter._filter_project_vulnerabilities(sample_project_data)

#         assert "projectName" in result
#         assert "vulnerabilities" in result
#         assert len(result["vulnerabilities"]) == 1
#         assert result["vulnerabilities"][0]["id"] == "SNYK-JAVA-ORGEXAMPLE-12345"

#     def test_filter_project_vulnerabilities_no_matches(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test filtering with no matching vulnerabilities."""
#         # Clear warnings
#         exporter.pipeline.report.warnings = []

#         result = exporter._filter_project_vulnerabilities(sample_project_data)

#         assert "vulnerabilities" in result
#         assert len(result["vulnerabilities"]) == 0


# # --- Merge Subprojects Tests ---


# class TestMergeSubprojects:
#     """Test the _merge_subprojects method."""

#     def test_merge_subprojects_with_custom_name(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test merging subprojects with custom project name."""
#         exporter.config = SnykOpenSourceJsonExporterConfig(
#             output_file="test.json", merged_project_name="Custom Merged Project"
#         )

#         result = exporter._merge_subprojects(sample_multi_project_data)

#         assert result["projectName"] == "Custom Merged Project"
#         assert "vulnerabilities" in result
#         assert "remediation" in result
#         assert len(result["vulnerabilities"]) == 2

#     def test_merge_subprojects_auto_name_common_prefix(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test merging subprojects with automatic common prefix name."""
#         result = exporter._merge_subprojects(sample_multi_project_data)

#         assert result["projectName"] == "common-prefix-project"
#         assert len(result["vulnerabilities"]) == 2

#     def test_merge_subprojects_auto_name_no_common_prefix(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test merging subprojects with no common prefix."""
#         different_projects = [
#             {"projectName": "alpha-project", "vulnerabilities": []},
#             {"projectName": "beta-project", "vulnerabilities": []},
#         ]

#         result = exporter._merge_subprojects(different_projects)

#         assert result["projectName"] == "Merged Project"

#     def test_merge_subprojects_remediation_merge(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test remediation data is properly merged."""
#         projects_with_remediation = [
#             {
#                 "projectName": "project1",
#                 "vulnerabilities": [],
#                 "remediation": {
#                     "unresolved": [{"id": "vuln1"}],
#                     "upgrade": {"pkg1": {"upgradeTo": ["1.0"]}},
#                     "patch": {},
#                     "ignore": {},
#                     "pin": {},
#                 },
#             },
#             {
#                 "projectName": "project2",
#                 "vulnerabilities": [],
#                 "remediation": {
#                     "unresolved": [{"id": "vuln2"}],
#                     "upgrade": {"pkg2": {"upgradeTo": ["2.0"]}},
#                     "patch": {},
#                     "ignore": {},
#                     "pin": {},
#                 },
#             },
#         ]

#         result = exporter._merge_subprojects(projects_with_remediation)

#         assert len(result["remediation"]["unresolved"]) == 2
#         assert "pkg1" in result["remediation"]["upgrade"]
#         assert "pkg2" in result["remediation"]["upgrade"]


# # --- Match Vulnerabilities Tests ---


# class TestMatchVulnerabilities:
#     """Test the _match_vulnerabilities method."""

#     def test_match_vulnerabilities_success(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test successful vulnerability matching."""
#         result = exporter._match_vulnerabilities(sample_project_data)

#         assert len(result) == 1
#         assert result[0]["warning"].title == "Test Vulnerability"
#         assert result[0]["tool_vulnerability"]["id"] == "SNYK-JAVA-ORGEXAMPLE-12345"
#         assert result[0]["original_project_name"] == "test-project"
#         assert result[0]["extra"]["upgradable"] is True

#     def test_match_vulnerabilities_no_warnings(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test vulnerability matching with no warnings."""
#         # Clear warnings
#         exporter.pipeline.report.warnings = []

#         result = exporter._match_vulnerabilities(sample_project_data)

#         assert len(result) == 0

#     def test_match_vulnerabilities_no_remediation(
#         self, exporter: SnykOpenSourceJsonExporter, caplog: LogCaptureFixture
#     ) -> None:
#         """Test vulnerability matching with no remediation data."""
#         project_data = {"projectName": "test", "vulnerabilities": [sample_snyk_vulnerability]}

#         result = exporter._match_vulnerabilities(project_data)

#         assert len(result) == 1
#         assert result[0]["extra"]["upgradable"] is False
#         assert "No remediation data found" in caplog.text

#     def test_match_vulnerabilities_fpm_remap_severities(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test vulnerability matching with FPM severity remapping."""
#         exporter.config = SnykOpenSourceJsonExporterConfig(output_file="test.json", fpm_remap_severities=True)

#         # Set FPM score on warning
#         warning = exporter.pipeline.report.warnings[0]
#         warning.model_config["frozen"] = False
#         warning.fpm_score = 0.9
#         warning.model_config["frozen"] = True

#         result = exporter._match_vulnerabilities(sample_project_data)

#         assert len(result) == 1
#         # FPM score of 0.9 should map to "Critical"
#         assert result[0]["tool_vulnerability"]["severity"] == "Critical"


# # --- Merge Vulnerabilities Tests ---


# class TestMergeVulnerabilities:
#     """Test the _merge_vulnerabilities method."""

#     def test_merge_vulnerabilities_no_merge(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test vulnerability merging with no_merge mode."""
#         matched_vulns: Dict[str, List[MatchedVulnerability]] = {
#             "test-project": [
#                 {
#                     "warning": exporter.pipeline.report.warnings[0],
#                     "tool_vulnerability": sample_snyk_vulnerability,
#                     "original_project_name": "test-project",
#                     "extra": {"upgradable": False, "upgrade_key": None},
#                 }
#             ]
#         }

#         result = exporter._merge_vulnerabilities(matched_vulns)

#         assert result.name == "Test Report"
#         assert result.type == "Snyk Open-Source Custom JSON Export"
#         assert len(result.findings) == 1
#         assert result.findings[0].title == "SNYK-JAVA-ORGEXAMPLE-12345 - Arbitrary Code Execution"

#     def test_merge_vulnerabilities_snyk_id_mode(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test vulnerability merging with snyk_id mode."""
#         exporter.config = SnykOpenSourceJsonExporterConfig(
#             output_file="test.json", merge_vulnerabilities_mode="snyk_id"
#         )

#         # Create two vulnerabilities with same Snyk ID from different projects
#         matched_vulns: Dict[str, List[MatchedVulnerability]] = {
#             "project1": [
#                 {
#                     "warning": exporter.pipeline.report.warnings[0],
#                     "tool_vulnerability": sample_snyk_vulnerability,
#                     "original_project_name": "project1",
#                     "extra": {"upgradable": False, "upgrade_key": None},
#                 }
#             ],
#             "project2": [
#                 {
#                     "warning": exporter.pipeline.report.warnings[0],
#                     "tool_vulnerability": sample_snyk_vulnerability,
#                     "original_project_name": "project2",
#                     "extra": {"upgradable": False, "upgrade_key": None},
#                 }
#             ],
#         }

#         result = exporter._merge_vulnerabilities(matched_vulns)

#         assert len(result.findings) == 1
#         finding = result.findings[0]
#         assert finding.unique_id_from_tool == "SNYK-JAVA-ORGEXAMPLE-12345"
#         assert finding.vuln_id_from_tool == "SNYK-JAVA-ORGEXAMPLE-12345"
#         assert finding.nb_occurences == 2
#         assert "## Projects affected" in finding.description

#     def test_merge_vulnerabilities_package_name_mode(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test vulnerability merging with package_name mode."""
#         exporter.config = SnykOpenSourceJsonExporterConfig(
#             output_file="test.json", merge_vulnerabilities_mode="package_name"
#         )

#         matched_vulns: Dict[str, List[MatchedVulnerability]] = {
#             "test-project": [
#                 {
#                     "warning": exporter.pipeline.report.warnings[0],
#                     "tool_vulnerability": sample_snyk_vulnerability,
#                     "original_project_name": "test-project",
#                     "extra": {"upgradable": False, "upgrade_key": None},
#                 }
#             ]
#         }

#         result = exporter._merge_vulnerabilities(matched_vulns)

#         assert len(result.findings) == 1
#         finding = result.findings[0]
#         assert finding.title == "org.example.vuln"
#         assert finding.unique_id_from_tool == "org.example.vuln"
#         assert "## Vulnerabilities affecting package" in finding.description

#     def test_merge_vulnerabilities_package_name_version_mode(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test vulnerability merging with package_name_version mode."""
#         exporter.config = SnykOpenSourceJsonExporterConfig(
#             output_file="test.json", merge_vulnerabilities_mode="package_name_version"
#         )

#         matched_vulns: Dict[str, List[MatchedVulnerability]] = {
#             "test-project": [
#                 {
#                     "warning": exporter.pipeline.report.warnings[0],
#                     "tool_vulnerability": sample_snyk_vulnerability,
#                     "original_project_name": "test-project",
#                     "extra": {"upgradable": False, "upgrade_key": None},
#                 }
#             ]
#         }

#         result = exporter._merge_vulnerabilities(matched_vulns)

#         assert len(result.findings) == 1
#         finding = result.findings[0]
#         assert finding.title == "org.example.vuln@1.0.0"
#         assert finding.unique_id_from_tool == "org.example.vuln@1.0.0"

#     def test_merge_vulnerabilities_java_ignore_artifacts(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test vulnerability merging with Java artifact ignoring."""
#         exporter.config = SnykOpenSourceJsonExporterConfig(
#             output_file="test.json",
#             merge_vulnerabilities_mode="package_name",
#             java_ignore_artifacts=True,
#         )

#         # Create vulnerability with Java artifact format
#         java_vuln = {**sample_snyk_vulnerability, "packageName": "org.example:artifact:jar"}

#         matched_vulns: Dict[str, List[MatchedVulnerability]] = {
#             "test-project": [
#                 {
#                     "warning": exporter.pipeline.report.warnings[0],
#                     "tool_vulnerability": java_vuln,
#                     "original_project_name": "test-project",
#                     "extra": {"upgradable": False, "upgrade_key": None},
#                 }
#             ]
#         }

#         result = exporter._merge_vulnerabilities(matched_vulns)

#         assert len(result.findings) == 1
#         finding = result.findings[0]
#         assert finding.title == "org.example"  # Artifact part should be ignored

#     def test_merge_vulnerabilities_upgrade_remediation(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test vulnerability merging with upgrade remediation."""
#         exporter.config = SnykOpenSourceJsonExporterConfig(output_file="test.json", use_upgrade_remediation=True)

#         matched_vulns: Dict[str, List[MatchedVulnerability]] = {
#             "test-project": [
#                 {
#                     "warning": exporter.pipeline.report.warnings[0],
#                     "tool_vulnerability": sample_snyk_vulnerability,
#                     "original_project_name": "test-project",
#                     "extra": {"upgradable": True, "upgrade_key": "org.example.vuln@2.0.0"},
#                 }
#             ]
#         }

#         upgrades: Dict[str, SnykUpgradeField] = {
#             "test-project": {
#                 "upgradeTo": ["org.example.vuln@2.0.0"],
#                 "upgrades": ["org.example.vuln@1.0.0"],
#                 "vulns": ["SNYK-JAVA-ORGEXAMPLE-12345"],
#             }
#         }

#         result = exporter._merge_vulnerabilities(matched_vulns, upgrades)

#         # Should have one upgrade finding
#         assert len(result.findings) == 1
#         finding = result.findings[0]
#         assert finding.unique_id_from_tool == "org.example.vuln@2.0.0"
#         assert "Upgrading to" in finding.description

#     def test_merge_vulnerabilities_with_accessor(
#         self, pipeline_proxy_with_accessor: FakePipelineProxy, basic_config: SnykOpenSourceJsonExporterConfig
#     ) -> None:
#         """Test vulnerability merging with TraceAccessor sets dynamic_tool to True."""
#         exporter = SnykOpenSourceJsonExporter(pipeline=pipeline_proxy_with_accessor, config=basic_config)

#         matched_vulns: Dict[str, List[MatchedVulnerability]] = {
#             "test-project": [
#                 {
#                     "warning": exporter.pipeline.report.warnings[0],
#                     "tool_vulnerability": sample_snyk_vulnerability,
#                     "original_project_name": "test-project",
#                     "extra": {"upgradable": False, "upgrade_key": None},
#                 }
#             ]
#         }

#         result = exporter._merge_vulnerabilities(matched_vulns)

#         assert result.dynamic_tool is True

#     def test_merge_vulnerabilities_empty_project_warning(
#         self, exporter: SnykOpenSourceJsonExporter, caplog: LogCaptureFixture
#     ) -> None:
#         """Test vulnerability merging with empty project logs warning."""
#         matched_vulns: Dict[str, List[MatchedVulnerability]] = {"empty-project": []}

#         result = exporter._merge_vulnerabilities(matched_vulns)

#         assert "No vulnerabilities to export for project 'empty-project'" in caplog.text
#         assert len(result.findings) == 0


# # --- Merge Finding Tests ---


# class TestMergeFinding:
#     """Test the _merge_finding method."""

#     def test_merge_finding_success(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test successful finding merging."""
#         # Create initial finding
#         initial_finding = DefectDojoFinding(
#             title="Initial Finding",
#             description="Initial description",
#             severity="Medium",
#             epss_score=0.5,
#             epss_percentile=0.6,
#             cvssv3_score=5.0,
#             false_p=False,
#             tags=["tag1"],
#         )

#         # Create matched vulnerability
#         warning = SurfWarning(**{**sample_warning_base, "severity": Severity.HIGH, "fpm_score": 1.0})
#         warning.model_config["frozen"] = False
#         warning.tags = {"category": ["tag2"]}
#         warning.model_config["frozen"] = True

#         matched_vuln: MatchedVulnerability = {
#             "warning": warning,
#             "tool_vulnerability": {
#                 **sample_snyk_vulnerability,
#                 "epssDetails": {"probability": 0.8, "percentile": 0.9},
#                 "cvssDetails": {"cvssV3BaseScore": 8.5},
#             },
#             "original_project_name": "test-project",
#             "extra": {},
#         }

#         result = exporter._merge_finding(initial_finding, matched_vuln)

#         # Check that values were maximized/merged appropriately
#         assert result.epss_score == 0.8  # max(0.5, 0.8)
#         assert result.epss_percentile == 0.9  # max(0.6, 0.9)
#         assert result.cvssv3_score == 8.5  # max(5.0, 8.5)
#         assert result.severity == "High"  # max(Medium, High)
#         assert result.false_p is True  # OR operation with FPM score = 1.0
#         assert "tag1" in result.tags
#         assert "category_tag2" in result.tags

#     def test_merge_finding_with_none_values(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test finding merging with None values."""
#         initial_finding = DefectDojoFinding(
#             title="Initial Finding",
#             description="Initial description",
#             epss_score=None,
#             epss_percentile=None,
#             cvssv3_score=None,
#         )

#         warning = SurfWarning(**sample_warning_base)
#         matched_vuln: MatchedVulnerability = {
#             "warning": warning,
#             "tool_vulnerability": {
#                 **sample_snyk_vulnerability,
#                 "epssDetails": {},  # Empty details
#                 "cvssDetails": {},
#             },
#             "original_project_name": "test-project",
#             "extra": {},
#         }

#         result = exporter._merge_finding(initial_finding, matched_vuln)

#         # Should handle None values gracefully
#         assert result.epss_score == 0.0
#         assert result.epss_percentile == 0.0
#         assert result.cvssv3_score == 0.0


# # --- Integration Tests ---


# class TestIntegration:
#     """Integration tests combining multiple components."""

#     @patch("surf.utils.file_handlers.load_json")
#     def test_full_export_workflow_single_project(
#         self,
#         mock_load_json: MagicMock,
#         pipeline_proxy: FakePipelineProxy,
#         basic_config: SnykOpenSourceJsonExporterConfig,
#     ) -> None:
#         """Test complete export workflow for single project."""
#         mock_load_json.return_value = sample_project_data

#         exporter = SnykOpenSourceJsonExporter(pipeline=pipeline_proxy, config=basic_config)
#         exporter.export_pipeline_report()

#         # Verify output file was created and has correct structure
#         assert Path(basic_config.output_file).exists()

#         with open(basic_config.output_file, "r") as f:
#             output = json.load(f)

#         assert "projectName" in output
#         assert output["projectName"] == "test-project"
#         assert "vulnerabilities" in output
#         assert len(output["vulnerabilities"]) == 1

#     @patch("surf.utils.file_handlers.load_json")
#     def test_full_export_workflow_custom_format(
#         self,
#         mock_load_json: MagicMock,
#         pipeline_proxy: FakePipelineProxy,
#         merge_config: SnykOpenSourceJsonExporterConfig,
#     ) -> None:
#         """Test complete export workflow with custom format."""
#         mock_load_json.return_value = sample_project_data

#         exporter = SnykOpenSourceJsonExporter(pipeline=pipeline_proxy, config=merge_config)
#         exporter.export_pipeline_report()

#         # Verify output file was created and has correct structure
#         assert Path(merge_config.output_file).exists()

#         with open(merge_config.output_file, "r") as f:
#             output = json.load(f)

#         assert output["name"] == "Test Report"
#         assert output["type"] == "Snyk Open-Source Custom JSON Export"
#         assert "findings" in output
#         assert len(output["findings"]) >= 1

#         # Check finding structure
#         finding = output["findings"][0]
#         assert "title" in finding
#         assert "description" in finding
#         assert "severity" in finding

#     @patch("surf.utils.file_handlers.load_json")
#     def test_multiple_warnings_same_vulnerability(
#         self,
#         mock_load_json: MagicMock,
#         pipeline_proxy: FakePipelineProxy,
#         merge_config: SnykOpenSourceJsonExporterConfig,
#     ) -> None:
#         """Test handling multiple warnings for the same vulnerability."""
#         mock_load_json.return_value = sample_project_data

#         # Add another warning with same key
#         duplicate_warning = SurfWarning(**sample_warning_base)
#         pipeline_proxy.report.warnings.append(duplicate_warning)

#         exporter = SnykOpenSourceJsonExporter(pipeline=pipeline_proxy, config=merge_config)
#         exporter.export_pipeline_report()

#         assert Path(merge_config.output_file).exists()

#         with open(merge_config.output_file, "r") as f:
#             output = json.load(f)

#         # Should still have only one finding (merged by package name)
#         assert len(output["findings"]) == 1


# # --- Error Handling Tests ---


# class TestErrorHandling:
#     """Test error handling scenarios."""

#     def test_export_report_file_write_error(
#         self, exporter: SnykOpenSourceJsonExporter, mocker: MockerFixture) -> None:
#         """Test handling of file write errors."""
#         # Mock load_json to return valid data
#         mocker.patch("surf.utils.file_handlers.load_json", return_value=sample_project_data)

#         # Mock open to raise an exception
#         mocker.patch("builtins.open", side_effect=PermissionError("Permission denied"))

#         with pytest.raises(PermissionError):
#             exporter.export_pipeline_report()

#     @patch("surf.utils.file_handlers.load_json")
#     def test_malformed_project_data(self, mock_load_json: MagicMock, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test handling of malformed project data."""
#         # Missing required fields
#         malformed_data = {"vulnerabilities": []}  # Missing projectName
#         mock_load_json.return_value = malformed_data

#         # Should handle gracefully without crashing
#         exporter.export_pipeline_report()

#         # Check that output file was created (even if empty)
#         assert Path(exporter.config.output_file).exists()

#     def test_vulnerability_without_warning_match(
#         self, exporter: SnykOpenSourceJsonExporter, caplog: LogCaptureFixture
#     ) -> None:
#         """Test handling vulnerabilities that don't match any warnings."""
#         project_data = {
#             "projectName": "test-project",
#             "vulnerabilities": [
#                 {
#                     "id": "UNMATCHED-VULN",
#                     "title": "Unmatched Vulnerability",
#                     "packageName": "unmatched.package",
#                 }
#             ],
#         }

#         result = exporter._match_vulnerabilities(project_data)

#         assert len(result) == 0
#         assert "No matching warnings found" in caplog.text


# # --- Edge Cases Tests ---


# class TestEdgeCases:
#     """Test edge cases and boundary conditions."""

#     def test_empty_vulnerabilities_list(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test handling of empty vulnerabilities list."""
#         project_data = {"projectName": "empty-project", "vulnerabilities": []}

#         result = exporter._match_vulnerabilities(project_data)

#         assert len(result) == 0

#     def test_vulnerability_missing_id(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test handling of vulnerability without ID."""
#         vuln_without_id = {k: v for k, v in sample_snyk_vulnerability.items() if k != "id"}

#         # Create warning that would match based on the key pattern
#         warning = SurfWarning(**{**sample_warning_base, "extra": {"key": "test-project-unknown"}})
#         exporter.pipeline.report.warnings = [warning]

#         project_data = {"projectName": "test-project", "vulnerabilities": [vuln_without_id]}

#         result = exporter._match_vulnerabilities(project_data)

#         assert len(result) == 1
#         assert result[0]["tool_vulnerability"]["id"] == "unknown"  # Default fallback

#     def test_merge_subprojects_empty_list(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test merging empty list of projects."""
#         result = exporter._merge_subprojects([])

#         assert result["projectName"] == "Merged Project"
#         assert result["vulnerabilities"] == []

#     def test_merge_vulnerabilities_all_modes(self, exporter: SnykOpenSourceJsonExporter) -> None:
#         """Test all merge vulnerability modes with same data."""
#         matched_vulns: Dict[str, List[MatchedVulnerability]] = {
#             "test-project": [
#                 {
#                     "warning": exporter.pipeline.report.warnings[0],
#                     "tool_vulnerability": sample_snyk_vulnerability,
#                     "original_project_name": "test-project",
#                     "extra": {"upgradable": False, "upgrade_key": None},
#                 }
#             ]
#         }

#         exporter.config = SnykOpenSourceJsonExporterConfig(
#             output_file="test.json", merge_vulnerabilities_mode="no_merge"
#         )
#         result = exporter._merge_vulnerabilities(matched_vulns)
#         assert len(result.findings) == 1
#         assert isinstance(result.findings[0], DefectDojoFinding)

#         exporter.config = SnykOpenSourceJsonExporterConfig(
#             output_file="test.json", merge_vulnerabilities_mode="snyk_id"
#         )
#         result = exporter._merge_vulnerabilities(matched_vulns)
#         assert len(result.findings) == 1
#         assert isinstance(result.findings[0], DefectDojoFinding)

#         exporter.config = SnykOpenSourceJsonExporterConfig(
#             output_file="test.json", merge_vulnerabilities_mode="package_name"
#         )
#         result = exporter._merge_vulnerabilities(matched_vulns)
#         assert len(result.findings) == 1
#         assert isinstance(result.findings[0], DefectDojoFinding)

#         exporter.config = SnykOpenSourceJsonExporterConfig(
#             output_file="test.json", merge_vulnerabilities_mode="package_name_version"
#         )
#         result = exporter._merge_vulnerabilities(matched_vulns)
#         assert len(result.findings) == 1
#         assert isinstance(result.findings[0], DefectDojoFinding)
