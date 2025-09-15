import logging
import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, TypedDict

from pydantic import BaseModel, Field, field_validator, model_validator

from surf.core.exceptions import ConfigError
from surf.core.report import SurfWarning

logger = logging.getLogger(__name__)


class RawBaseConfig(BaseModel):
    module: str
    config: Dict[str, Any] = {}
    model_config = {"extra": "allow"}


class RawConfigModel(BaseModel):
    accessor: Optional[RawBaseConfig] = None
    importer: RawBaseConfig
    pre_processors: Optional[List[RawBaseConfig]] = []
    fpm: Optional[List[RawBaseConfig]] = []
    post_processors: Optional[List[RawBaseConfig]] = []
    exporters: Optional[List[RawBaseConfig]] = []


class ProprietaryConfig(BaseModel):
    """Specific module configuration. Needs to be inherited to define each module's config."""

    model_config = {"frozen": True, "extra": "forbid"}


class SurfModuleConfig(BaseModel):
    """Base configuration model for modules."""

    module: str = Field(..., description="The name of the module to load.")
    config: ProprietaryConfig = Field(..., description="The specific configuration for the module.")


class AccessorConfig(SurfModuleConfig):
    """Configuration for project accessors."""

    model_config = {"frozen": True}

    target_app_path: str

    @field_validator("target_app_path", mode="before")
    @classmethod
    def resolve_paths(cls, v: str) -> str:
        """Ensures specified paths are resolved to absolute paths."""
        if isinstance(v, str):
            try:
                return str(Path(v).resolve())
            except Exception as e:
                raise ConfigError(f"Invalid path provided: {v}") from e
        else:
            raise ConfigError(f"Invalid path type provided: {type(v)}. Expected string.")


class ImporterConfig(SurfModuleConfig):
    pass


class ProcessorConfig(SurfModuleConfig):
    pass


class TaggerConfig(ProcessorConfig):
    pass


class FilterConfig(ProcessorConfig):
    pass


class SorterConfig(ProcessorConfig):
    pass


class FpmConfig(SurfModuleConfig):
    """Configuration for false-positive mitigation modules."""

    model_config = {"frozen": True}

    name: str = Field(default="")
    weight: float = Field(default=1.0, ge=0.0)  # Ensures weight > 0.0

    @model_validator(mode="before")
    @classmethod
    def set_default_name(cls, data: Any) -> Any:
        """Sets the default name based on module if name is not provided."""
        if isinstance(data, dict):
            if not data.get("name"):
                module_name = data.get("module")
                if module_name:
                    data["name"] = module_name
        return data


class ExporterConfig(SurfModuleConfig):
    pass


# == FPM types ==


class ExtractorConfig(SurfModuleConfig):
    """Configuration for method ID extractors."""

    model_config = {"frozen": True}

    cache_path: Optional[Path] = Field(
        default=None, description="Path to the cache file for method IDs. If not provided, no caching will be used."
    )
    cache_only: bool = Field(
        default=False, description="If True, only uses cached results and does not perform extraction."
    )
    refresh_cache: bool = Field(default=False, description="Whether to refresh the cache.")
    cache_empty: bool = Field(default=True, description="Whether to cache empty results.")


class Filter(TypedDict):
    package_pattern: Optional[re.Pattern[str]]
    module_pattern: Optional[re.Pattern[str]]
    class_pattern: Optional[re.Pattern[str]]
    method_pattern: Optional[re.Pattern[str]]


class Matches(TypedDict):
    package_pattern: int
    module_pattern: int
    class_pattern: int
    method_pattern: int


def empty_filter() -> Filter:
    return {
        "package_pattern": None,
        "module_pattern": None,
        "class_pattern": None,
        "method_pattern": None,
    }


class MethodID(TypedDict):
    module_name: Optional[str]
    class_name: Optional[str]
    method_name: Optional[str]


# == Export types ==


class SnykUpgradeField(TypedDict):
    """Information about upgradable vulnerabilities in Snyk projects."""

    upgradeTo: str
    upgrades: List[str]
    vulns: List[str]


class SnykRemediationField(TypedDict):
    """Remediation information for Snyk projects."""

    unresolved: List[Dict[str, Any]]
    upgrade: Dict[str, SnykUpgradeField]
    patch: Dict[str, Any]
    ignore: Dict[str, Any]
    pin: Dict[str, Any]


class DefectDojoEndpoint(TypedDict):
    """Type definition for an endpoint in DefectDojo findings."""

    protocol: str
    host: str
    port: int
    path: str
    query: str


class DefectDojoFile(TypedDict):
    """Type definition for a file in DefectDojo findings."""

    title: str
    data: str


@dataclass
class DefectDojoFinding:
    """Type definition for a single finding in DefectDojo Generic Findings Import format."""

    title: str
    description: str
    severity: Literal["Critical", "High", "Medium", "Low", "Info"] = "Info"
    date: Optional[str] = date.today().strftime("%Y-%m-%d")
    cwe: Optional[int] = None
    cve: Optional[str] = None
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    cvssv3: Optional[str] = None
    cvssv3_score: Optional[float] = None
    mitigation: Optional[str] = None
    impact: Optional[str] = None
    steps_to_reproduce: Optional[str] = None
    severity_justification: Optional[str] = None
    references: Optional[str] = None
    active: Optional[bool] = None
    verified: Optional[bool] = None
    false_p: Optional[bool] = None
    out_of_scope: Optional[bool] = None
    risk_accepted: Optional[bool] = None
    under_review: Optional[bool] = None
    is_mitigated: Optional[bool] = None
    thread_id: Optional[int] = None
    mitigated: Optional[str] = None
    numerical_severity: Optional[str] = None
    param: Optional[str] = None
    payload: Optional[str] = None
    line: Optional[int] = None
    file_path: Optional[str] = None
    component_name: Optional[str] = None
    component_version: Optional[str] = None
    static_finding: Optional[bool] = None
    dynamic_finding: Optional[bool] = None
    scanner_confidence: Optional[int] = None
    unique_id_from_tool: Optional[str] = None
    vuln_id_from_tool: Optional[str] = None
    sast_source_object: Optional[str] = None
    sast_sink_object: Optional[str] = None
    sast_source_line: Optional[int] = None
    sast_source_file_path: Optional[str] = None
    nb_occurences: Optional[int] = None
    publish_date: Optional[str] = None
    service: Optional[str] = None
    planned_remediation_date: Optional[str] = None
    planned_remediation_version: Optional[str] = None
    effort_for_fixing: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    # vulnerability_ids: List[str] = field(default_factory=list)
    endpoints: List[DefectDojoEndpoint] = field(default_factory=list)
    files: List[DefectDojoFile] = field(default_factory=list)


@dataclass
class DefectDojoGenericFindingsImport:
    """Type definition for DefectDojo Generic Findings Import format."""

    name: str = "Generic Findings Import"
    type: str = "Generic Findings Import"
    version: str = "1.0"
    description: str = "Generic Findings Import format for DefectDojo generated by SURF."
    dynamic_tool: bool = False
    static_tool: bool = False
    soc: bool = False
    findings: List[DefectDojoFinding] = field(default_factory=list)


class MatchedVulnerability(TypedDict):
    """A matched vulnerability with its associated warning and tool vulnerability data."""

    warning: "SurfWarning"
    tool_vulnerability: Dict[str, Any]
    original_project_name: str
    extra: Dict[str, Any]
