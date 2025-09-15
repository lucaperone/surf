import json
import logging
import re
import uuid
from typing import (
    Dict,
    List,
    Optional,
    Set,
    Type,
)

from pydantic import Field

from surf.accessors.callgraph import CallGraphAccessor
from surf.core.exceptions import ConfigError, SurfException
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.fpm.base import FPM
from surf.fpm.method_ids.extractors.base import Extractor
from surf.utils.fpm import compute_filters, count_matches, parse_filter
from surf.utils.modules import init_module
from surf.utils.snyk import get_warning_info
from surf.utils.typing import (
    ExtractorConfig,
    Filter,
    MethodID,
    ProprietaryConfig,
    empty_filter,
)

logger = logging.getLogger(__name__)


class SnykTraceFpmConfig(ProprietaryConfig):
    """Configuration for Snyk Test Trace FPM."""

    narrow_down_module_search: bool = Field(
        default=True,
        description="Whether to narrow down the search pattern when a module is a submodule of the package.",
    )
    cache_snyk_functions: Optional[bool] = Field(
        default=True,
        description="Whether to cache the Snyk functions found in the warning.",
    )
    extractor: Optional[ExtractorConfig] = Field(
        default=None,
        description="Configuration for the extractor.",
    )


class SnykTraceFpm(FPM):
    """Scores warnings."""

    config: SnykTraceFpmConfig
    trace: Optional[List[str]]
    filters: Optional[Dict[uuid.UUID, List[Filter]]]
    trace_filters: Set[str]
    method_ids: Optional[Dict[uuid.UUID, List[MethodID]]]
    n_effective_filters: int
    accessor: CallGraphAccessor
    extractor: Optional[Extractor]

    def __init__(self, pipeline: PipelineProxy, config: SnykTraceFpmConfig, name: str, weight: float) -> None:
        super().__init__(pipeline=pipeline, config=config, name=name, weight=weight)

        self.trace = None
        self.filters = None
        self.trace_filters = set()
        self.method_ids = None
        self.n_effective_filters = 0

        self.extractor = init_module(Extractor, pipeline, self.config.extractor) if self.config.extractor else None

        if pipeline.accessor is None or not isinstance(pipeline.accessor, CallGraphAccessor):
            raise ConfigError(f"'{pipeline.accessor.__class__.__name__}' does not support trace running.")
        self.accessor = pipeline.accessor

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return SnykTraceFpmConfig

    def predict(self, warning: SurfWarning) -> Optional[float]:
        # logger.debug("")
        if self.trace is None:
            self._compute_trace()
            if self.trace is None:
                raise SurfException("Failed to compute the trace.")

        if self.trace == [] or self.filters is None:
            return None

        filters = self.filters[warning.unique_id]
        if not filters or all(all(value is None for value in filter.values()) for filter in filters):
            logger.debug(f"Warning {warning.unique_id} has no filters.")
            return None

        scores: List[float] = []
        for filter in filters:
            matches = count_matches(self.trace or [], filter)
            # TODO: Handle Java inner classes where class_name contains a '$'

            top_level = (
                "method"
                if filter["method_pattern"]
                else "class" if filter["class_pattern"] else "module" if filter["module_pattern"] else "package"
            )

            if matches["method_pattern"] > 0:
                return 0.0
            if filter["class_pattern"] and matches["class_pattern"] > 0:
                scores.append(0.0 if top_level == "class" else 0.1)
            if filter["module_pattern"] and matches["module_pattern"] > 0:
                scores.append(0.1 if top_level == "module" else 0.4)
            if filter["package_pattern"] and matches["package_pattern"] > 0:
                scores.append(0.4 if top_level == "package" else 0.7)

        if not scores:
            logger.debug(f"{warning.unique_id} has no matches.")
            return 1.0

        return min(scores)

    def _compute_method_ids(self) -> None:
        self.method_ids = {} if self.method_ids is None else self.method_ids
        for warning in self.pipeline.report.warnings:

            self.method_ids[warning.unique_id] = []

            if warning.extra.get("functions_new"):
                self.method_ids[warning.unique_id].extend(
                    [
                        {
                            "module_name": ".".join(func["functionId"]["className"].split(".")[:-1]),
                            "class_name": func["functionId"]["className"].split(".")[-1],
                            "method_name": func["functionId"]["functionName"],
                        }
                        for func in warning.extra["functions_new"]
                    ]
                )
                logger.debug(f"Snyk functions_new found: {self.method_ids[warning.unique_id]}")

            if warning.extra.get("functions"):
                self.method_ids[warning.unique_id].extend(
                    [
                        {
                            "module_name": func["functionId"]["filePath"].rsplit("/", 1)[0].replace("/", "."),
                            "class_name": func["functionId"]["className"],
                            "method_name": func["functionId"]["functionName"],
                        }
                        for func in warning.extra["functions"]
                    ]
                )
                logger.debug(f"Snyk functions found: {self.method_ids[warning.unique_id]}")

            if self.extractor:
                try:
                    extracted_method_ids = self.extractor.extract(
                        warning=warning,
                    )
                except Exception as e:
                    logger.warning(f"Failed to extract method IDs for warning {warning.unique_id}: {e}")
                    extracted_method_ids = []

                self.method_ids[warning.unique_id].extend(extracted_method_ids)

        if self.extractor is not None:
            del self.extractor

    def _compute_filters(self) -> None:
        """Computes the filters based on the pipeline and config."""
        if self.method_ids is None:
            self._compute_method_ids()
            if self.method_ids is None:
                raise SurfException("Failed to compute method IDs.")

        self.filters = {}
        for warning in self.pipeline.report.warnings:
            package_name = warning.extra.get("packageName", "").split(":")[0]
            if not package_name or not isinstance(package_name, str):
                self.filters[warning.unique_id] = [empty_filter()]
                continue
            package_name = str(package_name)

            method_ids = self.method_ids[warning.unique_id]

            method_ids_filters, trace_filters = compute_filters(
                method_ids=method_ids,
                package_name=package_name,
                narrow_down_module_search=self.config.narrow_down_module_search,
            )

            self.filters[warning.unique_id] = method_ids_filters
            self.trace_filters.update(trace_filters)

        # O(n^2) is better than checking two equivalent regexes on each method call
        # O(n^2 + m * (n-1)) is better than O(m * n) with m >> n
        # n = 10 and m = 1000, n^2 + m * (n-1) = 9100, m * n = 10000
        if len(self.trace_filters) < 2:
            return

        # Remove redundant filters based on package/class coverage
        redundant_filters: set[str] = set()
        redundant_filters.add("org\\.h2\\.")  # H2 is very noisy and not relevant for most projects
        parsed_filters = [(f, *parse_filter(f)) for f in self.trace_filters]

        for i, (candidate_filter, candidate_package, candidate_class) in enumerate(parsed_filters):
            for j, (checker_filter, checker_package, checker_class) in enumerate(parsed_filters):
                if i == j:
                    continue

                if not candidate_package or not checker_package:
                    continue

                # Only package filters (checker_class is None) can make other filters redundant
                is_covered = checker_class is None and candidate_package.startswith(checker_package)

                if is_covered:
                    redundant_filters.add(candidate_filter)
                    filter_type = "class" if candidate_class else "package"
                    logger.debug(
                        f"Removing redundant {filter_type} filter: {candidate_filter} is covered by {checker_filter}"
                    )
                    break

        self.trace_filters -= redundant_filters

    def _compute_trace(self) -> None:
        """Computes the trace based on the pipeline and config."""
        if self.filters is None:
            self._compute_filters()
            if self.filters is None:
                raise SurfException("Failed to compute filters.")

        # trace_data = self.accessor.get_callgraph(set())
        trace_data = self.accessor.get_callgraph(self.trace_filters)
        # with open(self.pipeline.config.accessor.config.trace_file, "r") as f:  # type: ignore
        #     trace_data = json.load(f)

        self.trace = trace_data

        if self.trace == [] or self.trace is None:
            logger.warning("Trace is empty.")
            return

        self.n_effective_filters = 0
        for filter in self.trace_filters:
            for call in self.trace:
                if re.match(filter, call):
                    self.n_effective_filters += 1
                    break

        logger.debug(
            f"Found {self.n_effective_filters} effective filters out of {len(self.trace_filters)} total filters.\n"
        )
