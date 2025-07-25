import hashlib
import importlib
import json
import logging
import math
import re
import uuid
from typing import (
    Dict,
    List,
    Literal,
    Optional,
    Set,
    Tuple,
    Type,
)

from pydantic import Field

from surf.accessors.trace import TraceAccessor
from surf.core.config import process_module
from surf.core.exceptions import ConfigError, SurfException
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.fpm.base import FPM
from surf.fpm.method_ids.cache import MethodIdCache
from surf.fpm.method_ids.extractors.base import Extractor
from surf.utils.qol import clamp
from surf.utils.regex import get_effective_prefixes, is_covered
from surf.utils.typing import (
    ExtractorConfig,
    Filter,
    Matches,
    MethodID,
    ProprietaryConfig,
    RawBaseConfig,
    empty_filter,
)

logger = logging.getLogger(__name__)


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
    package: str = warning.extra.get("packageName", "").split(":")[0]

    return description, id, package, language


class SnykTraceFpmConfig(ProprietaryConfig):
    """Configuration for Snyk Test Trace FPM."""

    narrow_down_module_search: bool = Field(
        default=True,
        description="Whether to narrow down the search pattern when a module is a submodule of the package.",
    )
    cache_path: str = Field(..., description="Path to store cached results from previous analyses.")
    refresh_cache: Optional[bool] = Field(default=False, description="Whether to force refresh of cached results.")
    cache_empty: Optional[bool] = Field(default=True, description="Whether to cache empty results after analysis.")
    cache_snyk_functions: Optional[bool] = Field(
        default=True,
        description="Whether to cache the Snyk functions found in the warning.",
    )
    extractor: RawBaseConfig = Field(
        ...,
        description="Configuration for the extractor.",
    )


class SnykTraceFpm(FPM):
    """Scores warnings."""

    config: SnykTraceFpmConfig
    cache: MethodIdCache
    trace: Optional[List[str]]
    filters: Optional[Dict[uuid.UUID, List[Filter]]]
    trace_filters: Set[str]
    method_ids: Optional[Dict[uuid.UUID, List[MethodID]]]
    run_cache: Set[str]
    n_effective_filters: int
    accessor: TraceAccessor
    extractor: Extractor

    def __init__(self, pipeline: PipelineProxy, config: SnykTraceFpmConfig, name: str, weight: float) -> None:
        super().__init__(pipeline=pipeline, config=config, name=name, weight=weight)

        self.cache: MethodIdCache = MethodIdCache(self.config.cache_path)
        self.trace = None
        self.filters = None
        self.trace_filters = set()
        self.method_ids = None
        self.run_cache = set()
        self.n_effective_filters = 0

        module_name, class_name = self.config.extractor.module.rsplit(".", 1)
        module = importlib.import_module(module_name)
        extractor_class: Type[Extractor] = getattr(module, class_name)
        self.extractor: Extractor = extractor_class(
            pipeline=pipeline,
            config=process_module(self.config.extractor, ExtractorConfig).config,
            cache=self.cache,
            refresh_cache=bool(self.config.refresh_cache),
            cache_empty=bool(self.config.cache_empty),
        )

        if pipeline.accessor is None or not isinstance(pipeline.accessor, TraceAccessor):
            raise ConfigError(f"'{pipeline.accessor.__class__.__name__}' does not support trace running.")
        self.accessor = pipeline.accessor

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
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
        matched: Set[re.Pattern[str]] = set()
        for filter in filters:
            matches = self._count_matches(filter)
            # TODO: Handle case where len(filters) > 1 and they share the same package/module/class/method pattern
            # TODO: Handle Java inner classes where class_name contains a '$'
            # TODO: add scoring parameters to config and tune them

            if matches["method_pattern"] > 0:
                logger.debug(f"{warning.unique_id} has a method pattern match: '{filter['method_pattern']}'.")
                return 0.0

            if filter["class_pattern"] and matches["class_pattern"] > 0 and not filter["method_pattern"]:
                logger.debug(f"{warning.unique_id} has a class pattern match: '{filter['class_pattern']}'.")
                return 0.0

            if filter["class_pattern"] and matches["class_pattern"] > 0 and filter["class_pattern"] not in matched:
                logger.debug(
                    f"{warning.unique_id} has {matches['class_pattern']} class pattern matches: "
                    f"'{filter['class_pattern']}'."
                )
                logger.debug("Adding 0.0 score for class pattern match with weight 5.")
                matched.add(filter["class_pattern"])
                # Matching a class pattern but not its method pattern is not a guaranteed true-positive,
                # so we still score it as 0.0, but let it go through the rest of the scoring
                scores.extend([0.0] * 5)  # NOTE: 5 is an arbitrary weight for class pattern matches

            if filter["module_pattern"] and matches["module_pattern"] > 0 and filter["module_pattern"] not in matched:
                logger.debug(
                    f"{warning.unique_id} has {matches['module_pattern']} module pattern matches: "
                    f"'{filter['module_pattern']}'."
                )
                matched.add(filter["module_pattern"])
                score = self._score(matches["module_pattern"], min=0, max=10, easing="easeOut")
                logger.debug(f"Adding {score} score for module pattern match with weight 3.")
                scores.extend([score] * 3)  # NOTE: 3 is an arbitrary weight for module pattern matches

            if (
                filter["package_pattern"]
                and matches["package_pattern"] > 0
                and filter["package_pattern"] not in matched
            ):
                # logger.debug(
                #     f"{warning.unique_id} has {matches['package_pattern']} package pattern matches: "
                #     f"'{filter['package_pattern']}'."
                # )
                matched.add(filter["package_pattern"])
                # FIXME: kinda meh, if only package pattern exists, maybe just return a default score
                # and display count to dev
                threshold = int(len(self.trace) / self.n_effective_filters)
                scores.append(self._score(matches["package_pattern"], min=0, max=threshold, easing="easeIn"))
                # logger.debug(f"Adding {scores[-1]} score for package pattern match with threshold {threshold}.")

        if not scores:
            logger.debug(f"{warning.unique_id} has no matches.")
            return 1.0  # NOTE: Default value for no matches ?

        return sum(scores) / len(scores)

    def _compute_method_ids(self) -> None:
        self.method_ids = {} if self.method_ids is None else self.method_ids
        for warning in self.pipeline.report.warnings:

            description, id, package, language = get_warning_info(warning)
            if not description:
                self.method_ids[warning.unique_id] = []
                continue

            try:
                if warning.extra.get("functions_new"):
                    self.method_ids[warning.unique_id] = [
                        {
                            "module_name": ".".join(func["functionId"]["className"].split(".")[:-1]),
                            "class_name": func["functionId"]["className"].split(".")[-1],
                            "method_name": func["functionId"]["functionName"],
                        }
                        for func in warning.extra["functions_new"]
                    ]
                    logger.debug(f"Snyk functions_new found: {self.method_ids[warning.unique_id]}")
                    if self.config.cache_snyk_functions:
                        self.cache.set(id, json.dumps(self.method_ids[warning.unique_id]))
                    continue
                if warning.extra.get("functions"):
                    self.method_ids[warning.unique_id] = [
                        {
                            "module_name": func["functionId"]["filePath"].rsplit("/", 1)[0].replace("/", "."),
                            "class_name": func["functionId"]["className"],
                            "method_name": func["functionId"]["functionName"],
                        }
                        for func in warning.extra["functions"]
                    ]
                    logger.debug(f"Snyk functions found: {self.method_ids[warning.unique_id]}")
                    if self.config.cache_snyk_functions:
                        self.cache.set(id, json.dumps(self.method_ids[warning.unique_id]))
                    continue
            except KeyError:
                logger.debug("No functions found in Snyk warning.")

            self.method_ids[warning.unique_id] = self.extractor.extract(
                warning=warning,
            )
        if self.cache:
            self.cache.close()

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
            basic_filter = empty_filter()
            package_pattern = re.compile(f"{re.escape(package_name + ".")}.*")
            basic_filter["package_pattern"] = package_pattern
            if not method_ids or method_ids == []:
                self.trace_filters.add(package_pattern.pattern)
                self.filters[warning.unique_id] = [basic_filter]
                continue

            method_ids_filters: List[Filter] = []
            for method_id in method_ids:
                filter: Filter = basic_filter.copy()

                pattern = re.escape(package_name + ".")
                if method_id["module_name"] and package_name != method_id["module_name"]:
                    filter["module_pattern"] = re.compile(f"{re.escape(method_id["module_name"] + ".")}.*")
                    if method_id["module_name"].startswith(package_name):
                        if self.config.narrow_down_module_search:
                            pattern = re.escape(method_id["module_name"] + ".")
                        else:
                            pattern = re.escape(package_name + ".")
                    else:
                        pattern = f"({re.escape(method_id['module_name'])}|{re.escape(package_name)}){re.escape(".")}"

                pattern += ".*"
                self.trace_filters.add(pattern)

                if method_id["class_name"]:
                    pattern += re.escape(method_id["class_name"] + ".")
                    pattern += ".*"
                    filter["class_pattern"] = re.compile(pattern)

                if method_id["method_name"]:
                    pattern += re.escape(method_id["method_name"] + ("." if method_id["class_name"] else ""))
                    pattern += ".*"
                    filter["method_pattern"] = re.compile(pattern)
                method_ids_filters.append(filter)

            self.filters[warning.unique_id] = method_ids_filters

        # O(n^2) is better than checking two equivalent regexes on each method call
        # O(n^2 + m * (n-1)) is better than O(m * n) with m >> n
        # n = 10 and m = 1000, n^2 + m * (n-1) = 9100, m * n = 10000
        if len(self.trace_filters) < 2:
            return

        redundant_filters = set()
        filters = list(self.trace_filters)
        prefixes = {filter: get_effective_prefixes(filter) for filter in filters}

        # Can't detect if two filters make an alternation filter redundant, but it's overkill anyway
        for i in range(len(filters)):
            candidate = filters[i]
            candidate_prefixes = prefixes[candidate]
            is_candidate_redundant = False

            for j in range(len(filters)):
                if i == j:
                    continue

                checker = filters[j]
                checker_prefixes = prefixes[checker]

                if is_covered(candidate_prefixes, checker_prefixes):
                    if is_covered(checker_prefixes, candidate_prefixes):
                        # Both filters cover each other; they are semantically equivalent.
                        # Remove the one that is lexicographically larger.
                        if candidate > checker:
                            is_candidate_redundant = True
                            logger.debug(f"Removing redundant filter: {candidate} is covered by {checker}")
                            break
                    else:
                        is_candidate_redundant = True
                        logger.debug(f"Removing redundant filter: {candidate} is covered by {checker}")
                        break

            if is_candidate_redundant:
                redundant_filters.add(candidate)

        self.trace_filters -= redundant_filters

    def _compute_trace(self) -> None:
        """Computes the trace based on the pipeline and config."""
        if self.filters is None:
            self._compute_filters()
            if self.filters is None:
                raise SurfException("Failed to compute filters.")

        # trace_data = self.accessor.run_with_trace(set())
        trace_data = self.accessor.run_with_trace(self.trace_filters)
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

    def _count_matches(self, filter: Filter) -> Matches:
        """Counts the number of matches for each filter."""
        matches: Matches = {
            "package_pattern": 0,
            "module_pattern": 0,
            "class_pattern": 0,
            "method_pattern": 0,
        }

        if not self.trace:
            return matches

        for call in self.trace:
            if filter["package_pattern"] and filter["package_pattern"].match(call):
                matches["package_pattern"] += 1
            if filter["module_pattern"] and filter["module_pattern"].match(call):
                matches["module_pattern"] += 1
            if filter["class_pattern"] and filter["class_pattern"].match(call):
                matches["class_pattern"] += 1
            if filter["method_pattern"] and filter["method_pattern"].match(call):
                matches["method_pattern"] += 1

        return matches

    def _score(
        self, matches: int, min: int, max: int, easing: Literal["linear", "easeOut", "easeIn"] = "linear"
    ) -> float:
        """
        Scores the warning based on the matches. It is an inverted inverse linear interpolation between min and max

        Args:
            matches (int): The number of matches for the pattern.
            max (int): The number of matches over which a pattern is fully flagged as true-positive.
            min (int): The number of matches below which a pattern is fully flagged as false-positive.
            easing (Literal["linear","easeOut","easeIn"], optional):
                The easing function to apply to the score calculation.
                - "linear": No easing, score is returned directly.
                - "easeOut": Score increase slows down as matches grow (easeInQuart on our inverted LERP).
                - "easeIn": Score increase speeds up as matches grow (easeOutQuart on our inverted LERP).
                Defaults to "linear".

        Returns:
            float: The calculated score.
        """
        if matches == 0 or max <= min or self.trace is None or len(self.trace) == 0:
            return 0.0

        # NOTE: Only concrete match number ? Or weighted normalization under a certain threshold trace length ?
        score = clamp((matches - max) / (min - max), 0.0, 1.0)
        data = {
            "matches": matches,
            "min": min,
            "max": max,
            "score": score,
        }

        if easing == "easeOut":
            score = math.pow(score, 4)
        elif easing == "easeIn":
            score = 1 - math.pow(1 - score, 4)
        data["eased_score"] = score
        logger.debug(f"Scoring data: {data}")

        return clamp(score, 0.0, 1.0)
