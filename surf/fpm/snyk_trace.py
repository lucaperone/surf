import hashlib
import json
import logging
import math
import re
import sqlite3
import uuid
from typing import (
    Any,
    Dict,
    List,
    Literal,
    Optional,
    Set,
    Type,
    TypedDict,
    cast,
)

from llama_cpp import (
    ChatCompletionRequestResponseFormat,
    Llama,
)
from pydantic import Field

from surf.accessors.trace import TraceAccessor
from surf.core.exceptions import ConfigError, SurfException
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.fpm.base import FPM
from surf.utils.qol import clamp
from surf.utils.regex import get_effective_prefixes, is_covered
from surf.utils.typing import ProprietaryConfig

logger = logging.getLogger(__name__)


ROLE = """
You are a helpful assistant that outputs in JSON.
You are an expert in Snyk Open-Source vulnerabilities.
Your goal is to extract the method IDs from the description of a Snyk Open-Source vulnerability.
Please format it as an array of JSON objects with three keys "module_name", "class_name", and "func_name", each filled with the correct value or left null.
When possible extrapolate the full id of a method.
Here is a short example:
For the description: "Affected versions of this package are vulnerable to Regular Expression Denial of Service (ReDoS) via the `chars()` and `words()` methods in the `django.utils.text.Truncator` function."
You need to answer with:

```json
[
  {
    "module_name": "django.utils.text",
    "class_name": "Truncator",
    "method_name": "chars"
  },
  {
    "module_name": "django.utils.text",
    "class_name": "Truncator",
    "method_name": "words"
  }
]
```

If you're not sure of your answer, you can answer with "null".
"""  # noqa: E501

PROMPT = """
Here is the description for the vulnerability{{package}}{{language}}, please extract the method IDs from it:

```md
{{description}}
```
"""  # noqa: E501

RESPONSE_FORMAT: ChatCompletionRequestResponseFormat = {
    "type": "json_object",
    "schema": {
        "type": "array",
        "items": {
            "type": "object",
            "properties": {
                "module_name": {"type": ["string", "null"]},
                "class_name": {"type": ["string", "null"]},
                "method_name": {"type": ["string", "null"]},
            },
            "required": ["module_name", "class_name", "method_name"],
        },
    },
}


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


# TODO: Extract this to an external MethodIDCache class
class ResponseCache:
    def __init__(self, db_path: str) -> None:
        self.conn = sqlite3.connect(db_path)
        self.cursor = self.conn.cursor()
        self.cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS responses (
                id TEXT PRIMARY KEY,
                response TEXT
            )
        """
        )
        self.conn.commit()

    def get(self, id: str) -> Optional[List[MethodID]]:
        self.cursor.execute("SELECT response FROM responses WHERE id = ?", (id,))
        result = self.cursor.fetchone()
        if not result:
            return None

        result = result[0]
        return cast(List[MethodID], json.loads(result))

    def set(self, id: str, response: str) -> None:
        self.cursor.execute("REPLACE INTO responses (id, response) VALUES (?, ?)", (id, response))
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()


class SnykTraceFpmConfig(ProprietaryConfig):
    """Configuration for Snyk Test Trace FPM."""

    mode: Literal["local", "remote", "cache-only"] = Field(
        default="local",
        description="Operating mode for the trace analysis. 'local' uses a local model, "
        "'remote' uses a remote API, and 'cache-only' uses cached results only.",
    )
    narrow_down_module_search: bool = Field(
        default=True,
        description="Whether to narrow down the search pattern when a module is a submodule of the package.",
    )
    max_retries: int = Field(default=3, description="Maximum number of retry attempts for failed operations.")
    temperature: float = Field(
        default=0.0,
        description="Initial sampling temperature for the model. Lower values make output more deterministic.",
    )
    temperature_increment: float = Field(
        default=0.1,
        description="Amount to increase temperature by on each retry attempt.",
    )
    max_retry_temperature: float = Field(
        default=0.3,
        description="Maximum temperature to use during retries. "
        "Temperature will be increased during retries to introduce more variability in responses.",
    )
    top_k: int = Field(
        default=40,
        description="Initial top_k parameter for the model. Controls diversity of token selection.",
    )
    top_k_increment: int = Field(
        default=20,
        description="Amount to increase top_k by on each retry attempt.",
    )
    max_retry_top_k: int = Field(
        default=100,
        description="Maximum top_k to use during retries. "
        "top_k will be increased during retries to introduce more diversity in responses.",
    )
    local_model_path: Optional[str] = Field(
        default=None, description="Path to the local model files if using 'local' mode."
    )
    remote_model_token: Optional[str] = Field(
        default=None, description="Authentication token for the remote API if using 'remote' mode."
    )
    llama_config: Optional[Dict[str, Any]] = Field(
        default=None, description="Additional configuration parameters for the LLama model."
    )
    cache_path: str = Field(..., description="Path to store cached results from previous analyses.")
    refresh_cache: Optional[bool] = Field(default=False, description="Whether to force refresh of cached results.")
    cache_empty: Optional[bool] = Field(default=True, description="Whether to cache empty results after analysis.")
    cache_snyk_functions: Optional[bool] = Field(
        default=True,
        description="Whether to cache the Snyk functions found in the warning.",
    )


class SnykTraceFpm(FPM):
    """Scores warnings."""

    config: SnykTraceFpmConfig
    llm: Optional[Llama]
    cache: ResponseCache
    trace: Optional[List[str]]
    filters: Optional[Dict[uuid.UUID, List[Filter]]]
    trace_filters: Set[str]
    method_ids: Optional[Dict[uuid.UUID, List[MethodID]]]
    run_cache: Set[str]
    n_effective_filters: int

    def __init__(self, pipeline: PipelineProxy, config: SnykTraceFpmConfig, name: str, weight: float) -> None:
        super().__init__(pipeline=pipeline, config=config, name=name, weight=weight)

        self.cache: ResponseCache = ResponseCache(self.config.cache_path)
        self.llm = None
        self.trace = None
        self.filters = None
        self.trace_filters = set()
        self.method_ids = None
        self.run_cache = set()
        self.n_effective_filters = 0

        if pipeline.accessor is None or not isinstance(pipeline.accessor, TraceAccessor):
            raise ConfigError(f"'{pipeline.accessor.__class__.__name__}' does not support trace running.")
        self.accessor = pipeline.accessor

    def __del__(self, **args: Any) -> None:
        if self.cache:
            self.cache.close()
        if self.llm:
            self.llm.close()

    def _init_llm(self) -> None:
        """Initialize the LLM model."""
        if self.config.mode == "local":
            if not self.config.local_model_path:
                raise ConfigError("Local model path is required for local mode.")
            self.llm = Llama(
                model_path=self.config.local_model_path,
                **self.config.llama_config if self.config.llama_config else {},
            )
        elif self.config.mode == "remote":
            if not self.config.remote_model_token:
                raise ConfigError("Remote model token is required for remote mode.")
        elif self.config.mode == "cache-only":
            pass
        else:
            raise ConfigError("Invalid mode. Choose 'local' or 'remote'.")  # pragma: no cover

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        return SnykTraceFpmConfig

    def predict(self, warning: SurfWarning) -> Optional[float]:
        logger.debug("")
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
                logger.debug(
                    f"{warning.unique_id} has {matches['package_pattern']} package pattern matches: "
                    f"'{filter['package_pattern']}'."
                )
                matched.add(filter["package_pattern"])
                # FIXME: kinda meh, if only package pattern exists, maybe just return a default score
                # and display count to dev
                threshold = int(len(self.trace) / self.n_effective_filters)
                scores.append(self._score(matches["package_pattern"], min=0, max=threshold, easing="easeIn"))
                logger.debug(f"Adding {scores[-1]} score for package pattern match with threshold {threshold}.")

        if not scores:
            logger.debug(f"{warning.unique_id} has no matches.")
            return 1.0  # NOTE: Default value for no matches ?

        return sum(scores) / len(scores)

    def _extract_method_ids(
        self, id: str, description: str, package: Optional[str] = None, language: Optional[str] = None
    ) -> List[MethodID]:
        """Extracts method IDs from the description using the LLM."""
        # TODO: extract this logic to a DescriptionMethodIDExtractor class
        logger.debug(f"Extracting method IDs for '{id}'")

        if not self.config.refresh_cache or id in self.run_cache:
            cache_hit = self.cache.get(id)
            if cache_hit is not None:
                logger.debug(f"Cache hit: {cache_hit}")
                return cache_hit
            elif self.config.mode == "cache-only":
                return []

        if self.llm is None:
            self._init_llm()
            if self.llm is None:
                raise SurfException("Failed to initialize the LLM.")

        prompt = (
            PROMPT.replace("{{description}}", description)
            .replace("{{package}}", f" affecting the package `{package}`" if package else "")
            .replace("{{language}}", f" written in `{language}`" if language else "")
        )

        for attempt in range(self.config.max_retries):
            logger.debug(f"Attempt {attempt + 1}/{self.config.max_retries}")

            response = self.llm.create_chat_completion(
                messages=[
                    {"role": "system", "content": ROLE},
                    {"role": "user", "content": prompt},
                ],
                response_format=RESPONSE_FORMAT,
                temperature=clamp(
                    self.config.temperature + attempt * self.config.temperature_increment,
                    0.0,
                    self.config.max_retry_temperature,
                ),
                top_k=clamp(
                    self.config.top_k + attempt * self.config.top_k_increment,
                    1,
                    self.config.max_retry_top_k,
                ),
            )

            if not isinstance(response, Dict):
                continue

            try:
                answer = response["choices"][0]["message"]["content"]
                if not answer or answer == "[]":
                    continue

                # Extract the JSON array from the response
                json_search = re.search(r"\[(.*)\]", answer, re.DOTALL)
                if not json_search or not json_search.group(1):
                    continue

                json_string = f"[\n{json_search.group(1)}\n]"
                json_obj = json.loads(json_string)

                # Validate the structure of parsed JSON -> List[MethodID]
                if not (
                    isinstance(json_obj, list)
                    and all(
                        isinstance(item, dict)
                        and set(item.keys()) == {"module_name", "class_name", "method_name"}
                        and all(isinstance(item[key], (str, type(None))) for key in item)
                        for item in json_obj
                    )
                ):
                    continue

                json_obj = cast(List[MethodID], json_obj)

                # Skip responses that don't provide useful information
                if all(
                    (item["module_name"] is None or item["module_name"] == package)
                    and item["class_name"] is None
                    and item["method_name"] is None
                    for item in json_obj
                ):
                    logger.debug("LLM response contains no useful information, skipping.")
                    continue

                # Infer class names from module names when appropriate
                # (When module ends with CamelCase name, it's likely a class)
                for item in json_obj:
                    if item["class_name"] is None and item["module_name"] is not None:
                        parts = item["module_name"].split(".")
                        if parts and len(parts) > 0 and (parts[-1][0].isupper()):
                            logger.debug(f"Class name extracted from module name: {parts[-1]}")
                            item["class_name"] = parts[-1]
                            item["module_name"] = ".".join(parts[:-1])

                self.cache.set(id, json.dumps(json_obj))
                self.run_cache.add(id)
                return json_obj

            except (KeyError, json.JSONDecodeError):
                continue

        if self.config.cache_empty and (not self.config.refresh_cache or not self.cache.get(id)):
            self.cache.set(id, "[]")
            self.run_cache.add(id)
        return []

    def _compute_method_ids(self) -> None:
        self.method_ids = {} if self.method_ids is None else self.method_ids
        for warning in self.pipeline.report.warnings:
            # TODO: extract this logic to a SnykMethodIDExtractor class
            # NOTE: this class becomes TraceFPM

            description: Optional[str] = warning.description.split("\n## Remediation")[0]
            if not description:
                self.method_ids[warning.unique_id] = []
                continue

            id: str = warning.extra.get("vuln_id_from_tool", hashlib.sha256(description.encode()).hexdigest())
            language: Optional[str] = warning.extra.get("language")
            package: str = warning.extra.get("packageName", "").split(":")[0]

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

            self.method_ids[warning.unique_id] = self._extract_method_ids(
                id=id,
                description=description,
                package=package,
                language=language,
            )
        if self.llm:
            self.llm.close()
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
                    pattern += re.escape(method_id["class_name"])
                    pattern += ".*"
                    filter["class_pattern"] = re.compile(pattern)

                if method_id["method_name"]:
                    pattern += re.escape(method_id["method_name"])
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

        # trace_data = self.accessor.run_with_trace(self.trace_filters)
        with open(self.pipeline.config.accessor.config.trace_file, "r") as f:  # type: ignore
            trace_data = json.load(f)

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
            easing (Literal["linear","easeOut","easeIn"], optional): The easing function to apply to the score calculation.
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
