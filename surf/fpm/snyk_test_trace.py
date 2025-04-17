import hashlib
import json
import logging
import math
import os
import re
import sqlite3
import sys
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

from colorlog import ColoredFormatter
from llama_cpp import (
    ChatCompletionRequestResponseFormat,
    Llama,
)

from surf.core.exceptions import ConfigError, SurfException
from surf.core.pipeline_proxy import PipelineProxy
from surf.core.report import SurfWarning
from surf.fpm.base import FPM
from surf.utils.file_handlers import load_json
from surf.utils.qol import clamp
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

TEST_DESCRIPTION = "## Overview\n[rack](https://rack.github.io/) is a minimal, modular and adaptable interface for developing web applications in Ruby. By wrapping HTTP requests and responses in the simplest way possible, it unifies and distills the API for web servers, web frameworks, and software in between (the so-called middleware) into a single method call.\n\nAffected versions of this package are vulnerable to Relative Path Traversal in the `can_serve()` function in `Rack::Static` that enables local file inclusion. An attacker who knows the exact path to any file in the `root:` file directory can access it by supplying a path traversing pathname.\n## Remediation\nUpgrade `rack` to version 2.2.13, 3.0.14, 3.1.12 or higher.\n## References\n- [GitHub Commit](https://github.com/rack/rack/commit/50caab74fa01ee8f5dbdee7bb2782126d20c6583)\n- [GitHub Commit](https://github.com/rack/rack/commit/70cb3228c755c2d066c108a9c59fbe67aff8e889)\n"  # noqa: E501

INVALID_ANSWER: Literal["<INVALID_ANSWER>"] = "<INVALID_ANSWER>"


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

    def get(self, id: str) -> Optional[List[MethodID]] | Literal["<INVALID_ANSWER>"]:
        self.cursor.execute("SELECT response FROM responses WHERE id = ?", (id,))
        result = self.cursor.fetchone()
        if not result:
            return None

        result = result[0]
        if result == INVALID_ANSWER:
            return INVALID_ANSWER

        return cast(List[MethodID], json.loads(result))

    def set(self, id: str, response: str) -> None:
        self.cursor.execute("REPLACE INTO responses (id, response) VALUES (?, ?)", (id, response))
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()


class SnykTestTraceFpmConfig(ProprietaryConfig):
    """Configuration for Snyk Test Trace FPM."""

    mode: Literal["local", "remote", "cache-only"] = "local"
    max_retries: int = 3
    temperature: float = 0.0
    max_retry_temperature: float = 0.3
    local_model_path: Optional[str] = None
    remote_model_token: Optional[str] = None  # NOTE: other remote fields tbd
    llama_config: Optional[Dict[str, Any]] = None  # NOTE: "local_config" and "remote_config" for better separation?
    cache_path: str
    refresh_cache: Optional[bool] = False
    cache_invalid: Optional[bool] = True


class SnykTestTraceFpm(FPM):
    """Scores warnings."""

    config: SnykTestTraceFpmConfig
    llm: Optional[Llama]
    cache: ResponseCache
    trace: Optional[List[str]]
    filters: Optional[Dict[uuid.UUID, List[Filter]]]
    trace_filters: Set[str]
    method_ids: Optional[Dict[uuid.UUID, Optional[List[MethodID]] | Literal["<INVALID_ANSWER>"]]]
    run_cache: Set[str]
    n_effective_filters: int

    def __init__(self, pipeline: PipelineProxy, config: SnykTestTraceFpmConfig, name: str, weight: float) -> None:
        super().__init__(pipeline=pipeline, config=config, name=name, weight=weight)

        self.cache: ResponseCache = ResponseCache(self.config.cache_path)
        self.llm = None
        self.trace = None
        self.filters = None
        self.trace_filters = set()
        self.method_ids = None
        self.run_cache = set()
        self.n_effective_filters = 0

    def __del__(self, **args: Any) -> None:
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
            raise ConfigError("Invalid mode. Choose 'local' or 'remote'.")

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        return SnykTestTraceFpmConfig

    def predict(self, warning: SurfWarning) -> Optional[float]:
        if self.trace is None:
            self._compute_trace()

        if self.trace is None:
            raise SurfException("Failed to compute the trace.")

        if self.trace == [] or self.filters is None:  # filters check for typing
            return None

        print()

        filters = self.filters[warning.unique_id]
        if not filters or all(all(value is None for value in filter.values()) for filter in filters):
            logger.debug(f"Warning {warning.unique_id} has no filters.")
            return None

        scores: List[float] = []
        for filter in filters:
            matches = self._count_matches(filter)
            if matches["method_pattern"] > 0:
                logger.debug(f"{warning.unique_id} has a method pattern match.")
                return 0.0  # Vulnerable method used, not a false positive #NOTE: Find a way to bypass weighted sum?
            if filter["class_pattern"] and not filter["method_pattern"] and matches["class_pattern"] > 0:
                logger.debug(f"{warning.unique_id} has a class pattern match.")
                return 0.0  # Vulnerable class used, not a false positive #NOTE: Find a way to bypass weighted sum?
            if matches["module_pattern"] > 0:
                logger.debug(f"{warning.unique_id} has {matches['module_pattern']} module pattern matches.")
                scores.append(
                    self._score(matches["module_pattern"], min=0.0, max=0.2, easing="linear")
                )  # TODO: add options to config
            if matches["package_pattern"] > 0:
                scores.append(self._score(matches["package_pattern"], min=0.5, max=2.0, easing="exp"))
            # NOTE: min and max values are arbitrary, need to be tuned
        if not scores:
            logger.debug(f"Warning {warning.unique_id} has no matches.")
            return 1.0  # NOTE: Default value for no matches ?

        return sum(scores) / len(scores)

    def _return_invalid_answer(self, id: str) -> Literal["<INVALID_ANSWER>"]:
        """Returns the invalid answer constant and caches it."""
        if self.config.cache_invalid:
            self.cache.set(id, INVALID_ANSWER)
        return INVALID_ANSWER

    def _extract_method_ids(
        self, id: str, description: str, package: Optional[str] = None, language: Optional[str] = None
    ) -> Optional[List[MethodID]] | Literal["<INVALID_ANSWER>"]:
        """Extracts method IDs from the description using the LLM."""
        if not self.config.refresh_cache or id in self.run_cache:
            cache = self.cache.get(id)
            if cache:
                return cache
            elif self.config.mode == "cache-only":
                return None

        if self.llm is None:
            self._init_llm()

        if self.llm is None:
            raise SurfException("Failed to initialize the LLM.")

        prompt = (
            PROMPT.replace("{{description}}", description)
            .replace("{{package}}", f" affecting the package `{package}`" if package else "")
            .replace("{{language}}", f" written in `{language}`" if language else "")
        )

        logger.debug(f"Extracting method IDs for '{id}'")
        for attempt in range(self.config.max_retries):
            logger.debug(f"Attempt {attempt + 1}/{self.config.max_retries}")
            response = self.llm.create_chat_completion(
                messages=[
                    {
                        "role": "system",
                        "content": ROLE,
                    },
                    {
                        "role": "user",
                        "content": prompt,
                    },
                ],
                response_format=RESPONSE_FORMAT,
                temperature=clamp(self.config.temperature + attempt * 0.1, 0.0, self.config.max_retry_temperature),
            )

            if isinstance(response, Dict):
                try:
                    answer = response["choices"][0]["message"]["content"]
                except KeyError:
                    continue
            else:
                continue

            if not answer or answer == "[]":
                continue

            json_search = re.search(r"\[(.*)\]", answer, re.DOTALL)
            json_string = ""
            if json_search:
                if not json_search.group(1):
                    continue
                json_string = f"[\n{json_search.group(1)}\n]"
            else:
                continue

            try:
                json_obj = json.loads(json_string)

                # Validate that json_obj fits the List[MethodID] type
                if isinstance(json_obj, list) and all(
                    isinstance(item, dict)
                    and set(item.keys()) == {"module_name", "class_name", "method_name"}
                    and all(isinstance(item[key], (str, type(None))) for key in item)
                    for item in json_obj
                ):
                    json_obj = cast(List[MethodID], json_obj)
                    self.cache.set(id, json_string)
                    self.run_cache.add(id)
                    return json_obj
                else:
                    continue
            except json.JSONDecodeError:
                continue
        return self._return_invalid_answer(id)

    def _compute_method_ids(self) -> None:
        self.method_ids = {}
        for warning in self.pipeline.report.warnings:
            description: Optional[str] = warning.description.split("\n## Remediation")[0]
            if not description:
                self.method_ids[warning.unique_id] = None
                continue
            id: str = warning.extra.get("vuln_id_from_tool", hashlib.sha256(description.encode()).hexdigest())

            language: Optional[str] = warning.extra.get("language")
            package: str = warning.extra.get("packageName", "").split(":")[0]

            self.method_ids[warning.unique_id] = self._extract_method_ids(
                id=id,
                description=description,
                package=package,
                language=language,
            )

    def _compute_filters(self) -> None:
        """Computes the filters based on the pipeline and config."""
        if self.method_ids is None:
            self._compute_method_ids()

        if self.method_ids is None:
            raise SurfException("Failed to compute method IDs")

        self.filters = {}
        for warning in self.pipeline.report.warnings:
            package_name = warning.extra.get("packageName", "").split(":")[0]
            if not package_name and not isinstance(package_name, str):
                continue
            package_name = str(package_name)

            method_ids = self.method_ids[warning.unique_id]
            basic_filter = empty_filter()
            basic_filter["package_pattern"] = re.compile(f"{re.escape(package_name + ".")}.*")
            if not method_ids or method_ids == INVALID_ANSWER:
                self.filters[warning.unique_id] = [basic_filter]
                continue

            method_ids_filters: List[Filter] = []
            for method_id in method_ids:
                filter: Filter = basic_filter.copy()

                pattern = re.escape(package_name + ".")
                if method_id["module_name"] and package_name != method_id["module_name"]:
                    filter["module_pattern"] = re.compile(f"{re.escape(method_id["module_name"] + ".")}.*")
                    if method_id["module_name"].startswith(package_name):
                        # If module is a submodule of the package, do we narrow down the search?
                        narrow_down = False
                        if narrow_down:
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
        redundant_filters = set()
        for filter1 in self.trace_filters:
            for filter2 in self.trace_filters:
                if filter1 != filter2 and filter1.startswith(filter2[:-2]):
                    logger.debug(f"Removing redundant filter: {filter1} is covered by {filter2}")
                    redundant_filters.add(filter1)
                    break

        self.trace_filters -= redundant_filters

    def _compute_trace(self) -> None:
        """Computes the trace based on the pipeline and config."""
        if self.filters is None:
            self._compute_filters()

        if self.filters is None:
            raise SurfException("Failed to compute filters")

        if (
            not self.pipeline
            or not self.pipeline.accessor
            or not hasattr(self.pipeline.accessor, "run_tests_with_trace")
        ):
            raise ConfigError(f"'{self.pipeline.accessor.__class__.__name__}' does not support trace running.")

        # trace_data = self.pipeline.accessor.run_tests_with_trace(self.trace_filters)
        with open(self.pipeline.config.accessor.config.trace_file, "r") as f:
            trace_data = json.load(f)

        if not isinstance(trace_data, list) or not all(isinstance(item, str) for item in trace_data):
            raise ConfigError(
                f"'{self.pipeline.accessor.__class__.__name__}': run_tests_with_trace() should return List[str]"
            )

        # HACK: Bad OOP, run_test_with_trace() -> List[str] should be detected
        self.trace = cast(List[str], trace_data)

        if self.trace == []:
            logger.warning("Trace is empty.")

        self.n_effective_filters = 0
        for filter in self.trace_filters:
            for call in self.trace:
                if re.match(filter, call):
                    self.n_effective_filters += 1
                    break

        logger.debug(
            f"Found {self.n_effective_filters} effective filters out of {len(self.trace_filters)} total filters"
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

    def _score(self, matches: int, min: float, max: float, easing: Literal["linear", "exp", "log"] = "linear") -> float:
        """
        Scores the warning based on the matches.

        Args:
            matches (int): The number of matches for the pattern.
            max (float, optional): The maxium normalized value over which a pattern gets a score of 1.0.
            min (float, optional): The minimum normalized value under which a pattern gets a score of 0.0.
            easing (Literal["linear","exp","log"], optional): The easing function to apply to the score calculation.
                - "linear": No easing, score is returned directly.
                - "exp": "Exponential" easing (easeInQuart).
                - "log": "Logarithmic" easing (easeOutQuart).
                Defaults to "linear".

        Returns:
            float: The calculated score.
        """
        if matches == 0 or max <= min or self.trace is None or len(self.trace) == 0:
            return 0.0

        # Ratio of filters to traced methods, inverse of the average number of traced methods per filter
        normalizing_factor = self.n_effective_filters / len(self.trace)

        # Normalize the matches to remove the impact of the app size and number of filters
        normalized_matches = matches * normalizing_factor

        """
        Score is an inverted inverse linear interpolation between min and max
        
        min is when we start considering the number of "uses" of a vulnerable package/module as relevant
        max is when we consider the number of uses as sufficient to fully flag the warning as true positive
        
        """
        # TODO: add concrete match number to computation.
        # 23 matches on a 23 calls trace currentrly has same score as 10k calls on a 10k calls trace (for 1 filter)
        # Only concrete match number ? Or weighted normalization under a certain threshold trace length ?
        score = (normalized_matches - max) / (min - max)
        data = {
            "matches": matches,
            "effective_filters": self.n_effective_filters,
            "trace_length": len(self.trace),
            "normalizing_factor": normalizing_factor,
            "normalized_matches": normalized_matches,
            "min": min,
            "max": max,
            "score": score,
            "eased_score": score,
            "clamped_score": score,
        }

        if easing == "exp":
            score = math.pow(score, 4)
        elif easing == "log":
            score = 1 - math.pow(1 - score, 4)

        data["eased_score"] = score
        data["clamped_score"] = clamp(score, 0.0, 1.0)
        print(json.dumps(data, indent=2))

        return clamp(score, 0.0, 1.0)
