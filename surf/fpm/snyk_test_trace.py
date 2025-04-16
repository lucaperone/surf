import hashlib
import json
import logging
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


class Filters(TypedDict):
    package_pattern: Optional[re.Pattern[str]]
    module_pattern: Optional[re.Pattern[str]]
    class_pattern: Optional[re.Pattern[str]]
    method_pattern: Optional[re.Pattern[str]]


def empty_filters() -> Filters:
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
    local_model_path: Optional[str] = None
    remote_model_token: Optional[str] = None  # NOTE: other remote fields tbd
    llama_config: Optional[Dict[str, Any]] = None  # NOTE: "local_config" and "remote_config" for better separation?
    cache_path: str
    refresh_cache: Optional[bool] = False
    cache_invalid: Optional[bool] = True
    temperature: float = 0.0


class SnykTestTraceFpm(FPM):
    """Scores warnings."""

    config: SnykTestTraceFpmConfig
    llm: Optional[Llama]
    cache: ResponseCache
    trace: Optional[List[str]]
    filters: Optional[Dict[uuid.UUID, List[Filters]]]
    method_ids: Optional[Dict[uuid.UUID, Optional[List[MethodID]] | Literal["<INVALID_ANSWER>"]]]

    def __init__(self, pipeline: PipelineProxy, config: SnykTestTraceFpmConfig) -> None:
        super().__init__(pipeline=pipeline, config=config)

        self.cache: ResponseCache = ResponseCache(self.config.cache_path)
        self.llm = None
        self.trace = None
        self.filters = None
        self.method_ids = None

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
                **config.llama_config if config.llama_config else {},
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

    def predict(self, warning: SurfWarning) -> float:
        if self.trace is None:
            self._compute_trace()

        if self.trace is None:
            raise SurfException("Failed to compute the trace.")

        if self.trace == []:
            return 0.0

        return 0.0

        if method_ids == INVALID_ANSWER or method_ids is None or len(method_ids) <= 0:
            # TODO: count package matches
            return 0.0  # package score if matches > 0, else 1.0 (or predefined 0 match score)

        for method_id in method_ids:
            if method_id["method_name"]:
                # TODO: count method matches
                return 0.0  # 0.0 if found, else continue
            if method_id["class_name"]:
                # TODO: count class matches
                return 0.0  # class score if matches > 0, else continue
            if method_id["module_name"] and method_id["module_name"] != package:
                # TODO: count module matches, score with threshold ?
                return 0.0  # module score if matches > 0, else continue
            # TODO: count package matches
            return 0.0  # package score if matches > 0, else 1.0 (or predefined 0 match score)

        return 0.0  # Should never reach here

    def _return_invalid_answer(self, id: str) -> Literal["<INVALID_ANSWER>"]:
        """Returns the invalid answer constant and caches it."""
        if self.config.cache_invalid:
            self.cache.set(id, INVALID_ANSWER)
        return INVALID_ANSWER

    def _extract_method_ids(
        self, id: str, description: str, package: Optional[str] = None, language: Optional[str] = None
    ) -> Optional[List[MethodID]] | Literal["<INVALID_ANSWER>"]:
        """Extracts method IDs from the description using the LLM."""
        if not self.config.refresh_cache:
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
                temperature=self.config.temperature,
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
            if not package_name:
                continue

            method_ids = self.method_ids[warning.unique_id]
            basic_filters = empty_filters()
            basic_filters["package_pattern"] = re.compile(f"{re.escape(package_name + ".")}.*")
            if not method_ids or method_ids == INVALID_ANSWER:
                self.filters[warning.unique_id] = [basic_filters]
                continue

            method_ids_filters: List[Filters] = []
            for method_id in method_ids:
                pattern = re.escape(package_name + ".")
                method_id_filters: Filters = basic_filters.copy()

                if method_id["module_name"] and package_name != method_id["module_name"]:
                    if package_name in method_id["module_name"]:
                        pattern = re.escape(method_id["module_name"] + ".")
                    else:
                        pattern = f"({re.escape(method_id['module_name'])}|{re.escape(package_name)}){re.escape(".")}"
                    method_id_filters["module_pattern"] = re.compile(pattern + ".*")

                pattern += ".*"

                if method_id["class_name"]:
                    pattern += re.escape(method_id["class_name"])
                    pattern += ".*"
                    method_id_filters["class_pattern"] = re.compile(pattern)

                if method_id["method_name"]:
                    pattern += re.escape(method_id["method_name"])
                    pattern += ".*"
                    method_id_filters["method_pattern"] = re.compile(pattern)
                method_ids_filters.append(method_id_filters)

            self.filters[warning.unique_id] = method_ids_filters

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

        trace_filters: List[str] = []
        for filters in self.filters.values():
            for filter in filters:
                if not filter["package_pattern"]:
                    continue

                trace_filters.append(
                    str(
                        filter["module_pattern"].pattern
                        if filter["module_pattern"]
                        else filter["package_pattern"].pattern
                    )
                )

        trace_filters = list(set(trace_filters))

        trace_data = self.pipeline.accessor.run_tests_with_trace(trace_filters)

        if not isinstance(trace_data, list) or not all(isinstance(item, str) for item in trace_data):
            raise ConfigError(
                f"'{self.pipeline.accessor.__class__.__name__}': run_tests_with_trace() should return List[str]"
            )

        # HACK: Bad OOP, run_test_with_trace() -> List[str] should be detected
        self.trace = cast(List[str], trace_data)

        if self.trace == []:
            logger.warning("Trace is empty.")


if __name__ == "__main__":
    MODEL_NAME = "DeepSeek-Coder-V2-Lite-Instruct-Q6_K.gguf"
    config = SnykTestTraceFpmConfig(
        local_model_path=f"C:/dev/SURF/surf/surf/fpm/models/{MODEL_NAME}",
        llama_config={
            "n_ctx": 0,
            "n_gpu_layers": -1,
            "verbose": True,
        },
        cache_path=f"C:/dev/SURF/surf/surf/fpm/caches/{MODEL_NAME}-cache.db",
    )
    fpm = SnykTestTraceFpm(pipeline=None, config=config)  # type: ignore

    formatter = ColoredFormatter(
        "%(asctime)s - %(log_color)s%(levelname)s%(reset)s - %(message)s",
        datefmt=None,
        reset=True,
        log_colors={
            "DEBUG": "cyan",
            "INFO": "green",
            "WARNING": "yellow",
            "ERROR": "red",
            "CRITICAL": "red,bg_white",
        },
    )
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)
    logging.basicConfig(level=logging.DEBUG, handlers=[handler])
    output_data = []

    test_report = load_json("../openmrs.json")
    fpm.filters = {}
    if not isinstance(test_report, list):
        test_report = [test_report]
    for project in test_report:
        project_name = project.get("projectName", "unkown")
        vulnerabilities = project.get("vulnerabilities", [])
        n_vuln = len(vulnerabilities)
        for i, vulnerability in enumerate(vulnerabilities):
            description: Optional[str] = vulnerability.get("description").split("\n## Remediation")[0]
            if not description:
                logger.debug(f"Project '{project_name}' - Skipping vulnerability {i + 1}/{n_vuln}")
                continue

            language: Optional[str] = vulnerability.get("language")
            package: str = vulnerability.get("packageName", "").split(":")[0]
            id: str = vulnerability.get("id", hashlib.sha256(description.encode()).hexdigest())
            logger.debug(f"Project '{project_name}' - Processing vulnerability {i + 1}/{n_vuln} - {id}")

            method_ids = fpm._extract_method_ids(
                id=id,
                description=description,
                package=package,
                language=language,
            )

            filters = {}
            if not method_ids or method_ids == INVALID_ANSWER:
                filters[id] = {"package": re.compile(f"{package}.*")}
                continue

            method_ids_filters: List[Filters] = []
            for method_id in method_ids:
                pattern = re.escape(package)
                method_id_filters: Filters = {"package_pattern": re.compile(pattern + ".*"), **empty_filters()}

                if method_id["module_name"] and method_id["module_name"] != package:
                    pattern = f"({re.escape(method_id['module_name'])}|{re.escape(package)})"
                    method_id_filters["module_pattern"] = re.compile(pattern + ".*")

                pattern += ".*"

                if method_id["class_name"]:
                    pattern += re.escape(method_id["class_name"])
                    pattern += ".*"
                    method_id_filters["class_pattern"] = re.compile(pattern)

                if method_id["method_name"]:
                    pattern += re.escape(method_id["method_name"])
                    pattern += ".*"
                    method_id_filters["method_pattern"] = re.compile(pattern)
                method_ids_filters.append(method_id_filters)

            output_data.append(
                {
                    "id": id,
                    "description": description,
                    "package": package,
                    "language": language,
                    "method_ids": method_ids,
                    "filters": [{k: str(v) for k, v in f.items()} for f in method_ids_filters],
                }
            )

            fpm.filters[uuid.uuid4()] = method_ids_filters

    fpm._compute_trace()
    with open("ids_and_filters.json", "w", encoding="utf-8") as outfile:
        json.dump(output_data, outfile, ensure_ascii=False, indent=2)
