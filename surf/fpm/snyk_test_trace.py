import json
import re
import sqlite3
from typing import Any, Dict, List, Literal, Optional, Type, TypedDict, cast

from llama_cpp import (
    ChatCompletionRequestResponseFormat,
    Llama,
)

from surf.accessors.base import Accessor
from surf.core.exceptions import ConfigError
from surf.core.module import ProprietaryConfig
from surf.core.report import SurfReport, SurfWarning
from surf.fpm.base import FPM

PROMPT = """
I have at my disposition a list of method calls from a python application of the form (example):

```json
["module.submodule.method", "module.submodule.subsubmodule.method"]
```

I need you to extract the method IDs of the same form from this description of a Snyk Open-Source vulnerability. Please format it as an array of JSON objects with three keys "module_name", "class_name", and "func_name", each filled with the correct value or left null. When possible extrapolate the full path of a method, here is an example: "Affected versions of this package are vulnerable to Regular Expression Denial of Service (ReDoS) via the `chars()` and `words()` methods in the `django.utils.text.Truncator` function." becomes:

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

If you're not 100% sure of your answer, you can answer with "null".

Here is the description:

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
        if result == INVALID_ANSWER:
            return INVALID_ANSWER

        if result:
            return cast(List[MethodID], json.loads(result[0]))
        else:
            return None

    def set(self, id: str, response: str) -> None:
        json_response = json.dumps(response)
        self.cursor.execute("REPLACE INTO responses (id, response) VALUES (?, ?)", (id, json_response))
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()


class SnykTestTraceConfig(ProprietaryConfig):
    """Configuration for Snyk Test Trace FPM."""

    mode: Literal["local", "remote", "cache-only"] = "local"
    max_retries: int = 3
    local_model_path: Optional[str] = None
    remote_model_token: Optional[str] = None  # NOTE: other remote fields tbd
    llama_config: Optional[Dict[str, Any]] = None
    cache_path: str
    refresh_cache: Optional[bool] = False
    cache_invalid: Optional[bool] = True


class SnykTestTrace(FPM):
    """Scores warnings."""

    config: SnykTestTraceConfig
    llm: Llama
    cache: ResponseCache

    def __init__(self, config: SnykTestTraceConfig) -> None:
        super().__init__(config=config)
        if config.mode == "local":
            if not config.local_model_path:
                raise ConfigError("local_model_path is required in local mode")
            self.llm = Llama(
                model_path=config.local_model_path,
                **config.llama_config if config.llama_config else {},
            )
        self.cache: ResponseCache = ResponseCache(self.config.cache_path)

    def __del__(self, **args: Any) -> None:
        self.llm.close()
        self.cache.close()

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        return SnykTestTraceConfig

    def predict(self, warning: SurfWarning, report: SurfReport, accessor: Optional[Accessor] = None) -> float:
        return 0.0

    def _return_invalid_answer(self, id: str) -> Literal["<INVALID_ANSWER>"]:
        """Returns the invalid answer constant and caches it."""
        if self.config.cache_invalid:
            self.cache.set(id, INVALID_ANSWER)
        return INVALID_ANSWER

    def extract_method_ids(self, id: str, description: str) -> Optional[List[MethodID]] | Literal["<INVALID_ANSWER>"]:
        """Extracts method IDs from the description using the LLM."""
        if not self.config.refresh_cache:
            cache = self.cache.get(id)
            if cache:
                return cache
            elif self.config.mode == "cache-only":
                return None

        response = self.llm.create_chat_completion(
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You are a helpful assistant that outputs in JSON."
                        "You are an expert in Snyk Open-Source vulnerabilities."
                    ),
                },
                {
                    "role": "user",
                    "content": f"{PROMPT.replace('{{description}}', description.split('\n## Remediation')[0])}",
                },  # TODO: Add language to prompt NOTE: model seems to want to return two array elements
            ],
            response_format=RESPONSE_FORMAT,
            temperature=0.0,
        )

        if isinstance(response, Dict):
            try:
                answer = response["choices"][0]["message"]["content"]
            except KeyError:
                return self._return_invalid_answer(id)
        else:
            return self._return_invalid_answer(id)

        if not answer:
            return self._return_invalid_answer(id)

        json_search = re.search(r"\[(.*)\]", answer, re.DOTALL)
        json_string = ""
        if json_search:
            json_string = f"[\n{json_search.group(1)}\n]"
        else:
            return self._return_invalid_answer(id)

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
                return self._return_invalid_answer(id)
        except json.JSONDecodeError:
            return self._return_invalid_answer(id)


if __name__ == "__main__":
    MODEL_NAME = "capybarahermes-2.5-mistral-7b.Q8_0.gguf"
    config = SnykTestTraceConfig(
        local_model_path=f"C:/dev/SURF/surf/surf/fpm/models/{MODEL_NAME}",
        llama_config={
            "n_ctx": 0,
            "n_gpu_layers": -1,
            "verbose": False,
        },
        cache_path=f"C:/dev/SURF/surf/surf/fpm/caches/{MODEL_NAME}-cache.db",
    )
    fpm = SnykTestTrace(config=config)
    print("1:", json.dumps(fpm.extract_method_ids("test", TEST_DESCRIPTION), indent=2))
    print("2:", json.dumps(fpm.extract_method_ids("test_invalid", "There is nothing in this descripion"), indent=2))
