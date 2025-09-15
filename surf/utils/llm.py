import json
import logging
import re
from typing import List, Optional, cast

from surf.utils.typing import MethodID

logger = logging.getLogger(__name__)

ROLE = """
You are a precise and knowledgeable assistant that outputs in JSON, with expertise in Software Engineering and Software Composition Analysis (SCA).
Your goal is to extract the signatures of vulnerable methods, classes, or just modules from an Open-Source vulnerability.
Please format it as an array of JSON objects with three keys "module_name", "class_name", and "method_name", each filled with the correct value or left null if not applicable.
You do not need to include any additional text or explanation, just the JSON array.
Following conventions, the module name should use dot notation (e.g., `net.minidev.json`), and the class and method names should be in CamelCase and camelCase respectively.
The method name should not include parentheses or parameters.
Your expertise must be used to identify the relevant code elements in the description and infer the full signature of a method, even if not explicitly mentioned in the provided description.
When the package or language is provided, you should use it to better contextualize your answer.
If the package contains an artifact ID, you can use it to infer the module name. For example, if the package is "net.minidev:json-smart", you should infer that the module name is "net.minidev.json".

Here are three examples.

1. For the package `django`, in the language `java`, with the description: "Affected versions of this package are vulnerable to Regular Expression Denial of Service (ReDoS) via the `chars()` and `words()` methods in the `django.utils.text.Truncator` function."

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

2. For the package `ch.qos.logback:logback-classic`, in the language `java`, with the description: "Affected versions of this package are vulnerable to Improper Neutralization of Special Elements via the JaninoEventEvaluator extension. An attacker can execute arbitrary code by compromising an existing logback configuration file or injecting an environment variable before program execution."

You need to answer with:

```json
[
  {
    "module_name": "ch.qos.logback.classic.boolex",
    "class_name": "JaninoEventEvaluator",
    "method_name": null
  }
]
```

3. For the package `com.sun.mail:jakarta.mail`, in the language `java`, with the description: "Affected versions of this package are vulnerable to Prototype Pollution via the `defaultsDeep` method."

You need to answer with:

```json
[
  {
    "module_name": "org.eclipse.angus.mail",
    "class_name": null,
    "method_name": null
  }
]
```
"""  # noqa: E501

PROMPT_TEMPLATE = """
Here is the description for the vulnerability{{package}}{{language}}, please extract the relevant method signatures in the format specified above.

```md
{{description}}
```
"""  # noqa: E501


def create_prompt(description: str, package: Optional[str] = None, language: Optional[str] = None) -> str:
    """Creates a prompt for the LLM based on the description and optional package and language."""
    return (
        PROMPT_TEMPLATE.replace("{{description}}", description)
        .replace("{{package}}", f" affecting the package `{package}`" if package else "")
        .replace("{{language}}", f" written in `{language}`" if language else "")
    )


def extract_method_ids_from_response(response: str, package: str) -> Optional[List[MethodID]]:
    """Extracts method IDs from the LLM response."""
    try:
        if not response or response == "[]":
            return None

        # Extract the JSON array from the response
        json_search = re.search(r"\[(.*)\]", response, re.DOTALL)
        if not json_search or not json_search.group(1):
            return None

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
            return None

        json_obj = cast(List[MethodID], json_obj)

        # Skip responses that don't provide useful information
        if all(
            (item["module_name"] is None or item["module_name"] == package)
            and item["class_name"] is None
            and item["method_name"] is None
            for item in json_obj
        ):
            logger.debug("LLM response contains no useful information, skipping.")
            return None

        # Infer class names from module names when appropriate
        # (When module ends with CamelCase name, it's likely a class)
        for item in json_obj:
            if item["class_name"] is None and item["module_name"] is not None:
                parts = item["module_name"].split(".")
                if parts and len(parts) > 0 and (parts[-1][0].isupper()):
                    logger.debug(f"Class name extracted from module name: {parts[-1]}")
                    item["class_name"] = parts[-1]
                    item["module_name"] = ".".join(parts[:-1])

        return json_obj

    except (KeyError, json.JSONDecodeError):
        return None
