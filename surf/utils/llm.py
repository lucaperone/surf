import json
import logging
import re
from typing import List, Optional, cast

from surf.utils.typing import MethodID

logger = logging.getLogger(__name__)

# TODO: Better role (Open Source, Snyk, Vulnerability, Method ID Extraction, ...)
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

If the answer is not explicitly stated in the description, you can use your best judgment to infer the method IDs.
If you cannot find any method IDs, return an empty array.
"""  # noqa: E501

PROMPT_TEMPLATE = """
Here is the description for the vulnerability{{package}}{{language}}, please extract the method IDs from it:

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
