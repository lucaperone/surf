from typing import Optional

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
