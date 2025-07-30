from surf.utils.llm import create_prompt, extract_method_ids_from_response


class TestCreatePrompt:

    def test_create_prompt_basic(self) -> None:
        """Tests creating a basic prompt with only description."""
        description = "This is a vulnerability description"
        result = create_prompt(description)
        expected = """
Here is the description for the vulnerability, please extract the method IDs from it:

```md
This is a vulnerability description
```
"""
        assert result == expected

    def test_create_prompt_with_package(self) -> None:
        """Tests creating a prompt with description and package."""
        description = "This is a vulnerability description"
        package = "test-package"
        result = create_prompt(description, package=package)
        expected = """
Here is the description for the vulnerability affecting the package `test-package`, please extract the method IDs from it:

```md
This is a vulnerability description
```
"""  # noqa: E501
        assert result == expected

    def test_create_prompt_with_language(self) -> None:
        """Tests creating a prompt with description and language."""
        description = "This is a vulnerability description"
        language = "python"
        result = create_prompt(description, language=language)
        expected = """
Here is the description for the vulnerability written in `python`, please extract the method IDs from it:

```md
This is a vulnerability description
```
"""
        assert result == expected

    def test_create_prompt_with_package_and_language(self) -> None:
        """Tests creating a prompt with description, package, and language."""
        description = "This is a vulnerability description"
        package = "test-package"
        language = "python"
        result = create_prompt(description, package=package, language=language)
        expected = """
Here is the description for the vulnerability affecting the package `test-package` written in `python`, please extract the method IDs from it:

```md
This is a vulnerability description
```
"""  # noqa: E501
        assert result == expected


class TestExtractMethodIDsFromResponse:

    def test_extract_method_ids_empty_response(self) -> None:
        """Tests extracting method IDs from empty response."""
        result = extract_method_ids_from_response("", "test-package")
        assert result is None

    def test_extract_method_ids_empty_array(self) -> None:
        """Tests extracting method IDs from empty array response."""
        result = extract_method_ids_from_response("[]", "test-package")
        assert result is None

    def test_extract_method_ids_valid_single_method(self) -> None:
        """Tests extracting a single valid method ID."""
        response = """[
  {
    "module_name": "django.utils.text",
    "class_name": "Truncator",
    "method_name": "chars"
  }
]"""
        result = extract_method_ids_from_response(response, "django")
        expected = [{"module_name": "django.utils.text", "class_name": "Truncator", "method_name": "chars"}]
        assert result == expected

    def test_extract_method_ids_valid_multiple_methods(self) -> None:
        """Tests extracting multiple valid method IDs."""
        response = """[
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
]"""
        result = extract_method_ids_from_response(response, "django")
        expected = [
            {"module_name": "django.utils.text", "class_name": "Truncator", "method_name": "chars"},
            {"module_name": "django.utils.text", "class_name": "Truncator", "method_name": "words"},
        ]
        assert result == expected

    def test_extract_method_ids_with_null_values(self) -> None:
        """Tests extracting method IDs with null values."""
        response = """[
  {
    "module_name": "django.utils",
    "class_name": null,
    "method_name": "process"
  }
]"""
        result = extract_method_ids_from_response(response, "django")
        expected = [{"module_name": "django.utils", "class_name": None, "method_name": "process"}]
        assert result == expected

    def test_extract_method_ids_class_inference(self) -> None:
        """Tests class name inference from module name."""
        response = """[
  {
    "module_name": "django.utils.text.Truncator",
    "class_name": null,
    "method_name": "chars"
  }
]"""
        result = extract_method_ids_from_response(response, "django")
        expected = [{"module_name": "django.utils.text", "class_name": "Truncator", "method_name": "chars"}]
        assert result == expected

    def test_extract_method_ids_no_class_inference_lowercase(self) -> None:
        """Tests that class name is not inferred from lowercase module parts."""
        response = """[
  {
    "module_name": "django.utils.text.helper",
    "class_name": null,
    "method_name": "process"
  }
]"""
        result = extract_method_ids_from_response(response, "django")
        expected = [{"module_name": "django.utils.text.helper", "class_name": None, "method_name": "process"}]
        assert result == expected

    def test_extract_method_ids_invalid_json(self) -> None:
        """Tests handling invalid JSON."""
        response = """[
  {
    "module_name": "django.utils.text",
    "class_name": "Truncator",
    "method_name": "chars",
  }
]"""
        result = extract_method_ids_from_response(response, "django")
        assert result is None

    def test_extract_method_ids_wrong_structure(self) -> None:
        """Tests handling wrong JSON structure."""
        response = """[
  {
    "module": "django.utils.text",
    "class": "Truncator",
    "method": "chars"
  }
]"""
        result = extract_method_ids_from_response(response, "django")
        assert result is None

    def test_extract_method_ids_non_array(self) -> None:
        """Tests handling non-array JSON."""
        response = """{
  "module_name": "django.utils.text",
  "class_name": "Truncator",
  "method_name": "chars"
}"""
        result = extract_method_ids_from_response(response, "django")
        assert result is None

    def test_extract_method_ids_no_useful_information(self) -> None:
        """Tests filtering out responses with no useful information."""
        response = """[
  {
    "module_name": "test-package",
    "class_name": null,
    "method_name": null
  }
]"""
        result = extract_method_ids_from_response(response, "test-package")
        assert result is None

    def test_extract_method_ids_no_useful_information_null_module(self) -> None:
        """Tests filtering out responses with no useful information when module is null."""
        response = """[
  {
    "module_name": null,
    "class_name": null,
    "method_name": null
  }
]"""
        result = extract_method_ids_from_response(response, "test-package")
        assert result is None

    def test_extract_method_ids_mixed_useful_and_useless(self) -> None:
        """Tests extracting method IDs when some entries are useful and others are not."""
        response = """[
  {
    "module_name": "test-package",
    "class_name": null,
    "method_name": null
  },
  {
    "module_name": "django.utils.text",
    "class_name": "Truncator",
    "method_name": "chars"
  }
]"""
        result = extract_method_ids_from_response(response, "test-package")
        expected = [
            {"module_name": "test-package", "class_name": None, "method_name": None},
            {"module_name": "django.utils.text", "class_name": "Truncator", "method_name": "chars"},
        ]
        assert result == expected

    def test_extract_method_ids_no_json_match(self) -> None:
        """Tests handling response with no JSON array match."""
        response = "This is not a JSON response"
        result = extract_method_ids_from_response(response, "test-package")
        assert result is None

    def test_extract_method_ids_empty_json_match(self) -> None:
        """Tests handling response with empty JSON match."""
        response = "Here is the result: []"
        result = extract_method_ids_from_response(response, "test-package")
        assert result is None

    def test_extract_method_ids_hidden_json_match(self) -> None:
        """Tests handling response with hidden JSON match."""
        response = """
Here is the result: [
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

Thank you for asking!
"""
        result = extract_method_ids_from_response(response, "django")
        expected = [
            {"module_name": "django.utils.text", "class_name": "Truncator", "method_name": "chars"},
            {"module_name": "django.utils.text", "class_name": "Truncator", "method_name": "words"},
        ]
        assert result == expected
