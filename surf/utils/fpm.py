import re
from enum import Enum
from typing import List, Optional

from surf.utils.severity import Severity
from surf.utils.typing import Filter, Matches, MethodID, empty_filter


def count_matches(trace: List[str], filter: Filter) -> Matches:
    """Counts the number of matches for each filter."""
    matches: Matches = {
        "package_pattern": 0,
        "module_pattern": 0,
        "class_pattern": 0,
        "method_pattern": 0,
    }

    for call in trace:
        if filter["package_pattern"] and filter["package_pattern"].match(call):
            matches["package_pattern"] += 1
        if filter["module_pattern"] and filter["module_pattern"].match(call):
            matches["module_pattern"] += 1
        if filter["class_pattern"] and filter["class_pattern"].match(call):
            matches["class_pattern"] += 1
        if filter["method_pattern"] and filter["method_pattern"].match(call):
            matches["method_pattern"] += 1

    return matches


PACKAGE_FILTER_PATTERN = r"^([\w\\.\\-]+)\\.$"
CLASS_FILTER_PATTERN = r"^([\w\\.\\-]+)\.\*\?([\w\$\.]+)$"


def parse_filter(filter_str: str) -> tuple[str, str | None]:
    """Parse filter and return (package, class_name or None)."""
    if match := re.match(CLASS_FILTER_PATTERN, filter_str):
        return match.group(1), match.group(2)
    elif match := re.match(PACKAGE_FILTER_PATTERN, filter_str):
        return match.group(1), None
    return filter_str, None


def compute_filters(
    method_ids: List[MethodID], package_name: str, narrow_down_module_search: bool
) -> tuple[List[Filter], set[str]]:

    package_name = package_name.split(":")[0]
    basic_filter = empty_filter()

    # Define escaped package name and the base "prefix" pattern
    escaped_package_name = re.escape(package_name)
    package_prefix = f"{escaped_package_name}\\."

    basic_filter["package_pattern"] = re.compile(package_prefix + ".*?")
    if not method_ids or method_ids == []:
        return ([basic_filter], {package_prefix})

    method_ids_filters: List[Filter] = []
    trace_filters: set[str] = set()
    for method_id in method_ids:
        filter: Filter = basic_filter.copy()

        module_name = method_id["module_name"]

        # Define escaped module name and the base "prefix" pattern
        escaped_module_name = re.escape(module_name) if module_name else None
        module_prefix = f"{escaped_module_name}\\."

        # Scenario 1: No module name, or module is the same as the package.
        if not module_name or package_name == module_name:
            # `pattern` needs the wildcard for matching later on.
            pattern = f"{package_prefix}.*?"
            # `trace_filters` gets the prefix with the class if it exists.
            trace_filters.add(compute_trace_filter(package_prefix, method_id["class_name"]))

        # Scenario 2: Module is a sub-module of the package.
        elif module_name.startswith(package_name):
            # The compiled filter needs the wildcard for matching.
            filter["module_pattern"] = re.compile(f"{module_prefix}.*?")

            # Determine which prefix to use based on the search flag.
            base_prefix = module_prefix if narrow_down_module_search else package_prefix

            # `pattern` gets the wildcard, but `trace_filters` gets the clean prefix with the class if it exists.
            pattern = f"{base_prefix}.*?"
            trace_filters.add(compute_trace_filter(base_prefix, method_id["class_name"]))

        # Scenario 3: Module and package are disjoint.
        else:
            # The compiled filter needs the wildcard.
            filter["module_pattern"] = re.compile(f"{module_prefix}.*?")

            # Add both clean prefixes to the trace_filters.
            trace_filters.add(compute_trace_filter(module_prefix, method_id["class_name"]))
            trace_filters.add(compute_trace_filter(package_prefix, method_id["class_name"]))

            # `pattern` needs the wildcard for matching.
            pattern = f"({escaped_module_name}|{escaped_package_name})\\..*?"

        if method_id["class_name"]:
            # Transform dot notation to dollar notation for inner classes
            normalized_class_name = method_id["class_name"].replace(".", "$")
            # Pattern for class: package.*?.ClassName.*
            class_pattern = pattern + re.escape(normalized_class_name) + r"\..*"
            filter["class_pattern"] = re.compile(class_pattern)

        if method_id["method_name"]:
            # Pattern for method: package.*?.ClassName.methodName.*
            if method_id["class_name"]:
                normalized_class_name = method_id["class_name"].replace(".", "$")
                normalized_method_name = method_id["method_name"].replace("<init>", method_id["class_name"])
                method_pattern = (
                    pattern + re.escape(normalized_class_name) + r"\." + re.escape(normalized_method_name) + r".*"
                )
            else:
                method_pattern = pattern + re.escape(method_id["method_name"]) + r".*"
            filter["method_pattern"] = re.compile(method_pattern)
        method_ids_filters.append(filter)

    return (method_ids_filters, trace_filters)


def compute_trace_filter(prefix: str, class_name: Optional[str]) -> str:
    if class_name:
        # Transform dot notation to dollar notation for inner classes
        # e.g., "Request.Builder" -> "Request$Builder"
        normalized_class_name = class_name.replace(".", "$")
        return f"{prefix}.*?{re.escape(normalized_class_name)}"
    return prefix


class FpmSeverityMap(float, Enum):
    """Enum to map FPM scores to severity levels."""

    Critical = 0.0
    High = 0.1
    Medium = 0.4
    Low = 0.7
    Info = 1.0

    @classmethod
    def from_score(cls, score: Optional[float]) -> Severity:
        """Maps a score to the corresponding severity level."""
        for level in cls:
            if score is not None and score <= level.value:
                return Severity(level.name)
        return Severity.INFO
