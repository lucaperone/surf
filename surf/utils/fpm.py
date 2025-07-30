import re
from typing import List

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


def compute_filters(
    method_ids: List[MethodID], package_name: str, narrow_down_module_search: bool
) -> tuple[List[Filter], set[str]]:

    basic_filter = empty_filter()
    package_pattern = re.compile(f"{re.escape(package_name + ".")}.*?")
    basic_filter["package_pattern"] = package_pattern
    if not method_ids or method_ids == []:
        return ([basic_filter], {package_pattern.pattern})

    method_ids_filters: List[Filter] = []
    trace_filters: set[str] = set()
    for method_id in method_ids:
        filter: Filter = basic_filter.copy()

        pattern = re.escape(package_name + ".")
        if method_id["module_name"] and package_name != method_id["module_name"]:
            filter["module_pattern"] = re.compile(f"{re.escape(method_id["module_name"] + ".")}.*?")
            if method_id["module_name"].startswith(package_name):
                if narrow_down_module_search:
                    pattern = re.escape(method_id["module_name"] + ".")
                else:
                    pattern = re.escape(package_name + ".")
            else:
                pattern = f"({re.escape(method_id['module_name'])}|{re.escape(package_name)}){re.escape(".")}"

        # Add .*? to allow for subdirectories, but use non-greedy matching
        pattern += ".*?"
        trace_filters.add(pattern)

        if method_id["class_name"]:
            # Pattern for class: package.*?.ClassName.*
            class_pattern = pattern + re.escape(method_id["class_name"]) + r"\..*"
            filter["class_pattern"] = re.compile(class_pattern)

        if method_id["method_name"]:
            # Pattern for method: package.*?.ClassName.methodName.*
            if method_id["class_name"]:
                method_pattern = (
                    pattern + re.escape(method_id["class_name"]) + r"\." + re.escape(method_id["method_name"]) + r".*"
                )
            else:
                method_pattern = pattern + re.escape(method_id["method_name"]) + r".*"
            filter["method_pattern"] = re.compile(method_pattern)
        method_ids_filters.append(filter)

    return (method_ids_filters, trace_filters)
