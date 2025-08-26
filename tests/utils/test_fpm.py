import re
from typing import List

from surf.utils.fpm import FpmSeverityMap, compute_filters, count_matches
from surf.utils.severity import Severity
from surf.utils.typing import Filter, Matches, MethodID, empty_filter

sample_trace_data = [
    "org.example.safe.SafeClass.safeMethod()V",
    "org.example.vuln.VulnClass.safeMethod()V",
    "org.example.vuln.VulnClass.vulnerableMethod(Ljava/lang/String;)V",
    "org.another.package.SomeClass.method()I",
    "org.example.vuln.AnotherClass.anotherMethod()Z",
]


class TestCountMatches:
    """Test the _count_matches method."""

    def test_count_matches_no_trace(self) -> None:
        """Test count_matches when trace is None or empty."""
        expected = Matches(
            package_pattern=0,
            module_pattern=0,
            class_pattern=0,
            method_pattern=0,
        )

        trace: List[str] = []
        result = count_matches(trace, empty_filter())
        assert result == expected

    def test_count_matches_with_patterns(self) -> None:
        """Test count_matches with various pattern types."""
        trace = sample_trace_data

        filter_obj: Filter = {
            "package_pattern": re.compile(r"org\.example\..*?"),
            "module_pattern": re.compile(r"org\.example\.vuln\..*?"),
            "class_pattern": re.compile(r"org\.example\..*?VulnClass.*"),
            "method_pattern": re.compile(r"org\.example\..*?VulnClass.*vulnerableMethod.*"),
        }

        result = count_matches(trace, filter_obj)

        # Should find matches based on sample_trace_data
        assert result["package_pattern"] > 0
        assert result["module_pattern"] > 0
        assert result["class_pattern"] > 0
        assert result["method_pattern"] > 0

    def test_count_matches_no_patterns(self) -> None:
        """Test count_matches when filter has no patterns."""
        trace = sample_trace_data

        result = count_matches(trace, empty_filter())

        expected = Matches(
            package_pattern=0,
            module_pattern=0,
            class_pattern=0,
            method_pattern=0,
        )
        assert result == expected


class TestComputeFilter:
    """Test the compute_filters method."""

    def test_compute_filters_no_method_ids(self) -> None:
        """Test compute_filters with no method IDs."""
        package_name = "org.example"
        narrow_down_module_search = True
        method_ids: List[MethodID] = []

        filters, trace_filters = compute_filters(method_ids, package_name, narrow_down_module_search)

        assert len(filters) == 1
        assert filters[0]["package_pattern"] is not None
        assert filters[0]["package_pattern"].pattern == re.escape(package_name + ".") + ".*?"
        assert trace_filters == {re.escape(package_name + ".")}

    def test_compute_filters_with_method_ids(self) -> None:
        """Test compute_filters with method IDs."""
        package_name = "org.example"
        narrow_down_module_search = True
        method_ids: list[MethodID] = [
            {
                "module_name": "org.example.vuln",
                "class_name": "VulnClass",
                "method_name": "vulnerableMethod",
            },
            {
                "module_name": "org.example.safe",
                "class_name": "SafeClass",
                "method_name": "safeMethod",
            },
        ]

        filters, trace_filters = compute_filters(method_ids, package_name, narrow_down_module_search)

        assert len(filters) == 2
        assert filters[0]["package_pattern"] is not None
        assert filters[1]["package_pattern"] is not None
        assert filters[0]["module_pattern"] is not None
        assert filters[1]["module_pattern"] is not None
        assert filters[0]["class_pattern"] is not None
        assert filters[1]["class_pattern"] is not None
        assert filters[0]["method_pattern"] is not None
        assert filters[1]["method_pattern"] is not None
        assert filters[0]["package_pattern"].pattern == re.escape(package_name + ".") + ".*?"
        assert filters[1]["package_pattern"].pattern == re.escape(package_name + ".") + ".*?"
        assert filters[0]["module_pattern"].pattern == re.escape("org.example.vuln.") + ".*?"
        assert filters[1]["module_pattern"].pattern == re.escape("org.example.safe.") + ".*?"
        assert (
            filters[0]["class_pattern"].pattern
            == re.escape("org.example.vuln.") + r".*?" + re.escape("VulnClass") + r"\..*"
        )
        assert (
            filters[1]["class_pattern"].pattern
            == re.escape("org.example.safe.") + r".*?" + re.escape("SafeClass") + r"\..*"
        )
        assert (
            filters[0]["method_pattern"].pattern
            == re.escape("org.example.vuln.")
            + r".*?"
            + re.escape("VulnClass")
            + r"\."
            + re.escape("vulnerableMethod")
            + r".*"
        )
        assert (
            filters[1]["method_pattern"].pattern
            == re.escape("org.example.safe.")
            + r".*?"
            + re.escape("SafeClass")
            + r"\."
            + re.escape("safeMethod")
            + r".*"
        )
        assert trace_filters == {
            "org\\.example\\.vuln\\..*?VulnClass",
            "org\\.example\\.safe\\..*?SafeClass",
        }

    def test_compute_filters_narrow_down_module_search(self) -> None:
        """Test compute_filters with narrow_down_module_search set to False."""
        package_name = "org.example"
        narrow_down_module_search = False
        method_ids: list[MethodID] = [
            {
                "module_name": "org.example.vuln",
                "class_name": "VulnClass",
                "method_name": "vulnerableMethod",
            },
            {
                "module_name": "org.example.safe",
                "class_name": "SafeClass",
                "method_name": "safeMethod",
            },
        ]

        filters, trace_filters = compute_filters(method_ids, package_name, narrow_down_module_search)

        assert len(filters) == 2
        assert filters[0]["package_pattern"] is not None
        assert filters[1]["package_pattern"] is not None
        assert filters[0]["package_pattern"].pattern == re.escape(package_name + ".") + ".*?"
        assert filters[1]["package_pattern"].pattern == re.escape(package_name + ".") + ".*?"
        assert trace_filters == {
            "org\\.example\\..*?VulnClass",
            "org\\.example\\..*?SafeClass",
        }

    def test_compute_filters_no_class(self) -> None:
        """Test compute_filters with method IDs that have no class name."""
        package_name = "org.example"
        narrow_down_module_search = True
        method_ids: list[MethodID] = [
            {
                "module_name": "org.example.vuln",
                "class_name": "",
                "method_name": "vulnerableMethod",
            },
        ]

        filters, trace_filters = compute_filters(method_ids, package_name, narrow_down_module_search)

        assert len(filters) == 1
        assert filters[0]["package_pattern"] is not None
        assert filters[0]["module_pattern"] is not None
        assert filters[0]["class_pattern"] is None
        assert filters[0]["method_pattern"] is not None
        assert filters[0]["package_pattern"].pattern == re.escape(package_name + ".") + ".*?"
        assert filters[0]["module_pattern"].pattern == re.escape("org.example.vuln.") + ".*?"
        assert (
            filters[0]["method_pattern"].pattern
            == re.escape("org.example.vuln.") + r".*?" + re.escape("vulnerableMethod") + r".*"
        )
        assert trace_filters == {re.escape("org.example.vuln.")}

    def test_compute_filters_double_trace_filters(self) -> None:
        """Test compute_filters with a method ID that has a module name different from the package name."""
        package_name = "org.example"
        narrow_down_module_search = True
        method_ids: list[MethodID] = [
            {
                "module_name": "org.example.vuln",
                "class_name": "VulnClass",
                "method_name": "vulnerableMethod",
            },
            {
                "module_name": "org.another.package",
                "class_name": "SomeClass",
                "method_name": "method",
            },
        ]

        filters, trace_filters = compute_filters(method_ids, package_name, narrow_down_module_search)

        assert len(trace_filters) == 3
        assert trace_filters == {
            "org\\.another\\.package\\..*?SomeClass",
            "org\\.example\\..*?SomeClass",
            "org\\.example\\.vuln\\..*?VulnClass",
        }

        assert len(filters) == 2
        assert filters[0]["package_pattern"] is not None
        assert filters[1]["package_pattern"] is not None
        assert filters[0]["module_pattern"] is not None
        assert filters[1]["module_pattern"] is not None
        assert filters[0]["class_pattern"] is not None
        assert filters[1]["class_pattern"] is not None
        assert filters[0]["method_pattern"] is not None
        assert filters[1]["method_pattern"] is not None
        assert filters[0]["package_pattern"].pattern == re.escape(package_name + ".") + ".*?"
        assert filters[1]["package_pattern"].pattern == re.escape(package_name + ".") + ".*?"
        assert filters[0]["module_pattern"].pattern == re.escape("org.example.vuln.") + ".*?"
        assert filters[1]["module_pattern"].pattern == re.escape("org.another.package.") + ".*?"
        assert (
            filters[0]["class_pattern"].pattern
            == re.escape("org.example.vuln.") + r".*?" + re.escape("VulnClass") + r"\..*"
        )
        assert filters[1]["class_pattern"].pattern == r"(org\.another\.package|org\.example)\..*?SomeClass\..*"
        assert (
            filters[0]["method_pattern"].pattern
            == re.escape("org.example.vuln.")
            + r".*?"
            + re.escape("VulnClass")
            + r"\."
            + re.escape("vulnerableMethod")
            + r".*"
        )
        assert filters[1]["method_pattern"].pattern == r"(org\.another\.package|org\.example)\..*?SomeClass\.method.*"


class TestFpmSeverityMap:
    def test_map_severity(self) -> None:
        """Tests mapping of severities to their corresponding FPM values."""
        assert FpmSeverityMap.from_score(None) == Severity.INFO
        assert FpmSeverityMap.from_score(1.0) == Severity.INFO
        assert FpmSeverityMap.from_score(0.9) == Severity.INFO
        assert FpmSeverityMap.from_score(0.7) == Severity.LOW
        assert FpmSeverityMap.from_score(0.5) == Severity.LOW
        assert FpmSeverityMap.from_score(0.4) == Severity.MEDIUM
        assert FpmSeverityMap.from_score(0.3) == Severity.MEDIUM
        assert FpmSeverityMap.from_score(0.1) == Severity.HIGH
        assert FpmSeverityMap.from_score(0.05) == Severity.HIGH
        assert FpmSeverityMap.from_score(0.0) == Severity.CRITICAL
