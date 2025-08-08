import json
import math
import uuid
from pathlib import Path
from typing import Any, Dict, List, Type, cast
from unittest.mock import MagicMock

import pytest
from pytest import LogCaptureFixture
from pytest_mock import MockerFixture

from surf.accessors.callgraph import CallGraphAccessor
from surf.core.config import ConfigModel, load_config
from surf.core.exceptions import ConfigError, SurfException
from surf.core.pipeline_proxy import FakePipelineProxy, PipelineProxy
from surf.core.report import SurfReport, SurfWarning
from surf.fpm.method_ids.cache import MethodIdCache
from surf.fpm.method_ids.extractors.base import Extractor
from surf.fpm.snyk_trace import (
    SnykTraceFpm,
    SnykTraceFpmConfig,
)
from surf.utils.typing import (
    ExtractorConfig,
    ImporterConfig,
    MethodID,
    ProprietaryConfig,
)
from tests.utils_for_tests import create_temp_config


# Mock Extractor Config for testing
class MockExtractorConfig(ProprietaryConfig):
    """Mock configuration for testing extractors."""


# Mock Importer Config for testing
class MockImporterConfig(ProprietaryConfig):
    """Mock configuration for testing importers."""


# Mock concrete extractor class for testing
class MockExtractor(Extractor):
    """Mock concrete extractor for testing."""

    def __init__(self, pipeline: PipelineProxy, config: ProprietaryConfig, **kwargs: Any) -> None:
        super().__init__(pipeline=pipeline, config=config, **kwargs)

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return MockExtractorConfig

    def _extract(self, warning: SurfWarning) -> List[MethodID]:
        return []


# --- Test Data ---

warning_args_base: Dict[str, Any] = {
    "title": "Test Vulnerability",
    "file_path": "src/main/java/com/example/App.java",
    "line_number": 10,
    "description": "## Overview\nAffected versions use `org.example.vuln.VulnClass.vulnerableMethod` which is bad.",
    "scanner": "Snyk Open-Source",
    "extra": {
        "vuln_id_from_tool": "SNYK-JAVA-ORGEXAMPLE-12345",
        "language": "java",
        "packageName": "org.example.vuln",
    },
}

sample_trace_data = [
    "org.example.safe.SafeClass.safeMethod()V",
    "org.example.vuln.VulnClass.safeMethod()V",
    "org.example.vuln.submodule.VulnClass.safeMethod()V",
    "org.example.vuln.VulnClass.vulnerableMethod(Ljava/lang/String;)V",
    "org.another.package.SomeClass.method()I",
    "org.example.vuln.AnotherClass.anotherMethod()Z",
]

# --- Fixtures ---


@pytest.fixture
def mock_trace_accessor(mocker: MockerFixture) -> MagicMock:
    """Fixture to create a mocked CallGraphAccessor."""
    mock_accessor: MagicMock = mocker.MagicMock(spec=CallGraphAccessor)
    mock_accessor.get_callgraph = mocker.MagicMock(return_value=sample_trace_data)
    return mock_accessor


@pytest.fixture
def mock_extractor(mocker: MockerFixture) -> MagicMock:
    """Fixture to create a mocked Extractor."""
    mock_extractor: MagicMock = mocker.MagicMock(spec=Extractor)
    mock_extractor.extract = mocker.MagicMock(return_value=[])
    mock_extractor.cache = None
    return mock_extractor


@pytest.fixture
def pipeline_proxy(mock_trace_accessor: MagicMock) -> PipelineProxy:
    """Fixture to create a PipelineProxy with mocked accessor."""
    proxy = FakePipelineProxy()
    proxy.accessor = mock_trace_accessor
    proxy.config = ConfigModel(
        importer=ImporterConfig(
            module="surf.importers.snyk_opensource_json.SnykOpenSourceJsonImporter",
            config=MockImporterConfig(),
        )
    )
    proxy.report = SurfReport(title="Test Report", warnings=[])
    return proxy


@pytest.fixture
def basic_config(tmp_path: Path) -> SnykTraceFpmConfig:
    """Fixture to create a basic SnykTraceFpm configuration."""
    return SnykTraceFpmConfig(
        extractor=ExtractorConfig(
            module="tests.modules.fpm.test_snyk_trace.MockExtractor",
            config=MockExtractorConfig(),
            cache_path=tmp_path / "test_cache.db",
        )
    )


@pytest.fixture
def snyk_fpm(
    pipeline_proxy: PipelineProxy,
    basic_config: SnykTraceFpmConfig,
    mock_extractor: MagicMock,
    mocker: MockerFixture,
) -> SnykTraceFpm:
    """Fixture to create an SnykTraceFpm instance for testing."""
    mocker.patch("surf.fpm.snyk_trace.init_module", return_value=mock_extractor)

    fpm = SnykTraceFpm(
        pipeline=pipeline_proxy,
        config=basic_config,
        name="test_snyk_trace",
        weight=1.0,
    )
    return fpm


# --- Configuration Tests ---


class TestSnykTraceFpmConfig:
    """Test the SnykTraceFpm configuration."""

    def test_snyk_trace_fpm_config_valid(self, tmp_path: Path) -> None:
        """Test that a valid configuration can be created."""
        config = SnykTraceFpmConfig(
            narrow_down_module_search=True,
            cache_snyk_functions=True,
            extractor=ExtractorConfig(
                module="tests.modules.fpm.test_snyk_trace.MockExtractor",
                config=MockExtractorConfig(),
                cache_path=tmp_path / "cache.db",
            ),
        )

        assert config.narrow_down_module_search is True
        assert config.cache_snyk_functions is True
        assert config.extractor is not None
        assert config.extractor.module == "tests.modules.fpm.test_snyk_trace.MockExtractor"

    def test_snyk_trace_fpm_config_defaults(self, tmp_path: Path) -> None:
        """Test that default values are properly set."""
        config = SnykTraceFpmConfig()

        assert config.narrow_down_module_search is True
        assert config.cache_snyk_functions is True
        assert config.extractor is None

    def test_config_from_yaml(self, tmp_path: Path) -> None:
        """Test loading configuration from YAML file structure."""
        config_data = {
            "importer": {
                "module": "surf.importers.snyk_opensource_json.SnykOpenSourceJsonImporter",
                "config": {"file": "dummy_snyk.json"},
            },
            "fpm": [
                {
                    "module": "surf.fpm.snyk_trace.SnykTraceFpm",
                    "weight": 1.0,
                    "config": {
                        "narrow_down_module_search": False,
                        "cache_snyk_functions": False,
                        "extractor": {
                            "module": "tests.modules.fpm.test_snyk_trace.MockExtractor",
                            "config": {},
                            "cache_path": str(tmp_path / "test_cache.db"),
                        },
                    },
                }
            ],
        }

        config_file = create_temp_config(config_data, str(tmp_path))
        config = load_config(config_file)

        assert config.fpm is not None
        assert len(config.fpm) == 1
        fpm_config = config.fpm[0]
        assert isinstance(fpm_config.config, SnykTraceFpmConfig)
        assert fpm_config.config.narrow_down_module_search is False
        assert fpm_config.config.cache_snyk_functions is False


# --- Initialization Tests ---


class TestSnykTraceFpmInit:
    """Test SnykTraceFpm initialization."""

    def test_init_success(
        self, pipeline_proxy: PipelineProxy, basic_config: SnykTraceFpmConfig, mocker: MockerFixture
    ) -> None:
        """Test successful initialization."""
        mock_extractor = mocker.MagicMock(spec=Extractor)
        # Patch init_module in the SnykTraceFpm module context
        mocker.patch("surf.fpm.snyk_trace.init_module", return_value=mock_extractor)

        fpm = SnykTraceFpm(
            pipeline=pipeline_proxy,
            config=basic_config,
            name="test_fpm",
            weight=1.5,
        )

        assert fpm.name == "test_fpm"
        assert fpm.weight == 1.5
        assert fpm.config == basic_config
        assert fpm.trace is None
        assert fpm.filters is None
        assert fpm.method_ids is None
        assert len(fpm.trace_filters) == 0
        assert fpm.n_effective_filters == 0
        assert fpm.extractor == mock_extractor
        assert fpm.accessor == pipeline_proxy.accessor

    def test_init_no_accessor(self, basic_config: SnykTraceFpmConfig, mocker: MockerFixture) -> None:
        """Test initialization fails when pipeline has no accessor."""
        proxy = FakePipelineProxy()
        proxy.accessor = None

        mocker.patch("surf.fpm.snyk_trace.init_module", return_value=mocker.MagicMock())

        with pytest.raises(ConfigError, match="'NoneType' does not support trace running"):
            SnykTraceFpm(
                pipeline=proxy,
                config=basic_config,
                name="test",
                weight=1.0,
            )

    def test_init_wrong_accessor_type(self, basic_config: SnykTraceFpmConfig, mocker: MockerFixture) -> None:
        """Test initialization fails when accessor is not a CallGraphAccessor."""
        proxy = FakePipelineProxy()
        proxy.accessor = mocker.MagicMock(spec=object)  # Not a CallGraphAccessor

        mocker.patch("surf.fpm.snyk_trace.init_module", return_value=mocker.MagicMock())

        with pytest.raises(ConfigError, match="does not support trace running"):
            SnykTraceFpm(
                pipeline=proxy,
                config=basic_config,
                name="test",
                weight=1.0,
            )

    def test_init_no_extractor(self, pipeline_proxy: PipelineProxy, mocker: MockerFixture) -> None:
        """Test initialization with no extractor configuration."""
        config = SnykTraceFpmConfig(extractor=None)

        # This should still work as extractor is optional
        fpm = SnykTraceFpm(
            pipeline=pipeline_proxy,
            config=config,
            name="test",
            weight=1.0,
        )

        assert fpm.extractor is None

    def test_get_proprietary_config(self) -> None:
        """Test that get_proprietary_config returns the correct type."""
        config_type = SnykTraceFpm.get_proprietary_config()
        assert config_type == SnykTraceFpmConfig


# --- Method ID Computation Tests ---


class TestMethodIdComputation:
    """Test method ID computation functionality."""

    def test_compute_method_ids_with_snyk_functions_new(self, snyk_fpm: SnykTraceFpm) -> None:
        """Test _compute_method_ids with Snyk functions_new in warning extra."""
        warning_args = warning_args_base.copy()
        warning_args["extra"] = {
            "vuln_id_from_tool": "SNYK-TEST-123",
            "language": "java",
            "packageName": "org.example.vuln",
            "functions_new": [
                {"functionId": {"className": "org.example.test.TestClass", "functionName": "testMethod"}}
            ],
        }
        warning = SurfWarning(**warning_args, unique_id=uuid.uuid4())
        cast(FakePipelineProxy, snyk_fpm.pipeline).report = SurfReport(title="Test Report", warnings=[warning])

        snyk_fpm._compute_method_ids()

        assert snyk_fpm.method_ids is not None
        assert warning.unique_id in snyk_fpm.method_ids
        method_ids = snyk_fpm.method_ids[warning.unique_id]
        assert len(method_ids) == 1
        assert method_ids[0] == {
            "module_name": "org.example.test",
            "class_name": "TestClass",
            "method_name": "testMethod",
        }

    def test_compute_method_ids_with_snyk_functions(self, snyk_fpm: SnykTraceFpm) -> None:
        """Test _compute_method_ids with Snyk functions in warning extra."""
        warning_args = warning_args_base.copy()
        warning_args["extra"] = {
            "vuln_id_from_tool": "SNYK-TEST-123",
            "language": "java",
            "packageName": "org.example.vuln",
            "functions": [
                {
                    "functionId": {
                        "filePath": "org/example/test/TestClass.java",
                        "className": "TestClass",
                        "functionName": "testMethod",
                    }
                }
            ],
        }
        warning = SurfWarning(**warning_args, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])

        snyk_fpm._compute_method_ids()

        assert snyk_fpm.method_ids is not None
        assert warning.unique_id in snyk_fpm.method_ids
        method_ids = snyk_fpm.method_ids[warning.unique_id]
        assert len(method_ids) == 1
        assert method_ids[0] == {
            "module_name": "org.example.test",
            "class_name": "TestClass",
            "method_name": "testMethod",
        }

    def test_compute_method_ids_with_extractor(self, snyk_fpm: SnykTraceFpm, mock_extractor: MagicMock) -> None:
        """Test _compute_method_ids using extractor when no Snyk functions available."""
        warning = SurfWarning(**warning_args_base, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])

        expected_method_ids = [
            {"module_name": "org.example.vuln", "class_name": "VulnClass", "method_name": "vulnerableMethod"}
        ]
        mock_extractor.extract.return_value = expected_method_ids

        snyk_fpm._compute_method_ids()

        assert snyk_fpm.method_ids is not None
        assert warning.unique_id in snyk_fpm.method_ids
        assert snyk_fpm.method_ids[warning.unique_id] == expected_method_ids
        mock_extractor.extract.assert_called_once()

    def test_compute_method_ids_empty_description(self, snyk_fpm: SnykTraceFpm) -> None:
        """Test _compute_method_ids with empty description."""
        warning_args = warning_args_base.copy()
        warning_args["description"] = ""
        warning = SurfWarning(**warning_args, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])

        snyk_fpm._compute_method_ids()

        assert snyk_fpm.method_ids is not None
        assert warning.unique_id in snyk_fpm.method_ids
        assert snyk_fpm.method_ids[warning.unique_id] == []

    def test_compute_method_ids_no_extractor(self, pipeline_proxy: PipelineProxy, tmp_path: Path) -> None:
        """Test _compute_method_ids when no extractor is configured."""
        config = SnykTraceFpmConfig(extractor=None)
        fpm = SnykTraceFpm(
            pipeline=pipeline_proxy,
            config=config,
            name="test",
            weight=1.0,
        )

        warning = SurfWarning(**warning_args_base, unique_id=uuid.uuid4())
        assert isinstance(fpm.pipeline, FakePipelineProxy)
        fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])

        fpm._compute_method_ids()

        assert fpm.method_ids is not None
        assert warning.unique_id in fpm.method_ids
        assert fpm.method_ids[warning.unique_id] == []


# --- Filter Computation Tests ---


class TestFilterComputation:
    """Test filter computation functionality."""

    def test_compute_filters_basic(self, snyk_fpm: SnykTraceFpm) -> None:
        """Test basic filter computation."""
        warning = SurfWarning(**warning_args_base, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])

        # Set up method IDs with different module to test module_pattern creation
        snyk_fpm.method_ids = {
            warning.unique_id: [
                {"module_name": "org.example.vuln.sub", "class_name": "VulnClass", "method_name": "vulnerableMethod"}
            ]
        }

        snyk_fpm._compute_filters()

        assert snyk_fpm.filters is not None
        assert warning.unique_id in snyk_fpm.filters
        filters = snyk_fpm.filters[warning.unique_id]
        assert len(filters) == 1

        filter_obj = filters[0]
        assert filter_obj["package_pattern"] is not None
        assert filter_obj["module_pattern"] is not None  # Should be set since module != package
        assert filter_obj["class_pattern"] is not None
        assert filter_obj["method_pattern"] is not None

    def test_compute_filters_no_method_ids(self, snyk_fpm: SnykTraceFpm) -> None:
        """Test _compute_filters when method_ids is None."""
        snyk_fpm.method_ids = None

        # Should not raise exception, should handle gracefully
        snyk_fpm._compute_filters()
        assert snyk_fpm.filters is not None

    def test_compute_filters_narrow_down_module_search(
        self, pipeline_proxy: PipelineProxy, tmp_path: Path, mocker: MockerFixture
    ) -> None:
        """Test filter computation with narrow_down_module_search option."""
        # Test with narrow_down_module_search = True
        config_true = SnykTraceFpmConfig(
            narrow_down_module_search=True,
            extractor=ExtractorConfig(
                module="tests.modules.fpm.test_snyk_trace.MockExtractor",
                config=MockExtractorConfig(),
                cache_path=tmp_path / "cache_true.db",
            ),
        )

        mock_extractor = mocker.MagicMock(spec=Extractor)
        mocker.patch("surf.fpm.snyk_trace.init_module", return_value=mock_extractor)

        fpm_true = SnykTraceFpm(
            pipeline=pipeline_proxy,
            config=config_true,
            name="test_true",
            weight=1.0,
        )

        # Test with narrow_down_module_search = False
        config_false = SnykTraceFpmConfig(
            narrow_down_module_search=False,
            extractor=ExtractorConfig(
                module="tests.modules.fpm.test_snyk_trace.MockExtractor",
                config=MockExtractorConfig(),
                cache_path=tmp_path / "cache_false.db",
            ),
        )

        fpm_false = SnykTraceFpm(
            pipeline=pipeline_proxy,
            config=config_false,
            name="test_false",
            weight=1.0,
        )

        # Both should work - just testing that the option is handled
        assert fpm_true.config.narrow_down_module_search is True
        assert fpm_false.config.narrow_down_module_search is False

    def test_compute_filters_redundancy_removal(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        """Test that redundant filters are properly removed."""
        warning1 = SurfWarning(**warning_args_base, unique_id=uuid.uuid4())
        warning2_args = warning_args_base.copy()
        warning2_args["extra"] = {
            "vuln_id_from_tool": "SNYK-JAVA-ORGEXAMPLE-67890",
            "language": "java",
            "packageName": "org.example.vuln.sub",
        }
        warning2 = SurfWarning(**warning2_args, unique_id=uuid.uuid4())
        warning3_args = warning_args_base.copy()
        warning3_args["extra"] = {
            "vuln_id_from_tool": "SNYK-JAVA-ORGEXAMPLE-11111",
            "language": "java",
            "packageName": "weird.case",
        }
        warning3 = SurfWarning(**warning3_args, unique_id=uuid.uuid4())
        warning4_args = warning_args_base.copy()
        warning4_args["extra"] = {
            "vuln_id_from_tool": "SNYK-JAVA-ORGEXAMPLE-22222",
            "language": "java",
            "packageName": "peculiar.case",
        }
        warning4 = SurfWarning(**warning4_args, unique_id=uuid.uuid4())

        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning1, warning2, warning3, warning4])

        snyk_fpm.method_ids = {
            warning1.unique_id: [
                {"module_name": "org.example.vuln", "class_name": "VulnClass", "method_name": "method1"}
            ],
            warning2.unique_id: [
                {"module_name": "org.example.vuln.sub", "class_name": "SubClass", "method_name": "method2"}
            ],
            warning3.unique_id: [
                {"module_name": "peculiar.case", "class_name": "WeirdClass", "method_name": "method3"}
            ],
            warning4.unique_id: [
                {"module_name": "weird.case", "class_name": "PeculiarClass", "method_name": "method4"}
            ],
        }

        snyk_fpm._compute_filters()

        assert snyk_fpm.filters is not None
        assert len(snyk_fpm.trace_filters) == 3


# --- Trace Computation Tests ---


class TestTraceComputation:
    """Test trace computation functionality."""

    def test_compute_trace_success(self, snyk_fpm: SnykTraceFpm, mock_trace_accessor: MagicMock) -> None:
        """Test successful trace computation."""
        # Set up some filters first
        snyk_fpm.trace_filters = {"org\\.example\\..*"}

        snyk_fpm._compute_trace()

        assert snyk_fpm.trace == sample_trace_data
        mock_trace_accessor.get_callgraph.assert_called_once_with(snyk_fpm.trace_filters)

    def test_compute_trace_empty_result(self, snyk_fpm: SnykTraceFpm, mock_trace_accessor: MagicMock) -> None:
        """Test trace computation with empty result."""
        mock_trace_accessor.get_callgraph.return_value = []
        snyk_fpm.trace_filters = {"org\\.example\\..*"}

        # Empty trace should just log a warning and return, not raise an exception
        snyk_fpm._compute_trace()
        assert snyk_fpm.trace == []

    def test_compute_trace_no_filters(self, snyk_fpm: SnykTraceFpm) -> None:
        """Test _compute_trace when filters haven't been computed."""
        snyk_fpm.filters = None

        # Should not raise exception, should handle gracefully
        snyk_fpm._compute_trace()
        assert snyk_fpm.filters is not None

    def test_compute_trace_effective_filters_count(
        self, snyk_fpm: SnykTraceFpm, mock_trace_accessor: MagicMock, mocker: MockerFixture
    ) -> None:
        """Test that effective filters are counted correctly."""
        snyk_fpm.trace_filters = {"org\\.example\\..*", "com\\.test\\..*"}

        # Mock that both filters have matches in the trace
        def mock_count_matches(filter_pattern: str) -> int:
            if "example" in filter_pattern:
                return 3  # 3 matches
            elif "test" in filter_pattern:
                return 0  # No matches
            return 0

        # Mock the trace_data
        mock_trace_accessor.get_callgraph.return_value = [
            "org.example.SomeClass.method()V",
            "org.example.OtherClass.method()V",
            "com.unrelated.Class.method()V",
        ]

        snyk_fpm._compute_trace()

        # Should count effective filters correctly
        assert snyk_fpm.n_effective_filters == 1  # Only the example filter has matches


# --- Scoring Tests ---


class TestScoring:
    """Test the scoring functionality."""

    def test_score_linear(self, snyk_fpm: SnykTraceFpm) -> None:
        """Test _score with linear easing."""
        snyk_fpm.trace = ["dummy"] * 100  # 100 trace entries
        snyk_fpm.n_effective_filters = 10

        # Test midpoint
        score = snyk_fpm._score(matches=300, min=0, max=600, easing="linear")
        assert score == pytest.approx(0.5)

        # Test minimum
        score = snyk_fpm._score(matches=0, min=0, max=600, easing="linear")
        assert score == pytest.approx(1.0)

        # Test maximum
        score = snyk_fpm._score(matches=600, min=0, max=600, easing="linear")
        assert score == pytest.approx(0.0)

    def test_score_ease_out(self, snyk_fpm: SnykTraceFpm) -> None:
        """Test _score with easeOut easing."""
        snyk_fpm.trace = ["dummy"] * 100
        snyk_fpm.n_effective_filters = 10

        score = snyk_fpm._score(matches=300, min=0, max=600, easing="easeOut")
        expected = math.pow(0.5, 4)  # easeOut formula
        assert score == pytest.approx(expected)

    def test_score_ease_in(self, snyk_fpm: SnykTraceFpm) -> None:
        """Test _score with easeIn easing."""
        snyk_fpm.trace = ["dummy"] * 100
        snyk_fpm.n_effective_filters = 10

        score = snyk_fpm._score(matches=300, min=0, max=600, easing="easeIn")
        expected = 1 - math.pow(1 - 0.5, 4)  # easeIn formula
        assert score == pytest.approx(expected)

    def test_score_edge_cases(self, snyk_fpm: SnykTraceFpm) -> None:
        """Test _score edge cases."""
        snyk_fpm.trace = sample_trace_data
        snyk_fpm.n_effective_filters = 1

        # Test when min == max
        score = snyk_fpm._score(matches=10, min=50, max=50)
        assert score is None

        # Test when min > max (inverted range)
        score = snyk_fpm._score(matches=10, min=60, max=1)
        assert score is None

        # Test when matches exceed max
        score = snyk_fpm._score(matches=1000, min=0, max=100, easing="linear")
        assert score == 0.0


# --- Prediction Tests ---


class TestPrediction:
    """Test the main predict method."""

    def test_predict_method_match(
        self, snyk_fpm: SnykTraceFpm, mock_extractor: MagicMock, mock_trace_accessor: MagicMock
    ) -> None:
        """Test prediction when method pattern matches (should return 0.0)."""
        warning = SurfWarning(**warning_args_base, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])

        # Set up method IDs that will create filters
        method_ids = [{"module_name": "org.example.vuln", "class_name": "VulnClass", "method_name": "vulnerableMethod"}]
        mock_extractor.extract.return_value = method_ids

        # Set up trace that includes the vulnerable method
        mock_trace_accessor.get_callgraph.return_value = [
            "org.example.safe.SafeClass.safeMethod()V",
            "org.example.vuln.VulnClass.vulnerableMethod(Ljava/lang/String;)V",  # This should match
            "org.another.package.SomeClass.method()I",
        ]

        # Initialize the FPM state
        snyk_fpm._compute_method_ids()
        snyk_fpm._compute_filters()

        # The predict method should find method matches and return 0.0
        score = snyk_fpm.predict(warning)
        assert score == 0.0

    def test_predict_class_match_no_method(self, snyk_fpm: SnykTraceFpm, mock_extractor: MagicMock) -> None:
        """Test prediction when class matches but method is not specified."""
        warning_args = warning_args_base.copy()
        warning_args["description"] = "Uses `org.example.vuln.VulnClass`"
        warning = SurfWarning(**warning_args, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])

        # Set up method IDs with class but no specific method
        method_ids = [{"module_name": "org.example.vuln", "class_name": "VulnClass", "method_name": None}]
        mock_extractor.extract.return_value = method_ids

        snyk_fpm._compute_method_ids()
        snyk_fpm._compute_filters()

        # Should return 0.0 for class match without method
        score = snyk_fpm.predict(warning)
        assert score == 0.0

    def test_predict_class_match_not_method(
        self, snyk_fpm: SnykTraceFpm, mock_extractor: MagicMock, caplog: LogCaptureFixture
    ) -> None:
        """Test prediction when class matches but method doesn't."""
        warning_args = warning_args_base.copy()
        warning_args["description"] = "Uses `org.example.vuln.VulnClass`"
        warning = SurfWarning(**warning_args, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])

        # Set up method IDs with class and method
        method_ids = [{"module_name": "org.example.vuln", "class_name": "VulnClass", "method_name": "unmatchedMethod"}]
        mock_extractor.extract.return_value = method_ids

        caplog.set_level("DEBUG")
        snyk_fpm._compute_method_ids()
        snyk_fpm._compute_filters()

        snyk_fpm.predict(warning)
        assert "Adding 0.0 score for class pattern match with weight" in caplog.text

    def test_predict_module_match(
        self, snyk_fpm: SnykTraceFpm, mock_extractor: MagicMock, caplog: LogCaptureFixture
    ) -> None:
        """Test prediction when module matches but no specific class or method."""
        warning_args = warning_args_base.copy()
        warning_args["description"] = "Uses `org.example.vuln`"
        warning = SurfWarning(**warning_args, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])

        method_ids = [
            {"module_name": "org.example.vuln.submodule", "class_name": "VulnClass", "method_name": "unmatchedMethod"}
        ]
        mock_extractor.extract.return_value = method_ids

        caplog.set_level("DEBUG")
        snyk_fpm._compute_method_ids()
        snyk_fpm._compute_filters()

        snyk_fpm.predict(warning)
        assert "score for module pattern match with weight" in caplog.text

    def test_predict_no_matches(
        self, snyk_fpm: SnykTraceFpm, mock_extractor: MagicMock, mock_trace_accessor: MagicMock
    ) -> None:
        """Test prediction when no patterns match (should return 1.0)."""
        warning = SurfWarning(**warning_args_base, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])

        # Set up method IDs that won't match the trace
        method_ids = [
            {"module_name": "com.completely.different", "class_name": "OtherClass", "method_name": "otherMethod"}
        ]
        mock_extractor.extract.return_value = method_ids

        # Set up trace that doesn't match
        mock_trace_accessor.get_callgraph.return_value = [
            "org.example.safe.SafeClass.safeMethod()V",
            "com.unrelated.package.Class.method()V",
        ]

        snyk_fpm._compute_method_ids()
        snyk_fpm._compute_filters()

        score = snyk_fpm.predict(warning)
        assert score == 1.0

    def test_predict_empty_trace(
        self, snyk_fpm: SnykTraceFpm, mock_extractor: MagicMock, mock_trace_accessor: MagicMock
    ) -> None:
        """Test prediction when trace is empty (should return None)."""
        warning = SurfWarning(**warning_args_base, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])

        method_ids = [{"module_name": "org.example.vuln", "class_name": "VulnClass", "method_name": "vulnerableMethod"}]
        mock_extractor.extract.return_value = method_ids
        mock_trace_accessor.get_callgraph.return_value = []

        snyk_fpm._compute_method_ids()
        snyk_fpm._compute_filters()

        # Empty trace should be handled by _compute_trace, but if we get here, should return None
        snyk_fpm.trace = []  # Simulate empty trace
        score = snyk_fpm.predict(warning)
        assert score is None

    def test_predict_no_filters(self, snyk_fpm: SnykTraceFpm, mock_extractor: MagicMock) -> None:
        """Test prediction when warning has no filters (should return None)."""
        warning_args = warning_args_base.copy()
        warning_args["description"] = ""  # Empty description
        warning_args["extra"] = {
            "vuln_id_from_tool": "SNYK-JAVA-ORGEXAMPLE-12345",
            "language": "java",
            "packageName": "",  # Empty package name will result in no filters
        }
        warning = SurfWarning(**warning_args, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])

        mock_extractor.extract.return_value = []  # No method IDs extracted

        snyk_fpm._compute_method_ids()
        snyk_fpm._compute_filters()

        score = snyk_fpm.predict(warning)
        assert score is None

    def test_predict_trace_computation_error(
        self, snyk_fpm: SnykTraceFpm, mock_extractor: MagicMock, mock_trace_accessor: MagicMock
    ) -> None:
        """Test prediction when trace computation results in empty trace."""
        warning = SurfWarning(**warning_args_base, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])

        method_ids = [{"module_name": "org.example.vuln", "class_name": "VulnClass", "method_name": "vulnerableMethod"}]
        mock_extractor.extract.return_value = method_ids
        mock_trace_accessor.get_callgraph.return_value = []  # This will result in empty trace

        snyk_fpm._compute_method_ids()
        snyk_fpm._compute_filters()

        # With empty trace, should return None
        score = snyk_fpm.predict(warning)
        assert score is None

    def test_predict_lazy_computation(
        self, snyk_fpm: SnykTraceFpm, mock_extractor: MagicMock, mocker: MockerFixture
    ) -> None:
        """Test that computations are done lazily on first predict call."""
        warning = SurfWarning(**warning_args_base, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])

        method_ids = [{"module_name": "org.example.vuln", "class_name": "VulnClass", "method_name": "vulnerableMethod"}]
        mock_extractor.extract.return_value = method_ids

        # Mock the computation methods to track calls
        compute_trace_spy = mocker.spy(snyk_fpm, "_compute_trace")

        # First call should trigger computations
        snyk_fpm.predict(warning)
        compute_trace_spy.assert_called_once()

        # Second call should not trigger trace computation again
        compute_trace_spy.reset_mock()
        snyk_fpm.predict(warning)
        compute_trace_spy.assert_not_called()


# --- Integration Tests ---


class TestIntegration:
    """Integration tests combining multiple components."""

    def test_full_pipeline_with_snyk_functions(
        self, pipeline_proxy: PipelineProxy, tmp_path: Path, mocker: MockerFixture
    ) -> None:
        """Test full pipeline with Snyk functions in warning."""
        config = SnykTraceFpmConfig(
            extractor=ExtractorConfig(
                module="tests.modules.fpm.test_snyk_trace.MockExtractor",
                config=MockExtractorConfig(),
                cache_path=tmp_path / "cache.db",
            )
        )

        mock_extractor = mocker.MagicMock(spec=Extractor)
        mock_extractor.cache = MethodIdCache(str(tmp_path / "cache.db"))
        mocker.patch("surf.fpm.snyk_trace.init_module", return_value=mock_extractor)

        fpm = SnykTraceFpm(
            pipeline=pipeline_proxy,
            config=config,
            name="integration_test",
            weight=1.0,
        )

        # Create warning with Snyk functions
        warning1_args = warning_args_base.copy()
        warning1_args["extra"] = {
            "vuln_id_from_tool": "SNYK-TEST-123",
            "language": "java",
            "packageName": "org.example.vuln",
            "functions_new": [
                {"functionId": {"className": "org.example.vuln.VulnClass", "functionName": "vulnerableMethod"}}
            ],
        }
        warning1 = SurfWarning(**warning1_args, unique_id=uuid.uuid4())

        warning2_args = warning_args_base.copy()
        warning2_args["extra"] = {
            "vuln_id_from_tool": "SNYK-TEST-456",
            "language": "java",
            "packageName": "org.example.vuln.sub",
            "functions": [
                {
                    "functionId": {
                        "filePath": "org/example/vuln/VulnClass.java",
                        "className": "VulnClass",
                        "functionName": "vulnerableMethod",
                    }
                }
            ],
        }
        warning2 = SurfWarning(**warning2_args, unique_id=uuid.uuid4())

        cast(FakePipelineProxy, fpm.pipeline).report = SurfReport(
            title="Integration Test", warnings=[warning1, warning2]
        )

        # Should find method match and return 0.0
        score1 = fpm.predict(warning1)
        score2 = fpm.predict(warning2)
        assert score1 == 0.0
        assert score2 == 0.0

        # Extractor should not be called since Snyk functions were available
        mock_extractor.extract.assert_not_called()

    def test_caching_integration(self, snyk_fpm: SnykTraceFpm, mock_extractor: MagicMock) -> None:
        """Test caching functionality integration."""
        # Set up mock cache
        mock_cache = MagicMock()
        mock_extractor.cache = mock_cache
        snyk_fpm.config = snyk_fpm.config.model_copy(update={"cache_snyk_functions": True})

        warning_args = warning_args_base.copy()
        warning_args["extra"] = {
            "vuln_id_from_tool": "SNYK-TEST-CACHE",
            "language": "java",
            "packageName": "org.example.vuln",
            "functions_new": [
                {"functionId": {"className": "org.example.vuln.VulnClass", "functionName": "vulnerableMethod"}}
            ],
        }
        warning = SurfWarning(**warning_args, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Cache Test", warnings=[warning])

        snyk_fpm._compute_method_ids()

        # Cache should be called with the Snyk functions
        mock_cache.set.assert_called_once()
        call_args = mock_cache.set.call_args
        assert call_args[0][0] == "SNYK-TEST-CACHE"  # ID
        cached_data = json.loads(call_args[0][1])  # JSON data
        assert len(cached_data) == 1
        assert cached_data[0]["class_name"] == "VulnClass"
        assert cached_data[0]["method_name"] == "vulnerableMethod"


# --- Error Handling Tests ---


class TestErrorHandling:
    """Test error handling scenarios."""

    def test_predict_with_computation_errors(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        """Test predict method handles computation errors gracefully."""
        warning = SurfWarning(**warning_args_base, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Error Test", warnings=[warning])

        # Mock _compute_trace to raise an exception
        mocker.patch.object(snyk_fpm, "_compute_trace", side_effect=Exception("Test error"))

        with pytest.raises(Exception, match="Test error"):
            snyk_fpm.predict(warning)

    def test_method_id_extraction_error(self, snyk_fpm: SnykTraceFpm, mock_extractor: MagicMock) -> None:
        """Test handling of extractor errors."""
        warning = SurfWarning(**warning_args_base, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Extractor Error Test", warnings=[warning])

        # Mock extractor to raise an exception
        mock_extractor.extract.side_effect = Exception("Extraction failed")

        # Should handle the error gracefully and continue
        try:
            snyk_fpm._compute_method_ids()
            # The method should handle the error and set empty method_ids
            assert snyk_fpm.method_ids is not None
            assert warning.unique_id in snyk_fpm.method_ids
        except Exception:
            pytest.fail("_compute_method_ids should handle extractor errors gracefully")

    def test_predict_failed_trace_computation(
        self, snyk_fpm: SnykTraceFpm, mock_extractor: MagicMock, mocker: MockerFixture
    ) -> None:
        """Test prediction when trace computation fails."""
        warning = SurfWarning(**warning_args_base, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])

        method_ids = [{"module_name": "org.example.vuln", "class_name": "VulnClass", "method_name": "vulnerableMethod"}]
        mock_extractor.extract.return_value = method_ids

        # Mock _compute_trace to silently fail
        mocker.patch.object(snyk_fpm, "_compute_trace", lambda: ())

        with pytest.raises(SurfException, match="Failed to compute the trace."):
            snyk_fpm.predict(warning)

    def test_compute_filters_failed_method_ids_computation(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        """Test that compute_filters handles method_ids computation failure."""
        warning = SurfWarning(**warning_args_base, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])

        # Mock _compute_trace to silently fail
        mocker.patch.object(snyk_fpm, "_compute_method_ids", lambda: ())

        with pytest.raises(Exception, match="Failed to compute method IDs."):
            snyk_fpm._compute_filters()

    def test_compute_trace_failed_filters_computation(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        """Test that compute_trace handles filters computation failure."""
        warning = SurfWarning(**warning_args_base, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])

        # Mock _compute_filters to silently fail
        mocker.patch.object(snyk_fpm, "_compute_filters", lambda: ())

        with pytest.raises(Exception, match="Failed to compute filters."):
            snyk_fpm._compute_trace()
