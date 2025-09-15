import copy
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Type
from unittest.mock import MagicMock, patch

import pytest

from surf.core.exceptions import ConfigError
from surf.core.pipeline_proxy import FakePipelineProxy, PipelineProxy
from surf.core.report import SurfWarning
from surf.modules.fpm.method_ids.cache import MethodIdCache
from surf.modules.fpm.method_ids.extractors.base import Extractor
from surf.utils.typing import MethodID, ProprietaryConfig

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

sample_method_ids: List[MethodID] = [
    {
        "module_name": "org.example.vuln",
        "class_name": "VulnClass",
        "method_name": "vulnerableMethod",
    },
    {
        "module_name": "org.example.vuln",
        "class_name": "AnotherClass",
        "method_name": "anotherMethod",
    },
]


# --- Test Config Class ---


class TestExtractorConfig(ProprietaryConfig):
    """Test configuration for the extractor."""

    # Tell pytest this is not a class to be collected for testing.
    __test__ = False


# --- Concrete Test Extractor ---


class ConcreteExtractor(Extractor):
    """Concrete implementation of Extractor for testing."""

    # Tell pytest this is not a class to be collected for testing.
    __test__ = False

    def __init__(
        self,
        pipeline: PipelineProxy,
        config: ProprietaryConfig,
        cache_path: Optional[str] = None,
        cache_only: bool = False,
        refresh_cache: bool = False,
        cache_empty: bool = True,
        return_method_ids: Optional[List[MethodID]] = None,
    ) -> None:
        """Initializes the concrete extractor for testing purposes."""
        super().__init__(pipeline, config, cache_path, cache_only, refresh_cache, cache_empty)
        self.return_method_ids = return_method_ids.copy() if return_method_ids is not None else []
        self._extract_called = False
        self._extract_call_count = 0

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        """Gets the proprietary configuration type for this extractor."""
        return TestExtractorConfig

    def _extract(self, warning: SurfWarning) -> List[MethodID]:
        """Mock implementation that returns predefined method IDs."""
        self._extract_called = True
        self._extract_call_count += 1
        return self.return_method_ids


# --- Fixtures ---


@pytest.fixture
def pipeline_proxy() -> PipelineProxy:
    """Create a fake pipeline proxy for testing."""
    return FakePipelineProxy()


@pytest.fixture
def test_config() -> TestExtractorConfig:
    """Create a test configuration."""
    return TestExtractorConfig()


@pytest.fixture
def sample_warning() -> SurfWarning:
    """Create a sample warning for testing."""
    return SurfWarning(**copy.deepcopy(warning_args_base))


@pytest.fixture
def cache_path(tmp_path: Path) -> str:
    """Create a temporary cache file path."""
    return str(tmp_path / "test_cache.db")


# --- Helper for State Cleanup ---


def cleanup_extractor_state() -> None:
    """
    Clears the presumed class-level run_cache on the Extractor base class.
    This prevents state from leaking between tests.
    """
    if hasattr(Extractor, "run_cache") and isinstance(Extractor.run_cache, dict):
        Extractor.run_cache.clear()


# --- Initialization Tests ---


class TestExtractorInit:
    """Test Extractor initialization."""

    def teardown_method(self) -> None:
        """Ensures shared state is cleared after each test."""
        cleanup_extractor_state()

    def test_init_without_cache(self, pipeline_proxy: PipelineProxy, test_config: TestExtractorConfig) -> None:
        """Test initialization without cache."""
        extractor = ConcreteExtractor(
            pipeline=pipeline_proxy,
            config=test_config,
            cache_path=None,
        )

        assert extractor.cache is None
        assert extractor.run_cache == {}

    def test_init_with_cache(
        self, pipeline_proxy: PipelineProxy, test_config: TestExtractorConfig, cache_path: str
    ) -> None:
        """Test initialization with cache."""
        extractor = ConcreteExtractor(
            pipeline=pipeline_proxy,
            config=test_config,
            cache_path=cache_path,
            refresh_cache=True,
            cache_empty=False,
        )

        assert extractor.cache is not None
        assert isinstance(extractor.cache, MethodIdCache)
        assert extractor.refresh_cache is True
        assert extractor.cache_empty is False

    def test_init_cache_only_without_cache_raises_error(
        self, pipeline_proxy: PipelineProxy, test_config: TestExtractorConfig
    ) -> None:
        """Test that cache_only=True without cache raises ConfigError."""
        with pytest.raises(ConfigError, match="Cache must be provided when cache_only is True"):
            ConcreteExtractor(
                pipeline=pipeline_proxy,
                config=test_config,
                cache_path=None,
                cache_only=True,
            )

    def test_init_cache_only_with_cache(
        self, pipeline_proxy: PipelineProxy, test_config: TestExtractorConfig, cache_path: str
    ) -> None:
        """Test initialization with cache_only=True and cache."""
        extractor = ConcreteExtractor(
            pipeline=pipeline_proxy,
            config=test_config,
            cache_path=cache_path,
            cache_only=True,
        )

        assert extractor.cache is not None
        assert extractor.cache_only is True

    def test_get_proprietary_config(self) -> None:
        """Test get_proprietary_config method."""
        config_type = ConcreteExtractor.get_proprietary_config()
        assert config_type == TestExtractorConfig


# --- Caching Logic Tests ---


class TestCachingLogic:
    """Test the caching logic in the extract method."""

    def teardown_method(self) -> None:
        """Ensures shared state is cleared after each test."""
        cleanup_extractor_state()

    def test_run_cache_hit(
        self, pipeline_proxy: PipelineProxy, test_config: TestExtractorConfig, sample_warning: SurfWarning
    ) -> None:
        """Test that run cache is used when available."""
        extractor = ConcreteExtractor(
            pipeline=pipeline_proxy,
            config=test_config,
        )

        # Populate run cache and then test the cache hit
        extractor.run_cache["SNYK-JAVA-ORGEXAMPLE-12345"] = sample_method_ids
        extractor._extract_called = False

        result = extractor.extract(sample_warning)

        assert result == sample_method_ids
        assert not extractor._extract_called

    def test_cache_hit_no_refresh(
        self,
        pipeline_proxy: PipelineProxy,
        test_config: TestExtractorConfig,
        sample_warning: SurfWarning,
        cache_path: str,
    ) -> None:
        """Test cache hit when not refreshing cache."""
        mock_cache_instance = MagicMock(spec=MethodIdCache)
        # The real cache is expected to handle deserialization, so the mock should return a Python object.
        mock_cache_instance.get.return_value = sample_method_ids

        with patch("surf.modules.fpm.method_ids.extractors.base.MethodIdCache", return_value=mock_cache_instance):
            extractor = ConcreteExtractor(
                pipeline=pipeline_proxy,
                config=test_config,
                cache_path=cache_path,
                refresh_cache=False,
                return_method_ids=[],
            )

            result = extractor.extract(sample_warning)

            assert result == sample_method_ids
            assert not extractor._extract_called
            mock_cache_instance.get.assert_called_once_with("SNYK-JAVA-ORGEXAMPLE-12345")

    def test_cache_miss_normal_mode(
        self,
        pipeline_proxy: PipelineProxy,
        test_config: TestExtractorConfig,
        sample_warning: SurfWarning,
        cache_path: str,
    ) -> None:
        """Test cache miss in normal mode - should extract and cache."""
        mock_cache_instance = MagicMock(spec=MethodIdCache)
        mock_cache_instance.get.return_value = None

        with patch("surf.modules.fpm.method_ids.extractors.base.MethodIdCache", return_value=mock_cache_instance):
            extractor = ConcreteExtractor(
                pipeline=pipeline_proxy,
                config=test_config,
                cache_path=cache_path,
                refresh_cache=False,
                return_method_ids=sample_method_ids,
            )

            result = extractor.extract(sample_warning)

            assert result == sample_method_ids
            assert extractor._extract_called
            mock_cache_instance.get.assert_called_once_with("SNYK-JAVA-ORGEXAMPLE-12345")
            mock_cache_instance.set.assert_called_once_with(
                "SNYK-JAVA-ORGEXAMPLE-12345",
                json.dumps(sample_method_ids),
                description="## Overview\nAffected versions use `org.example.vuln.VulnClass.vulnerableMethod` "
                "which is bad.",
            )

    def test_cache_miss_cache_only_mode(
        self,
        pipeline_proxy: PipelineProxy,
        test_config: TestExtractorConfig,
        sample_warning: SurfWarning,
        cache_path: str,
    ) -> None:
        """Test cache miss in cache-only mode - should return empty list."""
        mock_cache_instance = MagicMock(spec=MethodIdCache)
        mock_cache_instance.get.return_value = None

        with patch("surf.modules.fpm.method_ids.extractors.base.MethodIdCache", return_value=mock_cache_instance):
            extractor = ConcreteExtractor(
                pipeline=pipeline_proxy,
                config=test_config,
                cache_path=cache_path,
                cache_only=True,
                return_method_ids=sample_method_ids,
            )

            result = extractor.extract(sample_warning)

            assert result == []
            assert not extractor._extract_called
            mock_cache_instance.get.assert_called_once_with("SNYK-JAVA-ORGEXAMPLE-12345")
            mock_cache_instance.set.assert_not_called()

    def test_refresh_cache_ignores_existing_cache(
        self,
        pipeline_proxy: PipelineProxy,
        test_config: TestExtractorConfig,
        sample_warning: SurfWarning,
        cache_path: str,
    ) -> None:
        """Test that refresh_cache=True ignores existing cache entries."""
        mock_cache_instance = MagicMock(spec=MethodIdCache)
        mock_cache_instance.get.return_value = [{"module_name": "old", "class_name": "Old", "method_name": "old"}]

        with patch("surf.modules.fpm.method_ids.extractors.base.MethodIdCache", return_value=mock_cache_instance):
            extractor = ConcreteExtractor(
                pipeline=pipeline_proxy,
                config=test_config,
                cache_path=cache_path,
                refresh_cache=True,
                return_method_ids=sample_method_ids,
            )

            result = extractor.extract(sample_warning)

            assert result == sample_method_ids
            assert extractor._extract_called
            mock_cache_instance.get.assert_not_called()
            mock_cache_instance.set.assert_called_once()


# --- Empty Results Caching Tests ---


class TestEmptyResultsCaching:
    """Test caching behavior for empty results."""

    def teardown_method(self) -> None:
        """Ensures shared state is cleared after each test."""
        cleanup_extractor_state()

    def test_cache_empty_results_when_cache_empty_true(
        self,
        pipeline_proxy: PipelineProxy,
        test_config: TestExtractorConfig,
        sample_warning: SurfWarning,
        cache_path: str,
    ) -> None:
        """Test that empty results are cached when cache_empty=True."""
        mock_cache_instance = MagicMock(spec=MethodIdCache)
        mock_cache_instance.get.return_value = None

        with patch("surf.modules.fpm.method_ids.extractors.base.MethodIdCache", return_value=mock_cache_instance):
            extractor = ConcreteExtractor(
                pipeline=pipeline_proxy,
                config=test_config,
                cache_path=cache_path,
                cache_empty=True,
                return_method_ids=[],
            )

            result = extractor.extract(sample_warning)

            assert result == []
            mock_cache_instance.set.assert_called_once_with(
                "SNYK-JAVA-ORGEXAMPLE-12345",
                "[]",
                description="## Overview\nAffected versions use `org.example.vuln.VulnClass.vulnerableMethod` "
                "which is bad.",
            )

    def test_dont_cache_empty_results_when_cache_empty_false(
        self,
        pipeline_proxy: PipelineProxy,
        test_config: TestExtractorConfig,
        sample_warning: SurfWarning,
        cache_path: str,
    ) -> None:
        """Test that empty results are not cached when cache_empty=False."""
        mock_cache_instance = MagicMock(spec=MethodIdCache)
        mock_cache_instance.get.return_value = None

        with patch("surf.modules.fpm.method_ids.extractors.base.MethodIdCache", return_value=mock_cache_instance):
            extractor = ConcreteExtractor(
                pipeline=pipeline_proxy,
                config=test_config,
                cache_path=cache_path,
                cache_empty=False,
                return_method_ids=[],
            )

            result = extractor.extract(sample_warning)

            assert result == []
            assert extractor._extract_called
            mock_cache_instance.set.assert_not_called()

    def test_cache_empty_only_when_no_existing_entry(
        self,
        pipeline_proxy: PipelineProxy,
        test_config: TestExtractorConfig,
        sample_warning: SurfWarning,
        cache_path: str,
    ) -> None:
        """Test that empty results only overwrite cache when no existing entry."""
        mock_cache_instance = MagicMock(spec=MethodIdCache)
        mock_cache_instance.get.return_value = sample_method_ids

        with patch("surf.modules.fpm.method_ids.extractors.base.MethodIdCache", return_value=mock_cache_instance):
            extractor = ConcreteExtractor(
                pipeline=pipeline_proxy,
                config=test_config,
                cache_path=cache_path,
                cache_empty=True,
                refresh_cache=False,
                return_method_ids=[],
            )

            result = extractor.extract(sample_warning)

            assert result == sample_method_ids
            mock_cache_instance.set.assert_not_called()

    def test_cache_empty_overwrites_when_refresh_cache_true(
        self,
        pipeline_proxy: PipelineProxy,
        test_config: TestExtractorConfig,
        sample_warning: SurfWarning,
        cache_path: str,
    ) -> None:
        """Test that empty results overwrite cache when refresh_cache=True."""
        mock_cache_instance = MagicMock(spec=MethodIdCache)
        mock_cache_instance.get.return_value = sample_method_ids

        with patch("surf.modules.fpm.method_ids.extractors.base.MethodIdCache", return_value=mock_cache_instance):
            extractor = ConcreteExtractor(
                pipeline=pipeline_proxy,
                config=test_config,
                cache_path=cache_path,
                cache_empty=True,
                refresh_cache=True,
                return_method_ids=[],
            )

            result = extractor.extract(sample_warning)

            assert result == []
            assert extractor._extract_called
            mock_cache_instance.set.assert_called_once_with(
                "SNYK-JAVA-ORGEXAMPLE-12345",
                "[]",
                description="## Overview\nAffected versions use `org.example.vuln.VulnClass.vulnerableMethod` "
                "which is bad.",
            )


# --- Run Cache Tests ---


class TestRunCache:
    """Test the run cache functionality."""

    def teardown_method(self) -> None:
        """Ensures shared state is cleared after each test."""
        cleanup_extractor_state()

    def test_run_cache_populated_after_extraction(
        self, pipeline_proxy: PipelineProxy, test_config: TestExtractorConfig, sample_warning: SurfWarning
    ) -> None:
        """Test that run cache is populated after extraction."""
        extractor = ConcreteExtractor(pipeline=pipeline_proxy, config=test_config, return_method_ids=sample_method_ids)

        assert extractor.run_cache == {}

        result = extractor.extract(sample_warning)

        assert result == sample_method_ids
        assert extractor.run_cache["SNYK-JAVA-ORGEXAMPLE-12345"] == sample_method_ids

    def test_multiple_extractions_same_warning(
        self, pipeline_proxy: PipelineProxy, test_config: TestExtractorConfig, sample_warning: SurfWarning
    ) -> None:
        """Test multiple extractions of the same warning use run cache."""
        extractor = ConcreteExtractor(pipeline=pipeline_proxy, config=test_config, return_method_ids=sample_method_ids)

        result1 = extractor.extract(sample_warning)
        assert result1 == sample_method_ids
        assert extractor._extract_call_count == 1

        result2 = extractor.extract(sample_warning)
        assert result2 == sample_method_ids
        assert extractor._extract_call_count == 1


# --- Resource Cleanup Tests ---


class TestResourceCleanup:
    """Test proper resource cleanup."""

    def teardown_method(self) -> None:
        """Ensures shared state is cleared after each test."""
        cleanup_extractor_state()

    def test_destructor_closes_cache(self, pipeline_proxy: PipelineProxy, test_config: TestExtractorConfig) -> None:
        """Test that destructor closes cache properly."""
        mock_cache_instance = MagicMock(spec=MethodIdCache)

        with patch("surf.modules.fpm.method_ids.extractors.base.MethodIdCache", return_value=mock_cache_instance):
            extractor = ConcreteExtractor(pipeline=pipeline_proxy, config=test_config, cache_path="test.db")

            # Manually calling __del__ is not standard practice but is pragmatic for
            # testing cleanup logic without relying on the garbage collector's timing.
            extractor.__del__()
            mock_cache_instance.close.assert_called_once()

    def test_destructor_without_cache(self, pipeline_proxy: PipelineProxy, test_config: TestExtractorConfig) -> None:
        """Test that destructor handles case where cache is None."""
        extractor = ConcreteExtractor(pipeline=pipeline_proxy, config=test_config, cache_path=None)

        # Should not raise an exception
        try:
            extractor.__del__()
        except Exception as e:
            pytest.fail(f"__del__ raised an unexpected exception: {e}")


# --- Integration Tests ---


class TestIntegration:
    """Integration tests with real cache."""

    def teardown_method(self) -> None:
        """Ensures shared state is cleared after each test."""
        cleanup_extractor_state()

    def test_full_caching_flow_with_real_cache(
        self,
        pipeline_proxy: PipelineProxy,
        test_config: TestExtractorConfig,
        sample_warning: SurfWarning,
        cache_path: str,
    ) -> None:
        """Test full caching flow with real MethodIdCache."""
        extractor1 = ConcreteExtractor(
            pipeline=pipeline_proxy, config=test_config, cache_path=cache_path, return_method_ids=sample_method_ids
        )
        result1 = extractor1.extract(sample_warning)
        assert result1 == sample_method_ids
        assert extractor1._extract_called
        extractor1.__del__()

        extractor2 = ConcreteExtractor(
            pipeline=pipeline_proxy, config=test_config, cache_path=cache_path, return_method_ids=[]
        )
        result2 = extractor2.extract(sample_warning)
        assert result2 == sample_method_ids
        assert not extractor2._extract_called
        extractor2.__del__()

    def test_cache_only_mode_with_real_cache(
        self,
        pipeline_proxy: PipelineProxy,
        test_config: TestExtractorConfig,
        sample_warning: SurfWarning,
        cache_path: str,
    ) -> None:
        """Test cache-only mode with real MethodIdCache."""
        extractor1 = ConcreteExtractor(
            pipeline=pipeline_proxy, config=test_config, cache_path=cache_path, return_method_ids=sample_method_ids
        )
        extractor1.extract(sample_warning)
        extractor1.__del__()

        extractor2 = ConcreteExtractor(
            pipeline=pipeline_proxy, config=test_config, cache_path=cache_path, cache_only=True, return_method_ids=[]
        )
        result = extractor2.extract(sample_warning)
        assert result == sample_method_ids
        assert not extractor2._extract_called
        extractor2.__del__()


# --- Edge Cases ---


class TestEdgeCases:
    """Test edge cases and boundary conditions."""

    def teardown_method(self) -> None:
        """Ensures shared state is cleared after each test."""
        cleanup_extractor_state()

    def test_warning_without_vuln_id_uses_hash(
        self, pipeline_proxy: PipelineProxy, test_config: TestExtractorConfig
    ) -> None:
        """Test that warnings without vuln_id use hash of description."""
        warning_args = {
            "title": "Test Vulnerability",
            "file_path": "src/main/java/com/example/App.java",
            "line_number": 10,
            "description": "A unique description for hashing.",
            "scanner": "Other-Scanner",
            "extra": {"language": "java"},
        }
        warning = SurfWarning(**warning_args)
        extractor = ConcreteExtractor(pipeline=pipeline_proxy, config=test_config, return_method_ids=sample_method_ids)

        result = extractor.extract(warning)

        assert result == sample_method_ids
        assert len(extractor.run_cache) == 1
        cache_key = list(extractor.run_cache.keys())[0]
        assert cache_key != "SNYK-JAVA-ORGEXAMPLE-12345"
        assert len(cache_key) == 64

    def test_warning_with_remediation_section(
        self, pipeline_proxy: PipelineProxy, test_config: TestExtractorConfig
    ) -> None:
        """Test that description is truncated at Remediation section."""
        # Create a new warning for this test, as the fixture instance is immutable ("frozen").
        warning_args = copy.deepcopy(warning_args_base)
        warning_args["description"] = (
            "## Overview\nVulnerable code\n## Remediation\nFix by doing X\n## Details\nMore info"
        )
        warning = SurfWarning(**warning_args)

        mock_cache_instance = MagicMock(spec=MethodIdCache)
        mock_cache_instance.get.return_value = None

        with patch("surf.modules.fpm.method_ids.extractors.base.MethodIdCache", return_value=mock_cache_instance):
            extractor = ConcreteExtractor(
                pipeline=pipeline_proxy, config=test_config, cache_path="test.db", return_method_ids=sample_method_ids
            )

            extractor.extract(warning)

            mock_cache_instance.set.assert_called_once()
            call_args, call_kwargs = mock_cache_instance.set.call_args
            # A robust way to get the 'description' whether passed positionally or as a keyword.
            actual_description = call_kwargs.get("description") or (call_args[2] if len(call_args) > 2 else None)
            assert actual_description == "## Overview\nVulnerable code"

    def test_extract_call_count_tracking(self, pipeline_proxy: PipelineProxy, test_config: TestExtractorConfig) -> None:
        """Test that _extract call count is properly tracked."""
        extractor = ConcreteExtractor(pipeline=pipeline_proxy, config=test_config, return_method_ids=sample_method_ids)

        warning1 = SurfWarning(**warning_args_base)
        warning2_args = copy.deepcopy(warning_args_base)
        warning2_args["extra"]["vuln_id_from_tool"] = "DIFFERENT-ID"
        warning2 = SurfWarning(**warning2_args)

        assert extractor._extract_call_count == 0

        extractor.extract(warning1)
        assert extractor._extract_call_count == 1

        extractor.extract(warning2)
        assert extractor._extract_call_count == 2

        extractor.extract(warning1)
        assert extractor._extract_call_count == 2
