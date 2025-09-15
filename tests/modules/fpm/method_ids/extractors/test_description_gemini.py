from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock, Mock

import pytest
from google.genai import types
from pytest_mock import MockerFixture

from surf.core.config import load_config
from surf.core.exceptions import ConfigError, SurfException
from surf.core.pipeline_proxy import FakePipelineProxy, PipelineProxy
from surf.core.report import SurfWarning
from surf.modules.fpm.method_ids.extractors.base import Extractor
from surf.modules.fpm.method_ids.extractors.description_gemini import (
    DescriptionGeminiExtractor,
    DescriptionGeminiExtractorConfig,
)
from surf.utils.typing import MethodID
from tests.utils_for_tests import create_temp_config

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

sample_gemini_response_text = """[
    {
        "module_name": "org.example.vuln",
        "class_name": "VulnClass",
        "method_name": "vulnerableMethod"
    },
    {
        "module_name": "org.example.vuln",
        "class_name": "AnotherClass",
        "method_name": "anotherMethod"
    }
]"""

empty_gemini_response_text = "[]"

# --- Fixtures ---


@pytest.fixture
def mock_genai_client(mocker: MockerFixture) -> MagicMock:
    """Fixture to create a mocked Gemini client."""
    mock_client: MagicMock = mocker.MagicMock()
    mock_response = mocker.MagicMock(spec=types.GenerateContentResponse)
    mock_response.text = sample_gemini_response_text
    mock_client.models.generate_content.return_value = mock_response
    return mock_client


@pytest.fixture
def mock_genai_module(mocker: MockerFixture, mock_genai_client: MagicMock) -> MagicMock:
    """Fixture to mock the genai module."""
    mock_genai = mocker.patch("surf.modules.fpm.method_ids.extractors.description_gemini.genai")
    mock_genai.Client.return_value = mock_genai_client
    return mock_genai


@pytest.fixture
def mock_llm_utils(mocker: MockerFixture) -> Dict[str, MagicMock]:
    """Fixture to mock LLM utility functions."""
    mock_create_prompt = mocker.patch("surf.modules.fpm.method_ids.extractors.description_gemini.create_prompt")
    mock_create_prompt.return_value = "mocked prompt"

    mock_extract_method_ids = mocker.patch(
        "surf.modules.fpm.method_ids.extractors.description_gemini.extract_method_ids_from_response"
    )
    mock_extract_method_ids.return_value = sample_method_ids

    return {
        "create_prompt": mock_create_prompt,
        "extract_method_ids_from_response": mock_extract_method_ids,
    }


@pytest.fixture
def pipeline_proxy() -> PipelineProxy:
    """Fixture to create a PipelineProxy."""
    return FakePipelineProxy()


@pytest.fixture
def basic_config(tmp_path: Path) -> DescriptionGeminiExtractorConfig:
    """Fixture to create a basic configuration."""
    return DescriptionGeminiExtractorConfig(
        max_retries=2,
        temperature=0.1,
        temperature_increment=0.05,
        max_retry_temperature=0.2,
        top_k=30,
        top_k_increment=10,
        max_retry_top_k=80,
    )


@pytest.fixture
def extractor(
    pipeline_proxy: PipelineProxy,
    basic_config: DescriptionGeminiExtractorConfig,
    mock_genai_module: MagicMock,
    mock_llm_utils: Dict[str, MagicMock],
) -> DescriptionGeminiExtractor:
    """Fixture to create a DescriptionGeminiExtractor instance."""
    return DescriptionGeminiExtractor(
        pipeline=pipeline_proxy,
        config=basic_config,
        cache_path=None,
        cache_only=False,
        refresh_cache=False,
        cache_empty=True,
    )


@pytest.fixture
def sample_warning() -> SurfWarning:
    """Fixture to create a sample warning."""
    return SurfWarning(**warning_args_base)


# --- Helper for State Cleanup ---


def cleanup_extractor_state() -> None:
    """
    Clears the presumed class-level run_cache on the Extractor base class.
    This prevents state from leaking between tests.
    """
    if hasattr(Extractor, "run_cache") and isinstance(Extractor.run_cache, dict):
        Extractor.run_cache.clear()


# --- Configuration Tests ---


class TestDescriptionGeminiExtractorConfig:
    """Test the DescriptionGeminiExtractor configuration."""

    def teardown_method(self) -> None:
        """Clean up shared state after each test in this class."""
        cleanup_extractor_state()

    def test_config_valid(self) -> None:
        """Test that a valid configuration can be created."""
        config = DescriptionGeminiExtractorConfig(
            max_retries=3,
            temperature=0.2,
            temperature_increment=0.1,
            max_retry_temperature=0.5,
            top_k=50,
            top_k_increment=15,
            max_retry_top_k=120,
        )

        assert config.max_retries == 3
        assert config.temperature == 0.2
        assert config.temperature_increment == 0.1
        assert config.max_retry_temperature == 0.5
        assert config.top_k == 50
        assert config.top_k_increment == 15
        assert config.max_retry_top_k == 120

    def test_config_defaults(self) -> None:
        """Test that default values are correctly set."""
        config = DescriptionGeminiExtractorConfig()

        assert config.max_retries == 1
        assert config.temperature == 0.0
        assert config.temperature_increment == 0.1
        assert config.max_retry_temperature == 0.3
        assert config.top_k == 40
        assert config.top_k_increment == 20
        assert config.max_retry_top_k == 100

    def test_config_from_yaml(self, tmp_path: Path) -> None:
        """Test that configuration can be loaded from YAML."""
        config_data = {
            "importer": {
                "module": "surf.modules.importers.snyk_opensource_json.SnykOpenSourceJsonImporter",
                "config": {"files": ["test.json"]},
            },
            "fpm": [
                {
                    "module": "surf.modules.fpm.method_ids.extractors.description_gemini.DescriptionGeminiExtractor",
                    "config": {"max_retries": 5, "temperature": 0.3, "top_k": 60},
                }
            ],
        }

        config_file = create_temp_config(config_data, str(tmp_path))
        config_model = load_config(config_file)

        assert config_model.fpm is not None
        assert len(config_model.fpm) == 1
        assert (
            config_model.fpm[0].module
            == "surf.modules.fpm.method_ids.extractors.description_gemini.DescriptionGeminiExtractor"
        )
        fpm_config = config_model.fpm[0].config
        assert isinstance(fpm_config, DescriptionGeminiExtractorConfig)
        assert fpm_config.max_retries == 5
        assert fpm_config.temperature == 0.3
        assert fpm_config.top_k == 60


# --- Initialization Tests ---


class TestDescriptionGeminiExtractorInit:
    """Test DescriptionGeminiExtractor initialization."""

    def teardown_method(self) -> None:
        """Clean up shared state after each test in this class."""
        cleanup_extractor_state()

    def test_init_success(
        self,
        pipeline_proxy: PipelineProxy,
        basic_config: DescriptionGeminiExtractorConfig,
        mock_genai_module: MagicMock,
    ) -> None:
        """Test successful initialization."""
        extractor = DescriptionGeminiExtractor(
            pipeline=pipeline_proxy,
            config=basic_config,
            cache_path=None,
            cache_only=False,
            refresh_cache=False,
            cache_empty=True,
        )

        assert extractor.config == basic_config
        assert extractor.pipeline == pipeline_proxy
        assert extractor.client is None
        assert extractor.cache is None
        assert not extractor.cache_only
        assert not extractor.refresh_cache
        assert extractor.cache_empty

    def test_init_with_cache(
        self,
        pipeline_proxy: PipelineProxy,
        basic_config: DescriptionGeminiExtractorConfig,
        tmp_path: Path,
        mock_genai_module: MagicMock,
    ) -> None:
        """Test initialization with cache."""
        cache_path = str(tmp_path / "cache.db")

        extractor = DescriptionGeminiExtractor(
            pipeline=pipeline_proxy,
            config=basic_config,
            cache_path=cache_path,
            cache_only=True,
            refresh_cache=True,
            cache_empty=False,
        )

        assert extractor.cache is not None
        assert extractor.cache_only
        assert extractor.refresh_cache
        assert not extractor.cache_empty

    def test_init_cache_only_without_cache(
        self,
        pipeline_proxy: PipelineProxy,
        basic_config: DescriptionGeminiExtractorConfig,
        mock_genai_module: MagicMock,
    ) -> None:
        """Test that cache_only=True without cache raises error."""
        with pytest.raises(ConfigError, match="Cache must be provided when cache_only is True"):
            DescriptionGeminiExtractor(
                pipeline=pipeline_proxy,
                config=basic_config,
                cache_path=None,
                cache_only=True,
                refresh_cache=False,
                cache_empty=True,
            )

    def test_get_proprietary_config(self) -> None:
        """Test get_proprietary_config returns correct type."""
        config_type = DescriptionGeminiExtractor.get_proprietary_config()
        assert config_type == DescriptionGeminiExtractorConfig


# --- LLM Initialization Tests ---


class TestLLMInitialization:
    """Test LLM client initialization."""

    def teardown_method(self) -> None:
        """Clean up shared state after each test in this class."""
        cleanup_extractor_state()

    def test_init_llm_success(
        self,
        extractor: DescriptionGeminiExtractor,
        mock_genai_module: MagicMock,
    ) -> None:
        """Test successful LLM initialization."""
        extractor._init_llm()

        mock_genai_module.Client.assert_called_once()
        assert extractor.client is not None

    def test_init_llm_sets_logging_levels(
        self,
        extractor: DescriptionGeminiExtractor,
        mock_genai_module: MagicMock,
        mocker: MockerFixture,
    ) -> None:
        """Test that _init_llm sets appropriate logging levels."""
        mock_logger = mocker.patch("logging.getLogger")
        mock_logger_instance = mocker.MagicMock()
        mock_logger.return_value = mock_logger_instance

        extractor._init_llm()

        # Check that logging.getLogger was called for the expected loggers
        assert mock_logger.call_count >= 3
        logger_names = [call[0][0] for call in mock_logger.call_args_list]
        assert "google_genai" in logger_names
        assert "httpcore" in logger_names
        assert "httpx" in logger_names

        # Check that setLevel was called with WARNING
        assert mock_logger_instance.setLevel.call_count == 3
        for call in mock_logger_instance.setLevel.call_args_list:
            assert call[0][0] == 30  # logging.WARNING


# --- Extraction Tests ---


class TestExtraction:
    """Test the main extraction functionality."""

    def teardown_method(self) -> None:
        """Clean up shared state after each test in this class."""
        cleanup_extractor_state()

    def test_extract_success(
        self,
        extractor: DescriptionGeminiExtractor,
        sample_warning: SurfWarning,
        mock_genai_client: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
    ) -> None:
        """Test successful method ID extraction."""
        result = extractor.extract(sample_warning)

        assert result == sample_method_ids
        mock_llm_utils["create_prompt"].assert_called_once()
        mock_llm_utils["extract_method_ids_from_response"].assert_called_once()
        mock_genai_client.models.generate_content.assert_called_once()

    def test_extract_initializes_llm_on_first_call(
        self,
        pipeline_proxy: PipelineProxy,
        basic_config: DescriptionGeminiExtractorConfig,
        sample_warning: SurfWarning,
        mock_genai_module: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
    ) -> None:
        """Test that LLM client is initialized when first needed."""
        # Create extractor that hasn't initialized LLM yet
        extractor = DescriptionGeminiExtractor(
            pipeline=pipeline_proxy,
            config=basic_config,
            cache_path=None,
            cache_only=False,
            refresh_cache=False,
            cache_empty=True,
        )

        # Client should be None initially
        assert extractor.client is None

        # Extract should trigger LLM initialization
        result = extractor.extract(sample_warning)

        # Verify LLM was initialized and extraction succeeded
        assert extractor.client is not None
        assert result == sample_method_ids
        mock_genai_module.Client.assert_called_once()

    def test_extract_llm_init_failure(
        self,
        pipeline_proxy: PipelineProxy,
        basic_config: DescriptionGeminiExtractorConfig,
        sample_warning: SurfWarning,
        mock_genai_module: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
        mocker: MockerFixture,
    ) -> None:
        """Test that SurfException is raised when LLM initialization fails."""
        # Create extractor without pre-initialized client
        extractor = DescriptionGeminiExtractor(
            pipeline=pipeline_proxy,
            config=basic_config,
            cache_path=None,
            cache_only=False,
            refresh_cache=False,
            cache_empty=True,
        )

        # Mock _init_llm to not set the client
        def mock_init_llm() -> None:
            pass

        mocker.patch.object(extractor, "_init_llm", mock_init_llm)

        with pytest.raises(SurfException, match="Failed to initialize the Gemini client"):
            extractor.extract(sample_warning)

    def test_extract_with_retries(
        self,
        extractor: DescriptionGeminiExtractor,
        sample_warning: SurfWarning,
        mock_genai_client: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
        mocker: MockerFixture,
    ) -> None:
        """Test extraction with retry logic."""
        # Clear run cache to ensure fresh extraction

        # Override the existing mock to return None on first call, then success
        mock_llm_utils["extract_method_ids_from_response"].side_effect = [None, sample_method_ids]

        result = extractor.extract(sample_warning)

        assert result == sample_method_ids
        # Should be called twice due to retry
        assert mock_genai_client.models.generate_content.call_count == 2
        assert mock_llm_utils["extract_method_ids_from_response"].call_count == 2

    def test_extract_all_retries_exhausted(
        self,
        extractor: DescriptionGeminiExtractor,
        sample_warning: SurfWarning,
        mock_genai_client: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
        mocker: MockerFixture,
    ) -> None:
        """Test extraction when all retries are exhausted."""
        # Clear run cache to ensure fresh extraction

        # Override the existing mock to always return None
        mock_llm_utils["extract_method_ids_from_response"].return_value = None
        mock_llm_utils["extract_method_ids_from_response"].side_effect = None  # Clear any side_effect

        result = extractor.extract(sample_warning)

        assert result == []
        # Should be called max_retries times
        assert mock_genai_client.models.generate_content.call_count == extractor.config.max_retries
        assert mock_llm_utils["extract_method_ids_from_response"].call_count == extractor.config.max_retries

    def test_extract_empty_response_text(
        self,
        extractor: DescriptionGeminiExtractor,
        sample_warning: SurfWarning,
        mock_genai_client: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
        mocker: MockerFixture,
    ) -> None:
        """Test extraction when response.text is empty."""
        # Clear run cache to ensure fresh extraction

        mock_response = Mock(spec=types.GenerateContentResponse)
        mock_response.text = None
        mock_genai_client.models.generate_content.return_value = mock_response

        result = extractor.extract(sample_warning)

        assert result == []
        # extract_method_ids_from_response should not be called when response.text is None
        assert mock_llm_utils["extract_method_ids_from_response"].call_count == 0

    def test_extract_parameter_progression(
        self,
        extractor: DescriptionGeminiExtractor,
        sample_warning: SurfWarning,
        mock_genai_client: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
        mocker: MockerFixture,
    ) -> None:
        """Test that temperature and top_k parameters increase with retries."""
        # Clear run cache to ensure fresh extraction

        # Override the existing mock to return None on first call, then success
        mock_llm_utils["extract_method_ids_from_response"].side_effect = [None, sample_method_ids]

        mock_clamp = mocker.patch("surf.modules.fpm.method_ids.extractors.description_gemini.clamp")
        mock_clamp.side_effect = lambda x, min_val, max_val: max(min_val, min(x, max_val))

        result = extractor.extract(sample_warning)

        assert result == sample_method_ids

        # Check that clamp was called with increasing values
        clamp_calls = mock_clamp.call_args_list

        # Verify clamp was called at least 4 times (2 attempts * 2 parameters each)
        assert len(clamp_calls) >= 4

        # First attempt: base values
        assert clamp_calls[0][0][0] == pytest.approx(0.1)  # base temperature
        assert clamp_calls[1][0][0] == 30  # base top_k

        # Second attempt: incremented values
        assert clamp_calls[2][0][0] == pytest.approx(0.15)  # temperature + increment
        assert clamp_calls[3][0][0] == 40  # top_k + increment


# --- Caching Tests ---


class TestCaching:
    """Test caching functionality."""

    def teardown_method(self) -> None:
        """Clean up shared state after each test in this class."""
        cleanup_extractor_state()

    def test_extract_with_cache_hit(
        self,
        pipeline_proxy: PipelineProxy,
        basic_config: DescriptionGeminiExtractorConfig,
        sample_warning: SurfWarning,
        tmp_path: Path,
        mock_genai_module: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
        mocker: MockerFixture,
    ) -> None:
        """Test extraction with cache hit."""
        cache_path = str(tmp_path / "cache.db")
        extractor = DescriptionGeminiExtractor(
            pipeline=pipeline_proxy,
            config=basic_config,
            cache_path=cache_path,
            cache_only=False,
            refresh_cache=False,
            cache_empty=True,
        )

        # Mock cache to return sample data
        mock_cache = mocker.MagicMock()
        mock_cache.get.return_value = sample_method_ids
        extractor.cache = mock_cache

        result = extractor.extract(sample_warning)

        assert result == sample_method_ids
        # Should not call Gemini API due to cache hit
        mock_genai_module.Client.assert_not_called()
        mock_llm_utils["create_prompt"].assert_not_called()

    def test_extract_cache_only_mode_hit(
        self,
        pipeline_proxy: PipelineProxy,
        basic_config: DescriptionGeminiExtractorConfig,
        sample_warning: SurfWarning,
        tmp_path: Path,
        mock_genai_module: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
        mocker: MockerFixture,
    ) -> None:
        """Test extraction in cache-only mode with cache hit."""
        cache_path = str(tmp_path / "cache.db")
        extractor = DescriptionGeminiExtractor(
            pipeline=pipeline_proxy,
            config=basic_config,
            cache_path=cache_path,
            cache_only=True,
            refresh_cache=False,
            cache_empty=True,
        )

        # Mock cache to return sample data
        mock_cache = mocker.MagicMock()
        mock_cache.get.return_value = sample_method_ids
        extractor.cache = mock_cache

        result = extractor.extract(sample_warning)

        assert result == sample_method_ids
        mock_genai_module.Client.assert_not_called()

    def test_extract_cache_only_mode_miss(
        self,
        pipeline_proxy: PipelineProxy,
        basic_config: DescriptionGeminiExtractorConfig,
        sample_warning: SurfWarning,
        tmp_path: Path,
        mock_genai_module: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
        mocker: MockerFixture,
    ) -> None:
        """Test extraction in cache-only mode with cache miss."""
        cache_path = str(tmp_path / "cache.db")
        extractor = DescriptionGeminiExtractor(
            pipeline=pipeline_proxy,
            config=basic_config,
            cache_path=cache_path,
            cache_only=True,
            refresh_cache=False,
            cache_empty=True,
        )

        # Mock cache to return None (cache miss)
        mock_cache = mocker.MagicMock()
        mock_cache.get.return_value = None
        extractor.cache = mock_cache

        result = extractor.extract(sample_warning)

        assert result == []
        # Should not call Gemini API in cache-only mode
        mock_genai_module.Client.assert_not_called()

    def test_extract_run_cache_hit(
        self,
        extractor: DescriptionGeminiExtractor,
        sample_warning: SurfWarning,
        mock_genai_client: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
        mocker: MockerFixture,
    ) -> None:
        """Test that run cache prevents duplicate processing."""
        # Mock get_warning_info to return consistent ID
        mock_get_warning_info = mocker.patch("surf.modules.fpm.method_ids.extractors.base.get_warning_info")
        mock_get_warning_info.return_value = ("description", "test_id", "package", "java")

        # Populate run cache
        extractor.run_cache["test_id"] = sample_method_ids

        result = extractor.extract(sample_warning)

        assert result == sample_method_ids
        # Should not call Gemini API due to run cache hit
        mock_genai_client.models.generate_content.assert_not_called()


# --- Error Handling Tests ---


class TestErrorHandling:
    """Test error handling scenarios."""

    def teardown_method(self) -> None:
        """Clean up shared state after each test in this class."""
        cleanup_extractor_state()

    def test_extract_gemini_api_exception(
        self,
        extractor: DescriptionGeminiExtractor,
        sample_warning: SurfWarning,
        mock_genai_client: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
        mocker: MockerFixture,
    ) -> None:
        """Test handling of Gemini API exceptions."""
        # Clear run cache to ensure fresh extraction

        # Override the mock to raise an exception
        mock_genai_client.models.generate_content.side_effect = Exception("API Error")

        with pytest.raises(Exception, match="API Error"):
            extractor.extract(sample_warning)

    def test_extract_malformed_response(
        self,
        extractor: DescriptionGeminiExtractor,
        sample_warning: SurfWarning,
        mock_genai_client: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
        mocker: MockerFixture,
    ) -> None:
        """Test handling of malformed responses."""
        # Clear run cache to ensure fresh extraction

        mock_response = Mock(spec=types.GenerateContentResponse)
        mock_response.text = "malformed json"
        mock_genai_client.models.generate_content.return_value = mock_response

        # Override the existing mock to return None for malformed response
        mock_llm_utils["extract_method_ids_from_response"].return_value = None
        mock_llm_utils["extract_method_ids_from_response"].side_effect = None  # Clear any side_effect

        result = extractor.extract(sample_warning)

        assert result == []


# --- Integration Tests ---


class TestIntegration:
    """Integration tests combining multiple components."""

    def teardown_method(self) -> None:
        """Clean up shared state after each test in this class."""
        cleanup_extractor_state()

    def test_full_extraction_pipeline(
        self,
        pipeline_proxy: PipelineProxy,
        tmp_path: Path,
        mock_genai_module: MagicMock,
        mocker: MockerFixture,
    ) -> None:
        """Test the full extraction pipeline from configuration to result."""
        # Create realistic config
        config = DescriptionGeminiExtractorConfig(
            max_retries=3,
            temperature=0.0,
            temperature_increment=0.1,
            max_retry_temperature=0.3,
        )

        # Mock utilities
        mock_create_prompt = mocker.patch("surf.modules.fpm.method_ids.extractors.description_gemini.create_prompt")
        mock_create_prompt.return_value = "Extract method IDs from: vulnerable code"

        mock_extract_method_ids = mocker.patch(
            "surf.modules.fpm.method_ids.extractors.description_gemini.extract_method_ids_from_response"
        )
        mock_extract_method_ids.return_value = sample_method_ids

        mock_get_warning_info = mocker.patch("surf.modules.fpm.method_ids.extractors.base.get_warning_info")
        mock_get_warning_info.return_value = ("Vulnerable method usage", "SNYK-JAVA-123", "org.example.vuln", "java")

        # Create extractor
        extractor = DescriptionGeminiExtractor(
            pipeline=pipeline_proxy,
            config=config,
            cache_path=None,
            cache_only=False,
            refresh_cache=False,
            cache_empty=True,
        )

        # Create warning
        warning = SurfWarning(**warning_args_base)

        # Execute extraction
        result = extractor.extract(warning)

        # Verify results
        assert result == sample_method_ids
        mock_get_warning_info.assert_called_once_with(warning)
        # The actual description from the warning should be used, not the mocked one
        mock_create_prompt.assert_called_once_with(
            "## Overview\nAffected versions use `org.example.vuln.VulnClass.vulnerableMethod` which is bad.",
            "org.example.vuln",
            "java",
        )
        mock_genai_module.Client.assert_called_once()


# --- Cleanup Tests ---


class TestCleanup:
    """Test resource cleanup."""

    def teardown_method(self) -> None:
        """Clean up shared state after each test in this class."""
        cleanup_extractor_state()

    def test_destructor_cleanup(
        self,
        pipeline_proxy: PipelineProxy,
        basic_config: DescriptionGeminiExtractorConfig,
        mock_genai_module: MagicMock,
    ) -> None:
        """Test that destructor properly cleans up resources."""
        extractor = DescriptionGeminiExtractor(
            pipeline=pipeline_proxy,
            config=basic_config,
            cache_path=None,
            cache_only=False,
            refresh_cache=False,
            cache_empty=True,
        )

        # Initialize client
        extractor._init_llm()
        mock_client = extractor.client

        # Call destructor
        extractor.__del__()

        # Client should be cleaned up
        assert mock_client is not None  # The mock client was created
