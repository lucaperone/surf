import json
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock

import pytest
from llama_cpp import Llama
from pytest_mock import MockerFixture

from surf.core.config import load_config
from surf.core.exceptions import ConfigError, SurfException
from surf.core.pipeline_proxy import FakePipelineProxy, PipelineProxy
from surf.core.report import SurfWarning
from surf.modules.fpm.method_ids.extractors.base import Extractor
from surf.modules.fpm.method_ids.extractors.description_local import (
    RESPONSE_FORMAT,
    DescriptionLocalExtractor,
    DescriptionLocalExtractorConfig,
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

sample_llama_response = {
    "choices": [
        {
            "message": {
                "content": (
                    """[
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
                )
            }
        }
    ]
}

empty_llama_response = {"choices": [{"message": {"content": "[]"}}]}

# --- Fixtures ---


@pytest.fixture
def mock_llama(mocker: MockerFixture) -> MagicMock:
    """Mock the Llama class."""
    mock_llama = MagicMock(spec=Llama)
    mock_llama.create_chat_completion.return_value = sample_llama_response
    mock_llama.close.return_value = None
    return mock_llama


@pytest.fixture
def mock_llama_module(mocker: MockerFixture, mock_llama: MagicMock) -> MagicMock:
    """Mock the llama_cpp module."""
    mock_module = mocker.patch("surf.modules.fpm.method_ids.extractors.description_local.Llama")
    mock_module.return_value = mock_llama
    return mock_module


@pytest.fixture
def mock_llm_utils(mocker: MockerFixture) -> Dict[str, MagicMock]:
    """Mock the LLM utility functions."""
    mock_create_prompt = mocker.patch("surf.modules.fpm.method_ids.extractors.description_local.create_prompt")
    mock_create_prompt.return_value = "test prompt"

    mock_extract_method_ids = mocker.patch(
        "surf.modules.fpm.method_ids.extractors.description_local.extract_method_ids_from_response"
    )
    mock_extract_method_ids.return_value = sample_method_ids

    mock_get_warning_info = mocker.patch("surf.modules.fpm.method_ids.extractors.description_local.get_warning_info")
    mock_get_warning_info.return_value = (
        "test description",
        "test-id",
        "org.example.vuln",
        "java",
    )

    return {
        "create_prompt": mock_create_prompt,
        "extract_method_ids_from_response": mock_extract_method_ids,
        "get_warning_info": mock_get_warning_info,
    }


@pytest.fixture
def pipeline_proxy() -> PipelineProxy:
    """Create a fake pipeline proxy for testing."""
    return FakePipelineProxy()


@pytest.fixture
def basic_config(tmp_path: Path) -> DescriptionLocalExtractorConfig:
    """Create a basic configuration for testing."""
    model_path = tmp_path / "test_model.gguf"
    model_path.touch()  # Create empty file

    return DescriptionLocalExtractorConfig(
        local_model_path=str(model_path),
        max_retries=3,
        temperature=0.0,
        temperature_increment=0.1,
        max_retry_temperature=0.3,
        top_k=40,
        top_k_increment=20,
        max_retry_top_k=100,
        llama_config={"n_ctx": 2048, "verbose": False},
    )


@pytest.fixture
def extractor(
    pipeline_proxy: PipelineProxy,
    basic_config: DescriptionLocalExtractorConfig,
    mock_llama_module: MagicMock,
    mock_llm_utils: Dict[str, MagicMock],
) -> DescriptionLocalExtractor:
    """Create a DescriptionLocalExtractor instance for testing."""
    return DescriptionLocalExtractor(
        pipeline=pipeline_proxy,
        config=basic_config,
        cache_path=None,
        cache_only=False,
        refresh_cache=False,
        cache_empty=False,
    )


@pytest.fixture
def sample_warning() -> SurfWarning:
    """Create a sample warning for testing."""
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


class TestDescriptionLocalExtractorConfig:
    """Test the DescriptionLocalExtractor configuration."""

    def teardown_method(self) -> None:
        """Clean up shared state after each test in this class."""
        cleanup_extractor_state()

    def test_config_valid(self, tmp_path: Path) -> None:
        """Test that a valid configuration can be created."""
        model_path = tmp_path / "test_model.gguf"
        model_path.touch()

        config = DescriptionLocalExtractorConfig(
            local_model_path=str(model_path),
            max_retries=5,
            temperature=0.2,
            temperature_increment=0.15,
            max_retry_temperature=0.5,
            top_k=50,
            top_k_increment=25,
            max_retry_top_k=150,
            llama_config={"n_ctx": 4096},
        )

        assert config.local_model_path == str(model_path)
        assert config.max_retries == 5
        assert config.temperature == 0.2
        assert config.temperature_increment == 0.15
        assert config.max_retry_temperature == 0.5
        assert config.top_k == 50
        assert config.top_k_increment == 25
        assert config.max_retry_top_k == 150
        assert config.llama_config == {"n_ctx": 4096}

    def test_config_defaults(self, tmp_path: Path) -> None:
        """Test that default configuration values are correct."""
        model_path = tmp_path / "test_model.gguf"
        model_path.touch()

        config = DescriptionLocalExtractorConfig(local_model_path=str(model_path))

        assert config.max_retries == 3
        assert config.temperature == 0.0
        assert config.temperature_increment == 0.1
        assert config.max_retry_temperature == 0.3
        assert config.top_k == 40
        assert config.top_k_increment == 20
        assert config.max_retry_top_k == 100
        assert config.llama_config is None

    def test_config_from_yaml(self, tmp_path: Path) -> None:
        """Test that configuration can be loaded from YAML."""
        model_path = tmp_path / "test_model.gguf"
        model_path.touch()

        config_data = {
            "importer": {
                "module": "surf.modules.importers.snyk_opensource_json.SnykOpenSourceJsonImporter",
                "config": {"files": ["test.json"]},
            },
            "fpm": [
                {
                    "module": "surf.modules.fpm.method_ids.extractors.description_local.DescriptionLocalExtractor",
                    "config": {
                        "local_model_path": str(model_path),
                        "max_retries": 2,
                        "temperature": 0.1,
                        "llama_config": {"n_ctx": 1024, "verbose": True},
                    },
                }
            ],
        }

        config_file = create_temp_config(config_data, str(tmp_path))
        config_model = load_config(config_file)

        # Basic validation that config loaded successfully
        assert config_model is not None
        assert config_model.fpm is not None
        assert len(config_model.fpm) == 1


# --- Initialization Tests ---


class TestDescriptionLocalExtractorInit:
    """Test DescriptionLocalExtractor initialization."""

    def teardown_method(self) -> None:
        """Clean up shared state after each test in this class."""
        cleanup_extractor_state()

    def test_init_success(
        self,
        pipeline_proxy: PipelineProxy,
        basic_config: DescriptionLocalExtractorConfig,
        mock_llama_module: MagicMock,
    ) -> None:
        """Test successful initialization."""
        extractor = DescriptionLocalExtractor(
            pipeline=pipeline_proxy,
            config=basic_config,
            cache_path=None,
            cache_only=False,
            refresh_cache=False,
            cache_empty=False,
        )

        assert extractor.config == basic_config
        assert extractor.pipeline == pipeline_proxy
        assert extractor.llm is None
        assert extractor.cache is None
        assert not extractor.cache_only
        assert not extractor.refresh_cache
        assert not extractor.cache_empty

    def test_init_with_cache(
        self,
        pipeline_proxy: PipelineProxy,
        basic_config: DescriptionLocalExtractorConfig,
        tmp_path: Path,
        mock_llama_module: MagicMock,
    ) -> None:
        """Test initialization with cache."""
        cache_path = tmp_path / "test_cache_init.db"

        extractor = DescriptionLocalExtractor(
            pipeline=pipeline_proxy,
            config=basic_config,
            cache_path=str(cache_path),
            cache_only=False,
            refresh_cache=True,
            cache_empty=True,
        )

        assert extractor.cache is not None
        assert not extractor.cache_only
        assert extractor.refresh_cache
        assert extractor.cache_empty

    def test_init_cache_only_without_cache(
        self,
        pipeline_proxy: PipelineProxy,
        basic_config: DescriptionLocalExtractorConfig,
        mock_llama_module: MagicMock,
    ) -> None:
        """Test that cache_only=True without cache raises ConfigError."""
        with pytest.raises(ConfigError, match="Cache must be provided when cache_only is True"):
            DescriptionLocalExtractor(
                pipeline=pipeline_proxy,
                config=basic_config,
                cache_path=None,
                cache_only=True,
                refresh_cache=False,
                cache_empty=False,
            )

    def test_get_proprietary_config(self) -> None:
        """Test that get_proprietary_config returns the correct class."""
        config_class = DescriptionLocalExtractor.get_proprietary_config()
        assert config_class == DescriptionLocalExtractorConfig


# --- LLM Initialization Tests ---


class TestLLMInitialization:
    """Test LLM client initialization."""

    def teardown_method(self) -> None:
        """Clean up shared state after each test in this class."""
        cleanup_extractor_state()

    def test_init_llm_success(
        self,
        extractor: DescriptionLocalExtractor,
        mock_llama_module: MagicMock,
        mock_llama: MagicMock,
    ) -> None:
        """Test successful LLM initialization."""
        extractor._init_llm()

        mock_llama_module.assert_called_once_with(
            model_path=extractor.config.local_model_path,
            n_ctx=2048,
            verbose=False,
        )
        assert extractor.llm == mock_llama

    def test_init_llm_with_no_llama_config(
        self,
        pipeline_proxy: PipelineProxy,
        tmp_path: Path,
        mock_llama_module: MagicMock,
        mock_llama: MagicMock,
    ) -> None:
        """Test LLM initialization without llama_config."""
        model_path = tmp_path / "test_model.gguf"
        model_path.touch()

        config = DescriptionLocalExtractorConfig(
            local_model_path=str(model_path),
            llama_config=None,
        )

        extractor = DescriptionLocalExtractor(
            pipeline=pipeline_proxy,
            config=config,
            cache_path=None,
            cache_only=False,
            refresh_cache=False,
            cache_empty=False,
        )

        extractor._init_llm()

        mock_llama_module.assert_called_once_with(model_path=str(model_path))
        assert extractor.llm == mock_llama


# --- Extraction Tests ---


class TestExtraction:
    """Test the main extraction functionality."""

    def teardown_method(self) -> None:
        """Clean up shared state after each test in this class."""
        cleanup_extractor_state()

    def test_extract_success(
        self,
        extractor: DescriptionLocalExtractor,
        sample_warning: SurfWarning,
        mock_llama: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
    ) -> None:
        """Test successful extraction."""
        # Ensure LLM is initialized
        extractor.llm = mock_llama

        result = extractor.extract(sample_warning)

        assert result == sample_method_ids
        mock_llm_utils["get_warning_info"].assert_called_once_with(sample_warning)
        mock_llm_utils["create_prompt"].assert_called_once_with("test description", "org.example.vuln", "java")
        mock_llama.create_chat_completion.assert_called_once()
        mock_llm_utils["extract_method_ids_from_response"].assert_called_once()

    def test_extract_initializes_llm_on_first_call(
        self,
        pipeline_proxy: PipelineProxy,
        basic_config: DescriptionLocalExtractorConfig,
        sample_warning: SurfWarning,
        mock_llama_module: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
    ) -> None:
        """Test that LLM is initialized on first extraction call."""
        extractor = DescriptionLocalExtractor(
            pipeline=pipeline_proxy,
            config=basic_config,
            cache_path=None,
            cache_only=False,
            refresh_cache=False,
            cache_empty=False,
        )

        assert extractor.llm is None

        result = extractor.extract(sample_warning)

        assert result == sample_method_ids
        mock_llama_module.assert_called_once()
        assert extractor.llm is not None

    def test_extract_with_retries(
        self,
        extractor: DescriptionLocalExtractor,
        sample_warning: SurfWarning,
        mock_llama: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
        mocker: MockerFixture,
    ) -> None:
        """Test extraction with retries when initial attempts fail."""
        # Ensure LLM is initialized
        extractor.llm = mock_llama

        # First two calls return None, third succeeds
        mock_llm_utils["extract_method_ids_from_response"].side_effect = [None, None, sample_method_ids]

        result = extractor.extract(sample_warning)

        assert result == sample_method_ids
        assert mock_llama.create_chat_completion.call_count == 3
        assert mock_llm_utils["extract_method_ids_from_response"].call_count == 3

    def test_extract_all_retries_exhausted(
        self,
        extractor: DescriptionLocalExtractor,
        sample_warning: SurfWarning,
        mock_llama: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
        mocker: MockerFixture,
    ) -> None:
        """Test extraction when all retry attempts are exhausted."""
        # Ensure LLM is initialized
        extractor.llm = mock_llama

        mock_llm_utils["extract_method_ids_from_response"].return_value = None

        result = extractor.extract(sample_warning)

        assert result == []
        assert mock_llama.create_chat_completion.call_count == 3
        assert mock_llm_utils["extract_method_ids_from_response"].call_count == 3

    def test_extract_empty_response_text(
        self,
        extractor: DescriptionLocalExtractor,
        sample_warning: SurfWarning,
        mock_llama: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
        mocker: MockerFixture,
    ) -> None:
        """Test extraction when response has empty content."""
        # Ensure LLM is initialized
        extractor.llm = mock_llama

        empty_response = {"choices": [{"message": {"content": ""}}]}
        mock_llama.create_chat_completion.return_value = empty_response

        result = extractor.extract(sample_warning)

        assert result == []
        mock_llm_utils["extract_method_ids_from_response"].assert_not_called()

    def test_extract_parameter_progression(
        self,
        extractor: DescriptionLocalExtractor,
        sample_warning: SurfWarning,
        mock_llama: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
        mocker: MockerFixture,
    ) -> None:
        """Test that temperature and top_k increase with each retry."""
        # Ensure LLM is initialized
        extractor.llm = mock_llama

        mock_llm_utils["extract_method_ids_from_response"].side_effect = [None, None, sample_method_ids]

        result = extractor.extract(sample_warning)

        assert result == sample_method_ids

        # Verify parameter progression
        calls = mock_llama.create_chat_completion.call_args_list
        assert len(calls) == 3

        # Check temperature progression
        temp_0 = calls[0].kwargs["temperature"]
        temp_1 = calls[1].kwargs["temperature"]
        temp_2 = calls[2].kwargs["temperature"]

        assert temp_0 == 0.0
        assert temp_1 == 0.1
        assert temp_2 == 0.2

        # Check top_k progression
        top_k_0 = calls[0].kwargs["top_k"]
        top_k_1 = calls[1].kwargs["top_k"]
        top_k_2 = calls[2].kwargs["top_k"]

        assert top_k_0 == 40
        assert top_k_1 == 60
        assert top_k_2 == 80

    def test_extract_invalid_response_format(
        self,
        extractor: DescriptionLocalExtractor,
        sample_warning: SurfWarning,
        mock_llama: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
    ) -> None:
        """Test extraction when LLM returns invalid response format."""
        # Ensure LLM is initialized
        extractor.llm = mock_llama

        # Return a string instead of expected dict format
        mock_llama.create_chat_completion.return_value = "invalid response"

        result = extractor.extract(sample_warning)

        assert result == []
        mock_llm_utils["extract_method_ids_from_response"].assert_not_called()


# --- Caching Tests ---


class TestCaching:
    """Test caching functionality."""

    def teardown_method(self) -> None:
        """Clean up shared state after each test in this class."""
        cleanup_extractor_state()

    def test_extract_with_cache_hit(
        self,
        pipeline_proxy: PipelineProxy,
        basic_config: DescriptionLocalExtractorConfig,
        sample_warning: SurfWarning,
        tmp_path: Path,
        mock_llama_module: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
        mocker: MockerFixture,
    ) -> None:
        """Test extraction with cache hit."""
        cache_path = tmp_path / "test_cache_hit.db"

        extractor = DescriptionLocalExtractor(
            pipeline=pipeline_proxy,
            config=basic_config,
            cache_path=str(cache_path),
            cache_only=False,
            refresh_cache=False,
            cache_empty=False,
        )
        assert extractor.cache is not None

        # Pre-populate cache to simulate cache hit
        print("Pre-populating cache for test")
        extractor.cache.set(
            sample_warning.extra["vuln_id_from_tool"], json.dumps(sample_method_ids), "test description"
        )
        print(extractor.cache.get_all())
        result = extractor.extract(sample_warning)

        assert result == sample_method_ids
        # LLM should not be called when cache hits
        mock_llama_module.assert_not_called()

    def test_extract_cache_only_mode(
        self,
        pipeline_proxy: PipelineProxy,
        basic_config: DescriptionLocalExtractorConfig,
        sample_warning: SurfWarning,
        tmp_path: Path,
        mock_llama_module: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
        mocker: MockerFixture,
    ) -> None:
        """Test extraction in cache-only mode."""
        cache_path = tmp_path / "test_cache_only.db"

        extractor = DescriptionLocalExtractor(
            pipeline=pipeline_proxy,
            config=basic_config,
            cache_path=str(cache_path),
            cache_only=True,
            refresh_cache=False,
            cache_empty=False,
        )

        # Cache miss - no data in cache
        result = extractor.extract(sample_warning)

        assert result == []
        # LLM should not be called in cache-only mode
        mock_llama_module.assert_not_called()


# --- Error Handling Tests ---


class TestErrorHandling:
    """Test error handling scenarios."""

    def teardown_method(self) -> None:
        """Clean up shared state after each test in this class."""
        cleanup_extractor_state()

    def test_extract_llm_init_failure(
        self,
        pipeline_proxy: PipelineProxy,
        basic_config: DescriptionLocalExtractorConfig,
        sample_warning: SurfWarning,
        mock_llama_module: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
        mocker: MockerFixture,
    ) -> None:
        """Test extraction when LLM initialization fails."""
        mock_llama_module.return_value = None

        extractor = DescriptionLocalExtractor(
            pipeline=pipeline_proxy,
            config=basic_config,
            cache_path=None,
            cache_only=False,
            refresh_cache=False,
            cache_empty=False,
        )

        mock_llama_module.side_effect = Exception("Failed to load model")

        with pytest.raises(SurfException, match="Failed to initialize the LLM."):
            extractor.extract(sample_warning)

    def test_llama_exception_handling(
        self,
        extractor: DescriptionLocalExtractor,
        sample_warning: SurfWarning,
        mock_llama: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
    ) -> None:
        """Test handling of Llama exceptions."""
        # Ensure LLM is initialized
        extractor.llm = mock_llama

        mock_llama.create_chat_completion.side_effect = Exception("Llama error")

        result = extractor.extract(sample_warning)

        assert result == []

    def test_del_method_with_llm(
        self,
        extractor: DescriptionLocalExtractor,
        mock_llama: MagicMock,
    ) -> None:
        """Test that __del__ properly closes LLM."""
        # Initialize LLM
        extractor.llm = mock_llama

        # Call destructor
        extractor.__del__()

        mock_llama.close.assert_called_once()

    def test_del_method_without_llm(
        self,
        extractor: DescriptionLocalExtractor,
    ) -> None:
        """Test that __del__ works when LLM is None."""
        # Ensure LLM is None
        extractor.llm = None

        # Should not raise an exception
        extractor.__del__()


# --- Integration Tests ---


class TestIntegration:
    """Test integration scenarios."""

    def teardown_method(self) -> None:
        """Clean up shared state after each test in this class."""
        cleanup_extractor_state()

    def test_full_extraction_flow(
        self,
        pipeline_proxy: PipelineProxy,
        tmp_path: Path,
        mock_llama_module: MagicMock,
        mock_llama: MagicMock,
        mock_llm_utils: Dict[str, MagicMock],
    ) -> None:
        """Test the complete extraction flow."""
        model_path = tmp_path / "test_model.gguf"
        model_path.touch()
        cache_path = tmp_path / "test_cache_full.db"

        config = DescriptionLocalExtractorConfig(
            local_model_path=str(model_path),
            max_retries=1,
        )

        extractor = DescriptionLocalExtractor(
            pipeline=pipeline_proxy,
            config=config,
            cache_path=str(cache_path),
            cache_only=False,
            refresh_cache=False,
            cache_empty=True,
        )

        # Manually set the llm to ensure it's initialized
        extractor.llm = mock_llama

        warning = SurfWarning(**warning_args_base)
        result = extractor.extract(warning)

        assert result == sample_method_ids
        assert extractor.llm is not None
        assert extractor.cache is not None


# --- Cleanup Tests ---


class TestCleanup:
    """Test proper cleanup and resource management."""

    def teardown_method(self) -> None:
        """Clean up shared state after each test in this class."""
        cleanup_extractor_state()

    def test_cache_cleanup_on_del(
        self,
        pipeline_proxy: PipelineProxy,
        basic_config: DescriptionLocalExtractorConfig,
        tmp_path: Path,
        mock_llama_module: MagicMock,
        mocker: MockerFixture,
    ) -> None:
        """Test that cache is properly closed on deletion."""
        cache_path = tmp_path / "test_cache_cleanup.db"

        extractor = DescriptionLocalExtractor(
            pipeline=pipeline_proxy,
            config=basic_config,
            cache_path=str(cache_path),
            cache_only=False,
            refresh_cache=False,
            cache_empty=False,
        )

        mock_cache_close = mocker.patch.object(extractor.cache, "close")

        extractor.__del__()

        mock_cache_close.assert_called_once()

    def test_response_format_constant(self) -> None:
        """Test that RESPONSE_FORMAT is properly defined."""
        assert RESPONSE_FORMAT is not None
        assert isinstance(RESPONSE_FORMAT, dict)
        assert RESPONSE_FORMAT["type"] == "json_object"
        assert "schema" in RESPONSE_FORMAT
