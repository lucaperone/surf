import json
import logging
import math
import re
import uuid
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional, cast
from unittest.mock import MagicMock, call

import pytest
from pytest_mock import MockerFixture

from surf.accessors.simple_java import SimpleJavaAccessor
from surf.core.config import ConfigModel, load_config
from surf.core.exceptions import ConfigError, SurfException
from surf.core.pipeline_proxy import FakePipelineProxy, PipelineProxy
from surf.core.report import SurfReport, SurfWarning
from surf.fpm.caches.method_id_cache import MethodIdCache
from surf.fpm.llm.description_extractor import DescriptionExtractorConfig
from surf.fpm.snyk_trace import (
    SnykTraceFpm,
    SnykTraceFpmConfig,
)
from surf.utils.qol import clamp
from surf.utils.typing import Matches, MethodID, empty_filter
from tests.utils import create_temp_config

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
    "org.example.vuln.VulnClass.vulnerableMethod(Ljava/lang/String;)V",
    "org.another.package.SomeClass.method()I",
    "org.example.vuln.AnotherClass.anotherMethod()Z",
]

# --- Fixtures ---


@pytest.fixture
def temp_db_path(tmp_path: Path) -> str:
    """Fixture to create a temporary cache database path."""
    return str(tmp_path / "test_cache.db")


@pytest.fixture
def response_cache(temp_db_path: str) -> Generator[MethodIdCache, None, None]:
    """Fixture to create and close a MethodIdCache instance."""
    cache = MethodIdCache(temp_db_path)
    yield cache
    cache.close()


@pytest.fixture
def mock_pipeline_proxy(mocker: MockerFixture, tmp_path: Path) -> PipelineProxy:
    """Fixture to create a mocked PipelineProxy with a mocked SimpleJavaAccessor."""
    mock_config_data = {
        "importer": {
            "module": "surf.importers.snyk_opensource_json.SnykOpenSourceJsonImporter",
            "config": {"file": "dummy_snyk.json"},
        },
        "accessor": {
            "module": "surf.accessors.simple_java.SimpleJavaAccessor",
            "target_app_path": str(tmp_path / "dummy_app"),
            "config": {
                "test_command": ["echo", "dummy_test"],
                "agent_jar_path": str(tmp_path / "dummy_agent.jar"),
                "filters_file": str(tmp_path / "filters.json"),
                "trace_file": str(tmp_path / "trace.json"),
                "build_system_type": "maven",
                "jvm_arg_property": "argLine",
            },
        },
        "fpm": [
            {
                "module": "surf.fpm.snyk_trace.SnykTraceFpm",
                "config": {
                    "cache_path": str(tmp_path / "fpm_cache.db"),
                    "extractor_config": {
                        "mode": "local",
                        "local_model_path": str(tmp_path / "dummy_model.gguf"),
                    },
                },
            }
        ],
    }
    mock_config_path = create_temp_config(mock_config_data, str(tmp_path))
    mock_config = load_config(mock_config_path)

    proxy = FakePipelineProxy()
    proxy.config = mock_config
    mock_accessor = mocker.MagicMock(spec=SimpleJavaAccessor)
    proxy.accessor = mock_accessor
    mock_accessor.run_with_trace = mocker.MagicMock(return_value=sample_trace_data)

    return proxy


@pytest.fixture
def mock_pipeline_proxy_no_accessor(mocker: MockerFixture) -> PipelineProxy:
    """Fixture for PipelineProxy without an accessor."""
    proxy = FakePipelineProxy()
    proxy.accessor = None
    proxy.config = ConfigModel(
        importer={
            "module": "surf.importers.snyk_opensource_json.SnykOpenSourceJsonImporter",
            "config": {"file": "dummy_snyk.json"},  # type: ignore
        }
    )
    return proxy


@pytest.fixture
def mock_llama(mocker: MockerFixture) -> MagicMock:
    """Fixture to mock the Llama instance."""
    mock = mocker.patch("surf.fpm.llm.description_extractor.Llama", autospec=True)
    mock_instance = mock.return_value
    mock_instance.create_chat_completion = mocker.MagicMock()
    return cast(MagicMock, mock_instance)


# --- Config Tests ---


class TestSnykTraceFpmConfig:
    def test_snyk_trace_fpm_config_local(self, tmp_path: Path, temp_db_path: str) -> None:
        """Tests that the local mode config model can be correctly imported."""
        model_path = str(tmp_path / "model.gguf")
        config_data = {
            "importer": {
                "module": "surf.importers.snyk_opensource_json.SnykOpenSourceJsonImporter",
                "config": {"file": "dummy_snyk.json"},
            },
            "fpm": [
                {
                    "module": "surf.fpm.snyk_trace.SnykTraceFpm",
                    "config": {
                        "cache_path": temp_db_path,
                        "extractor_config": {
                            "mode": "local",
                            "llama_config": {"n_ctx": 4096},
                            "max_retries": 5,
                            "local_model_path": model_path,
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
        assert fpm_config.module == "surf.fpm.snyk_trace.SnykTraceFpm"
        assert fpm_config.config.extractor_config.mode == "local"
        assert fpm_config.config.extractor_config.local_model_path == model_path
        assert fpm_config.config.cache_path == temp_db_path
        assert fpm_config.config.extractor_config.llama_config == {"n_ctx": 4096}
        assert fpm_config.config.extractor_config.max_retries == 5
        assert fpm_config.config.extractor_config.temperature == 0.0
        assert fpm_config.config.refresh_cache is False
        assert fpm_config.config.cache_empty is True

    def test_snyk_trace_fpm_config_remote(self, tmp_path: Path, temp_db_path: str) -> None:
        """Tests that the remote mode config model can be correctly imported."""
        config_data = {
            "importer": {
                "module": "surf.importers.snyk_opensource_json.SnykOpenSourceJsonImporter",
                "config": {"file": "dummy_snyk.json"},
            },
            "fpm": [
                {
                    "module": "surf.fpm.snyk_trace.SnykTraceFpm",
                    "config": {
                        "cache_path": temp_db_path,
                        "refresh_cache": True,
                        "cache_empty": False,
                        "extractor_config": {
                            "mode": "remote",
                            "remote_model_token": "dummy_token",
                        },
                    },
                }
            ],
        }
        config_file = create_temp_config(config_data, str(tmp_path))
        config = load_config(config_file)

        assert config.fpm is not None
        fpm_config = config.fpm[0]
        assert isinstance(fpm_config.config, SnykTraceFpmConfig)
        assert fpm_config.config.extractor_config.mode == "remote"
        assert fpm_config.config.extractor_config.remote_model_token == "dummy_token"
        assert fpm_config.config.extractor_config.local_model_path is None
        assert fpm_config.config.cache_path == temp_db_path
        assert fpm_config.config.refresh_cache is True
        assert fpm_config.config.cache_empty is False

    def test_snyk_trace_fpm_config_cache_only(self, tmp_path: Path, temp_db_path: str) -> None:
        """Tests that the cache-only mode config model can be correctly imported."""
        config_data = {
            "importer": {
                "module": "surf.importers.snyk_opensource_json.SnykOpenSourceJsonImporter",
                "config": {"file": "dummy_snyk.json"},
            },
            "fpm": [
                {
                    "module": "surf.fpm.snyk_trace.SnykTraceFpm",
                    "config": {
                        "cache_path": temp_db_path,
                        "extractor_config": {
                            "mode": "cache-only",
                        },
                    },
                }
            ],
        }
        config_file = create_temp_config(config_data, str(tmp_path))
        config = load_config(config_file)

        assert config.fpm is not None
        fpm_config = config.fpm[0]
        assert isinstance(fpm_config.config, SnykTraceFpmConfig)
        assert fpm_config.config.extractor_config.mode == "cache-only"
        assert fpm_config.config.extractor_config.local_model_path is None
        assert fpm_config.config.extractor_config.remote_model_token is None

    def test_missing_required_fields(self, tmp_path: Path) -> None:
        """Tests config validation for missing required fields."""
        config_data_no_cache = {
            "importer": {
                "module": "surf.importers.snyk_opensource_json.SnykOpenSourceJsonImporter",
                "config": {"file": "dummy_snyk.json"},
            },
            "fpm": [
                {"module": "surf.fpm.snyk_trace.SnykTraceFpm", "config": {"extractor_config": {"mode": "cache-only"}}}
            ],
        }
        config_file_no_cache = create_temp_config(config_data_no_cache, str(tmp_path))
        with pytest.raises(ConfigError, match=r"cache_path\s+Field required"):
            load_config(config_file_no_cache)

        config_data_no_local = {
            "importer": {
                "module": "surf.importers.snyk_opensource_json.SnykOpenSourceJsonImporter",
                "config": {"file": "dummy_snyk.json"},
            },
            "fpm": [
                {
                    "module": "surf.fpm.snyk_trace.SnykTraceFpm",
                    "config": {"extractor_config": {"mode": "local"}, "cache_path": "dummy"},
                }
            ],
        }
        config_file_no_local = create_temp_config(config_data_no_local, str(tmp_path))
        try:
            load_config(config_file_no_local)
        except ConfigError as e:
            pytest.fail(f"Config loading unexpectedly failed for missing local_model_path: {e}")

        config_data_no_remote = {
            "importer": {
                "module": "surf.importers.snyk_opensource_json.SnykOpenSourceJsonImporter",
                "config": {"file": "dummy_snyk.json"},
            },
            "fpm": [
                {
                    "module": "surf.fpm.snyk_trace.SnykTraceFpm",
                    "config": {"extractor_config": {"mode": "remote"}, "cache_path": "dummy"},
                }
            ],
        }
        config_file_no_remote = create_temp_config(config_data_no_remote, str(tmp_path))
        try:
            load_config(config_file_no_remote)
        except ConfigError as e:
            pytest.fail(f"Config loading unexpectedly failed for missing remote_model_token: {e}")


# --- Cache Tests ---


class TestMethodIdCache:
    def test_cache_init(self, temp_db_path: str) -> None:
        """Test cache initialization creates the table."""
        cache = MethodIdCache(temp_db_path)
        assert Path(temp_db_path).is_file()
        cursor = cache.conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='responses';")
        assert cursor.fetchone() is not None
        cache.close()

    def test_cache_set_get(self, response_cache: MethodIdCache) -> None:
        """Test setting and getting a valid JSON response."""
        test_id = "vuln1"
        test_data: List[MethodID] = [{"module_name": "a.b", "class_name": "C", "method_name": "m"}]
        test_json = json.dumps(test_data)
        response_cache.set(test_id, test_json)

        retrieved_data = response_cache.get(test_id)
        assert retrieved_data == test_data

    def test_cache_get_nonexistent(self, response_cache: MethodIdCache) -> None:
        """Test getting a non-existent ID."""
        assert response_cache.get("nonexistent_id") is None

    def test_cache_set_get_empty_answer(self, response_cache: MethodIdCache) -> None:
        """Test setting and getting the invalid answer marker."""
        test_id = "vuln_invalid"
        response_cache.set(test_id, "[]")

        retrieved_data = response_cache.get(test_id)
        assert retrieved_data == []

    def test_cache_overwrite(self, response_cache: MethodIdCache) -> None:
        """Test overwriting an existing cache entry."""
        test_id = "vuln_overwrite"
        initial_data: List[MethodID] = [{"module_name": "old", "class_name": "Old", "method_name": "old"}]
        new_data: List[MethodID] = [{"module_name": "new", "class_name": "New", "method_name": "new"}]
        response_cache.set(test_id, json.dumps(initial_data))
        response_cache.set(test_id, json.dumps(new_data))

        retrieved_data = response_cache.get(test_id)
        assert retrieved_data == new_data


# --- FPM Module Tests ---


class TestSnykTraceFpm:

    @pytest.fixture
    def snyk_fpm(self, mock_pipeline_proxy: PipelineProxy, temp_db_path: str, mock_llama: MagicMock) -> SnykTraceFpm:
        """Fixture to create an SnykTraceFpm instance for testing."""
        assert mock_pipeline_proxy.config.fpm is not None
        fpm_config_dict = mock_pipeline_proxy.config.fpm[0].config.model_dump()
        fpm_config_dict["cache_path"] = temp_db_path
        fpm_config_dict["extractor_config"]["local_model_path"] = "dummy_model.gguf"
        fpm_config_obj = SnykTraceFpmConfig(**fpm_config_dict)

        fpm = SnykTraceFpm(
            pipeline=mock_pipeline_proxy,
            config=fpm_config_obj,
            name="test_snyk_trace",
            weight=1.0,
        )
        fpm.extractor.llm = mock_llama
        return fpm

    def test_init_no_accessor(self, tmp_path: Path) -> None:
        proxy = FakePipelineProxy()
        config = SnykTraceFpmConfig(cache_path=str(tmp_path / "cache.db"))
        with pytest.raises(ConfigError, match="'NoneType' does not support trace running."):
            SnykTraceFpm(pipeline=proxy, config=config, name="test", weight=1.0)

    def test_init_wrong_accessor_type(self, tmp_path: Path, mocker: MockerFixture) -> None:
        proxy = FakePipelineProxy()
        proxy.accessor = mocker.MagicMock(spec=object)
        config = SnykTraceFpmConfig(cache_path=str(tmp_path / "cache.db"))
        with pytest.raises(ConfigError, match="does not support trace running."):
            SnykTraceFpm(pipeline=proxy, config=config, name="test", weight=1.0)

    def test_init_llm_local_mode_missing_path(self, mock_pipeline_proxy: PipelineProxy, temp_db_path: str) -> None:
        assert mock_pipeline_proxy.config.fpm is not None
        fpm_config_dict = mock_pipeline_proxy.config.fpm[0].config.model_dump()
        fpm_config_dict["cache_path"] = temp_db_path
        fpm_config_dict["extractor_config"]["mode"] = "local"
        fpm_config_dict["extractor_config"]["local_model_path"] = None
        fpm_config_obj = SnykTraceFpmConfig(**fpm_config_dict)
        fpm = SnykTraceFpm(pipeline=mock_pipeline_proxy, config=fpm_config_obj, name="test", weight=1.0)
        with pytest.raises(ConfigError, match="Local model path is required for local mode."):
            fpm.extractor._init_llm()

    def test_init_llm_remote_mode_missing_token(self, mock_pipeline_proxy: PipelineProxy, temp_db_path: str) -> None:
        assert mock_pipeline_proxy.config.fpm is not None
        fpm_config_dict = mock_pipeline_proxy.config.fpm[0].config.model_dump()
        fpm_config_dict["cache_path"] = temp_db_path
        fpm_config_dict["extractor_config"]["mode"] = "remote"
        fpm_config_dict["extractor_config"]["remote_model_token"] = None
        fpm_config_obj = SnykTraceFpmConfig(**fpm_config_dict)
        fpm = SnykTraceFpm(pipeline=mock_pipeline_proxy, config=fpm_config_obj, name="test", weight=1.0)
        with pytest.raises(ConfigError, match="Remote model token is required for remote mode."):
            fpm.extractor._init_llm()

    def test_init_llm_local_mode_instantiation(
        self, mock_pipeline_proxy: PipelineProxy, temp_db_path: str, mocker: MockerFixture
    ) -> None:
        """Test that Llama is instantiated correctly in local mode."""
        assert mock_pipeline_proxy.config.fpm is not None
        fpm_config_dict = mock_pipeline_proxy.config.fpm[0].config.model_dump()
        fpm_config_dict["cache_path"] = temp_db_path
        fpm_config_dict["extractor_config"]["mode"] = "local"
        dummy_model_path = "path/to/dummy_model.gguf"
        fpm_config_dict["extractor_config"]["local_model_path"] = dummy_model_path
        dummy_llama_config = {"n_ctx": 2048, "verbose": False, "n_gpu_layers": 10}
        fpm_config_dict["extractor_config"]["llama_config"] = dummy_llama_config
        fpm_config_obj = SnykTraceFpmConfig(**fpm_config_dict)

        fpm = SnykTraceFpm(
            pipeline=mock_pipeline_proxy,
            config=fpm_config_obj,
            name="test_init_local",
            weight=1.0,
        )

        mock_llama_class = mocker.patch("surf.fpm.llm.description_extractor.Llama", autospec=True)

        fpm.extractor._init_llm()

        assert fpm.extractor.llm is not None
        mock_llama_class.assert_called_once()

        expected_call_args = call(model_path=dummy_model_path, n_ctx=2048, verbose=False, n_gpu_layers=10)
        mock_llama_class.assert_has_calls([expected_call_args])

        assert fpm.extractor.llm == mock_llama_class.return_value

    def test_init_llm_cache_only_mode(self, snyk_fpm: SnykTraceFpm, mock_llama: MagicMock) -> None:
        """Test _init_llm does nothing and doesn't raise error in cache-only mode."""
        original_mode = snyk_fpm.config.extractor_config.mode
        object.__setattr__(snyk_fpm.config.extractor_config, "mode", "cache-only")
        snyk_fpm.extractor.llm = None

        try:
            snyk_fpm.extractor._init_llm()
        except ConfigError as e:
            pytest.fail(f"_init_llm raised ConfigError unexpectedly in cache-only mode: {e}")

        assert snyk_fpm.extractor.llm is None
        mock_llama.assert_not_called()

        object.__setattr__(snyk_fpm.config.extractor_config, "mode", original_mode)

    def test_extract_method_ids_initializes_llm(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        """Test that _init_llm is called by _extract_method_ids if llm is None."""
        snyk_fpm.extractor.llm = None

        mock_init_llm = mocker.patch.object(snyk_fpm.extractor, "_init_llm", autospec=True)

        mock_llama_instance = mocker.MagicMock()
        mock_llama_instance.create_chat_completion.return_value = {
            "choices": [{"message": {"content": "```json\n[]\n```"}}]
        }

        def side_effect_for_init(*args: Any, **kwargs: Any) -> None:
            snyk_fpm.extractor.llm = mock_llama_instance

        mock_init_llm.side_effect = side_effect_for_init

        original_refresh_cache = snyk_fpm.config.refresh_cache
        object.__setattr__(snyk_fpm.config, "refresh_cache", True)
        try:
            snyk_fpm.extractor.extract_method_ids("test_id_init", "test description init")
        finally:
            object.__setattr__(snyk_fpm.config, "refresh_cache", original_refresh_cache)

        mock_init_llm.assert_called_once()

    def test_extract_method_ids_initializes_llm_error(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        """Test that predict raises SurfException if self.llm is None."""
        snyk_fpm.extractor.llm = None

        mocker.patch.object(snyk_fpm.extractor, "_init_llm")

        with pytest.raises(SurfException, match="Failed to initialize the LLM."):
            snyk_fpm.extractor.extract_method_ids("vuln", "Some description")

        cast(MagicMock, snyk_fpm.extractor._init_llm).assert_called_once()

    def test_extract_method_ids_cache_hit(self, snyk_fpm: SnykTraceFpm, response_cache: MethodIdCache) -> None:
        test_id = "cached_vuln"
        cached_data: List[MethodID] = [
            {"module_name": "cached.module", "class_name": "CachedClass", "method_name": "cachedMethod"}
        ]
        response_cache.set(test_id, json.dumps(cached_data))
        result = snyk_fpm.extractor.extract_method_ids(test_id, "Some description")
        assert result == cached_data
        assert snyk_fpm.extractor.llm is not None
        cast(MagicMock, snyk_fpm.extractor.llm.create_chat_completion).assert_not_called()

    def test_extract_method_ids_cache_hit_empty(self, snyk_fpm: SnykTraceFpm, response_cache: MethodIdCache) -> None:
        test_id = "cached_empty_vuln"
        response_cache.set(test_id, "[]")
        result = snyk_fpm.extractor.extract_method_ids(test_id, "Some description")
        assert result == []
        assert snyk_fpm.extractor.llm is not None
        cast(MagicMock, snyk_fpm.extractor.llm.create_chat_completion).assert_not_called()

    def test_extract_method_ids_cache_miss_llm_success(
        self, snyk_fpm: SnykTraceFpm, response_cache: MethodIdCache, mock_llama: MagicMock
    ) -> None:
        test_id = "new_vuln"
        description = "Uses `new.package.NewClass.newMethod`"
        expected_data: List[MethodID] = [
            {"module_name": "new.package", "class_name": "NewClass", "method_name": "newMethod"}
        ]
        llm_response = {"choices": [{"message": {"content": f"```json\n{json.dumps(expected_data)}\n```"}}]}
        mock_llama.create_chat_completion.return_value = llm_response
        result = snyk_fpm.extractor.extract_method_ids(test_id, description, package="new.package", language="java")
        assert result == expected_data
        mock_llama.create_chat_completion.assert_called_once()
        cached_result = response_cache.get(test_id)
        assert cached_result == expected_data

    def test_extract_method_ids_classname_inference(
        self, snyk_fpm: SnykTraceFpm, response_cache: MethodIdCache, mock_llama: MagicMock
    ) -> None:
        test_id = "new_vuln"
        description = "Uses `new.package.NewClass.newMethod`"
        llm_data: List[MethodID] = [
            {"module_name": "new.package.NewClass", "class_name": None, "method_name": "newMethod"}
        ]
        expected_data: List[MethodID] = [
            {"module_name": "new.package", "class_name": "NewClass", "method_name": "newMethod"}
        ]
        llm_response = {"choices": [{"message": {"content": f"```json\n{json.dumps(llm_data)}\n```"}}]}
        mock_llama.create_chat_completion.return_value = llm_response
        result = snyk_fpm.extractor.extract_method_ids(test_id, description, package="new.package", language="java")
        assert result == expected_data
        mock_llama.create_chat_completion.assert_called_once()

    def test_extract_method_ids_llm_fails_all_retries(
        self, snyk_fpm: SnykTraceFpm, response_cache: MethodIdCache, mock_llama: MagicMock
    ) -> None:
        test_id = "failing_vuln"
        description = "Failing description"
        mock_llama.create_chat_completion.return_value = {"choices": [{"message": {"content": "invalid response"}}]}
        object.__setattr__(snyk_fpm.config, "cache_empty", True)
        result = snyk_fpm.extractor.extract_method_ids(test_id, description)
        assert result == []
        assert mock_llama.create_chat_completion.call_count == snyk_fpm.config.extractor_config.max_retries
        cached_result = response_cache.get(test_id)
        assert cached_result == []
        object.__setattr__(snyk_fpm.config, "cache_empty", SnykTraceFpmConfig.model_fields["cache_empty"].default)

    def test_extract_method_ids_llm_json_decode_error(
        self, snyk_fpm: SnykTraceFpm, response_cache: MethodIdCache, mock_llama: MagicMock
    ) -> None:
        test_id = "json_error_vuln"
        description = "JSON error description"
        mock_llama.create_chat_completion.return_value = {
            "choices": [{"message": {"content": '```json\n[{"key": invalid json}]\n```'}}]
        }
        object.__setattr__(snyk_fpm.config, "cache_empty", True)
        result = snyk_fpm.extractor.extract_method_ids(test_id, description)
        assert result == []
        assert mock_llama.create_chat_completion.call_count == snyk_fpm.config.extractor_config.max_retries
        cached_result = response_cache.get(test_id)
        assert cached_result == []
        object.__setattr__(snyk_fpm.config, "cache_empty", SnykTraceFpmConfig.model_fields["cache_empty"].default)

    def test_extract_method_ids_cache_only_mode(
        self, snyk_fpm: SnykTraceFpm, response_cache: MethodIdCache, mock_llama: MagicMock
    ) -> None:
        object.__setattr__(snyk_fpm.config.extractor_config, "mode", "cache-only")
        test_id = "cache_only_miss"
        result = snyk_fpm.extractor.extract_method_ids(test_id, "Description")
        assert result == []
        assert snyk_fpm.extractor.llm is not None
        cast(MagicMock, snyk_fpm.extractor.llm.create_chat_completion).assert_not_called()
        object.__setattr__(
            snyk_fpm.config.extractor_config, "mode", DescriptionExtractorConfig.model_fields["mode"].default
        )

    def test_extract_method_ids_llm_non_dict_response(
        self, snyk_fpm: SnykTraceFpm, response_cache: MethodIdCache, mock_llama: MagicMock
    ) -> None:
        """Test handling of LLM response that is not a dictionary."""
        test_id = "non_dict_response_vuln"
        description = "Non-dict response description"

        mock_llama.create_chat_completion.return_value = "This is not a dictionary"

        object.__setattr__(snyk_fpm.config, "cache_empty", True)
        result = snyk_fpm.extractor.extract_method_ids(test_id, description)

        assert result == []
        assert mock_llama.create_chat_completion.call_count == snyk_fpm.config.extractor_config.max_retries
        assert response_cache.get(test_id) == []

        object.__setattr__(snyk_fpm.config, "cache_empty", SnykTraceFpmConfig.model_fields["cache_empty"].default)

    def test_extract_method_ids_llm_empty_answers(
        self, snyk_fpm: SnykTraceFpm, response_cache: MethodIdCache, mock_llama: MagicMock
    ) -> None:
        """
        Test that _extract_method_ids handles empty string or '[]' string responses
        from the LLM, triggering the 'continue' for the target check.
        """
        test_id = "empty_answer_vuln"
        description = "Empty answer description"

        original_max_retries = snyk_fpm.config.extractor_config.max_retries
        object.__setattr__(snyk_fpm.config, "max_retries", 4)

        llm_responses = [
            {"choices": [{"message": {"content": ""}}]},
            {"choices": [{"message": {"content": "[]"}}]},
            {"choices": [{"message": {"content": "invalid"}}]},
            {"choices": [{"message": {"content": ""}}]},
        ]
        mock_llama.create_chat_completion.side_effect = llm_responses

        object.__setattr__(snyk_fpm.config, "cache_empty", True)

        result = snyk_fpm.extractor.extract_method_ids(test_id, description)

        assert result == []
        assert mock_llama.create_chat_completion.call_count == snyk_fpm.config.extractor_config.max_retries
        assert response_cache.get(test_id) == []

        object.__setattr__(snyk_fpm.config, "max_retries", original_max_retries)
        object.__setattr__(snyk_fpm.config, "cache_empty", SnykTraceFpmConfig.model_fields["cache_empty"].default)

    def test_extract_method_ids_llm_malformed_response(
        self, snyk_fpm: SnykTraceFpm, response_cache: MethodIdCache, mock_llama: MagicMock
    ) -> None:
        """Test handling of LLM response missing expected keys."""
        test_id = "malformed_response_vuln"
        description = "Malformed response description"
        malformed_responses = [
            {"choices": [{"message": {}}]},
            {"choices": [{}]},
            {},
            {"choices": [{"message": {"content": "not json"}}]},
        ]

        mock_llama.create_chat_completion.side_effect = malformed_responses * (
            snyk_fpm.config.extractor_config.max_retries // len(malformed_responses) + 1
        )

        object.__setattr__(snyk_fpm.config, "cache_empty", True)
        result = snyk_fpm.extractor.extract_method_ids(test_id, description)

        assert result == []
        assert mock_llama.create_chat_completion.call_count == snyk_fpm.config.extractor_config.max_retries
        assert response_cache.get(test_id) == []
        object.__setattr__(snyk_fpm.config, "cache_empty", SnykTraceFpmConfig.model_fields["cache_empty"].default)

    def test_extract_method_ids_llm_useless(
        self, snyk_fpm: SnykTraceFpm, response_cache: MethodIdCache, mock_llama: MagicMock
    ) -> None:
        """Test handling of LLM useless response."""
        test_id = "useless_vuln"
        description = "Package 'test.package' is vulnerable."
        expected_data: List[MethodID] = [{"module_name": "test.package", "class_name": None, "method_name": None}]
        llm_response = {"choices": [{"message": {"content": f"```json\n{json.dumps(expected_data)}\n```"}}]}
        mock_llama.create_chat_completion.return_value = llm_response
        result = snyk_fpm.extractor.extract_method_ids(test_id, description, package="test.package", language="java")
        assert result == []
        mock_llama.create_chat_completion.assert_called()

    def test_extract_method_ids_llm_invalid_structure(
        self, snyk_fpm: SnykTraceFpm, response_cache: MethodIdCache, mock_llama: MagicMock
    ) -> None:
        """
        Test the else branch in _extract_method_ids when LLM returns JSON
        that is valid but does not match the expected List[MethodID] structure.
        """
        test_id = "invalid_structure_vuln"
        description = "Invalid structure description"

        invalid_structures = [
            [{"module_name": "a", "class_name": "B", "WRONG_KEY": "c"}],
            [{"module_name": "a", "class_name": "B"}],
            [{"module_name": "a", "class_name": "B", "method_name": 123}],
            ["not a dict"],
            {"not": "a list"},
        ]

        results = []
        for invalid_structure in invalid_structures:
            mock_llama.create_chat_completion.reset_mock()

            llm_response_content = f"```json\n{json.dumps(invalid_structure)}\n```"

            if not isinstance(invalid_structure, list):
                llm_response_content = '```json\n[{"module_name": "a", "class_name": "B", "method_name": 123}]\n```'

            llm_response = {"choices": [{"message": {"content": llm_response_content}}]}
            mock_llama.create_chat_completion.return_value = llm_response

            original_cache_empty = snyk_fpm.config.cache_empty
            object.__setattr__(snyk_fpm.config, "cache_empty", True)

            result = snyk_fpm.extractor.extract_method_ids(test_id + str(invalid_structure), description)

            assert result == [], f"Failed for structure: {invalid_structure}"
            assert (
                mock_llama.create_chat_completion.call_count == snyk_fpm.config.extractor_config.max_retries
            ), f"Failed for structure: {invalid_structure}"
            cached_result = response_cache.get(test_id + str(invalid_structure))
            assert cached_result == [], f"Failed for structure: {invalid_structure}"

            object.__setattr__(snyk_fpm.config, "cache_empty", original_cache_empty)
            results.append(result == [])

        assert all(results)

    def test_compute_method_ids_snyk_functions(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        """Test _compute_method_ids when warning has a Snyk functions field."""
        warning_args = warning_args_base.copy()
        warning_args["extra"] = {
            "functions": [
                {"functionId": {"filePath": "test.java", "className": "TestClass", "functionName": "testFunction"}}
            ]
        }
        warning = SurfWarning(**warning_args, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])
        mock_extract = mocker.patch.object(snyk_fpm.extractor, "extract_method_ids")

        snyk_fpm._compute_method_ids()

        assert snyk_fpm.method_ids is not None
        assert snyk_fpm.method_ids[warning.unique_id] == [
            {
                "module_name": "test.java",
                "class_name": "TestClass",
                "method_name": "testFunction",
            }
        ]
        mock_extract.assert_not_called()

    def test_compute_method_ids_snyk_functions_new(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        """Test _compute_method_ids when warning has a Snyk functions field."""
        warning_args = warning_args_base.copy()
        warning_args["extra"] = {
            "functions_new": [{"functionId": {"className": "test.java.TestClass", "functionName": "testFunction"}}]
        }
        warning = SurfWarning(**warning_args, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])
        mock_extract = mocker.patch.object(snyk_fpm.extractor, "extract_method_ids")

        snyk_fpm._compute_method_ids()

        assert snyk_fpm.method_ids is not None
        assert snyk_fpm.method_ids[warning.unique_id] == [
            {
                "module_name": "test.java",
                "class_name": "TestClass",
                "method_name": "testFunction",
            }
        ]
        mock_extract.assert_not_called()

    def test_compute_method_ids_snyk_functions_keyerror(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        """Test _compute_method_ids when warning has a Snyk functions field."""
        warning_args = warning_args_base.copy()
        warning_args["extra"] = {
            "functions_new": [{"function_id": {"className": "test.java.TestClass", "functionName": "testFunction"}}]
        }
        warning = SurfWarning(**warning_args, unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])
        mock_extract = mocker.patch.object(snyk_fpm.extractor, "extract_method_ids")

        snyk_fpm._compute_method_ids()

        mock_extract.assert_called_once()

    def test_compute_method_ids_empty_description(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        """Test _compute_method_ids when warning description is empty."""
        warning_args = warning_args_base.copy()
        warning_args.pop("description", None)
        warning_empty_desc = SurfWarning(**warning_args, description="", unique_id=uuid.uuid4())
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning_empty_desc])
        mock_extract = mocker.patch.object(snyk_fpm.extractor, "extract_method_ids")

        snyk_fpm._compute_method_ids()

        assert snyk_fpm.method_ids is not None
        assert snyk_fpm.method_ids[warning_empty_desc.unique_id] == []
        mock_extract.assert_not_called()

    def test_compute_method_ids_error(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        """Test that predict raises SurfException if self.trace is None."""
        snyk_fpm.method_ids = None

        mocker.patch.object(snyk_fpm, "_compute_method_ids")

        with pytest.raises(SurfException, match="Failed to compute method IDs."):
            snyk_fpm._compute_filters()

        cast(MagicMock, snyk_fpm._compute_method_ids).assert_called_once()

    def test_compute_filters_basic(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        """Test basic filter computation with valid method IDs."""
        extra_dict_base = cast(Dict[str, Any], warning_args_base["extra"])
        extra_warning2 = extra_dict_base.copy()
        extra_warning2["packageName"] = "org.another.package"
        extra_warning2["vuln_id_from_tool"] = "SNYK-JAVA-ORGANOTHER-67890"

        warning1 = SurfWarning(**warning_args_base, unique_id=uuid.uuid4())
        warning2 = SurfWarning(
            title=warning_args_base["title"],
            file_path=warning_args_base["file_path"],
            line_number=warning_args_base["line_number"],
            description="Uses `org.another.package.SomeClass`",
            scanner=warning_args_base["scanner"],
            unique_id=uuid.uuid4(),
            extra=extra_warning2,
        )
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning1, warning2])

        method_ids_w1: List[MethodID] = [
            {"module_name": "org.example.vuln", "class_name": "VulnClass", "method_name": "vulnerableMethod"}
        ]
        method_ids_w2: List[MethodID] = [
            {"module_name": "org.different.module", "class_name": "SomeClass", "method_name": None}
        ]

        def mock_extract(
            id: str, description: str, package: Optional[str] = None, language: Optional[str] = None
        ) -> List[MethodID]:
            if warning1.extra and id == warning1.extra.get("vuln_id_from_tool"):
                return method_ids_w1
            elif warning2.extra and id != warning1.extra.get("vuln_id_from_tool"):
                return method_ids_w2
            return []

        mocker.patch.object(snyk_fpm.extractor, "extract_method_ids", side_effect=mock_extract)

        snyk_fpm._compute_method_ids()
        snyk_fpm._compute_filters()

        assert snyk_fpm.filters is not None
        filters_w1 = snyk_fpm.filters[warning1.unique_id]
        assert len(filters_w1) == 1
        filter1 = filters_w1[0]
        assert filter1["package_pattern"] is not None
        assert isinstance(filter1["package_pattern"], re.Pattern)
        assert filter1["package_pattern"].pattern == re.escape("org.example.vuln.") + ".*"
        assert filter1["module_pattern"] is None
        assert filter1["class_pattern"] is not None
        assert isinstance(filter1["class_pattern"], re.Pattern)
        assert filter1["class_pattern"].pattern == re.escape("org.example.vuln.") + ".*" + re.escape("VulnClass") + ".*"
        assert filter1["method_pattern"] is not None
        assert isinstance(filter1["method_pattern"], re.Pattern)
        assert (
            filter1["method_pattern"].pattern
            == re.escape("org.example.vuln.")
            + ".*"
            + re.escape("VulnClass")
            + ".*"
            + re.escape("vulnerableMethod")
            + ".*"
        )

        filters_w2 = snyk_fpm.filters[warning2.unique_id]
        assert len(filters_w2) == 1
        filter2 = filters_w2[0]
        assert filter2["package_pattern"] is not None
        assert filter2["package_pattern"].pattern == re.escape("org.another.package.") + ".*"
        assert filter2["module_pattern"] is not None
        assert filter2["module_pattern"].pattern == re.escape("org.different.module.") + ".*"
        assert filter2["class_pattern"] is not None
        assert isinstance(filter2["class_pattern"], re.Pattern)
        assert (
            filter2["class_pattern"].pattern
            == "(org\\.different\\.module|org\\.another\\.package)\\..*" + re.escape("SomeClass") + ".*"
        )
        assert filter2["method_pattern"] is None

        expected_trace_filters = {
            re.escape("org.example.vuln.") + ".*",
            "(org\\.different\\.module|org\\.another\\.package)\\..*",
        }
        assert snyk_fpm.trace_filters.issuperset(expected_trace_filters)

    def test_compute_filters_no_method_ids(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        warning = SurfWarning(**warning_args_base)
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])
        mocker.patch.object(snyk_fpm.extractor, "extract_method_ids", return_value=None)
        snyk_fpm._compute_method_ids()
        snyk_fpm._compute_filters()
        assert snyk_fpm.filters is not None
        filters_w = snyk_fpm.filters[warning.unique_id]
        assert len(filters_w) == 1
        filter_w = filters_w[0]
        assert filter_w["package_pattern"] is not None
        assert isinstance(filter_w["package_pattern"], re.Pattern)
        assert filter_w["package_pattern"].pattern == re.escape("org.example.vuln.") + ".*"
        assert filter_w["module_pattern"] is None
        assert filter_w["class_pattern"] is None
        assert filter_w["method_pattern"] is None
        assert snyk_fpm.trace_filters == {re.escape("org.example.vuln.") + ".*"}

    def test_compute_filters_empty_answer(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        warning = SurfWarning(**warning_args_base)
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])
        mocker.patch.object(snyk_fpm.extractor, "extract_method_ids", return_value=[])
        snyk_fpm._compute_method_ids()
        snyk_fpm._compute_filters()
        assert snyk_fpm.filters is not None
        filters_w = snyk_fpm.filters[warning.unique_id]
        assert len(filters_w) == 1
        filter_w = filters_w[0]
        assert filter_w["package_pattern"] is not None
        assert isinstance(filter_w["package_pattern"], re.Pattern)
        assert filter_w["package_pattern"].pattern == re.escape("org.example.vuln.") + ".*"
        assert filter_w["module_pattern"] is None
        assert filter_w["class_pattern"] is None
        assert filter_w["method_pattern"] is None
        assert snyk_fpm.trace_filters == {re.escape("org.example.vuln.") + ".*"}

    def test_compute_filters_pattern_logic(
        self, mock_pipeline_proxy: PipelineProxy, temp_db_path: str, mocker: MockerFixture
    ) -> None:
        """
        Tests the different logic branches for generating the base pattern
        in _compute_filters based on module/package relationship and the
        narrow_down_module_search config flag.
        """
        warning_args = warning_args_base.copy()
        warning_args.pop("extra")
        warning_submodule = SurfWarning(
            **warning_args,
            unique_id=uuid.uuid4(),
            extra={
                "vuln_id_from_tool": "SUBMODULE_TEST",
                "language": "java",
                "packageName": "org.example",
            },
        )
        method_id_submodule: List[MethodID] = [
            {"module_name": "org.example.sub", "class_name": "SubClass", "method_name": "subMethod"}
        ]

        warning_diff_module = SurfWarning(
            **warning_args,
            unique_id=uuid.uuid4(),
            extra={
                "vuln_id_from_tool": "DIFFMODULE_TEST",
                "language": "java",
                "packageName": "org.example",
            },
        )
        method_id_diff_module: List[MethodID] = [
            {"module_name": "com.another.module", "class_name": "AnotherClass", "method_name": "anotherMethod"}
        ]

        def mock_extract(id: str, **kwargs: Any) -> Optional[List[MethodID]]:
            if id == "SUBMODULE_TEST":
                return method_id_submodule
            elif id == "DIFFMODULE_TEST":
                return method_id_diff_module
            return None

        mocker.patch(
            "surf.fpm.llm.description_extractor.DescriptionExtractor.extract_method_ids", side_effect=mock_extract
        )

        assert mock_pipeline_proxy.config.fpm is not None
        fpm_config_dict_false = mock_pipeline_proxy.config.fpm[0].config.model_dump()
        fpm_config_dict_false["cache_path"] = temp_db_path + "_false"
        fpm_config_dict_false["extractor_config"]["local_model_path"] = "dummy_model.gguf"
        fpm_config_dict_false["narrow_down_module_search"] = False
        config_false = SnykTraceFpmConfig(**fpm_config_dict_false)

        fpm_false = SnykTraceFpm(
            pipeline=mock_pipeline_proxy,
            config=config_false,
            name="test_narrow_false",
            weight=1.0,
        )
        assert isinstance(fpm_false.pipeline, FakePipelineProxy)
        fpm_false.pipeline.report = SurfReport(
            title="Test Report False", warnings=[warning_submodule, warning_diff_module]
        )

        fpm_false._compute_method_ids()
        fpm_false._compute_filters()

        expected_trace_filters_false = {
            f"({re.escape('com.another.module')}|{re.escape('org.example')}){re.escape('.')}.*",
        }
        assert fpm_false.trace_filters == expected_trace_filters_false

        fpm_config_dict_true = mock_pipeline_proxy.config.fpm[0].config.model_dump()
        fpm_config_dict_true["cache_path"] = temp_db_path + "_true"
        fpm_config_dict_true["extractor_config"]["local_model_path"] = "dummy_model.gguf"
        fpm_config_dict_true["narrow_down_module_search"] = True
        config_true = SnykTraceFpmConfig(**fpm_config_dict_true)

        fpm_true = SnykTraceFpm(
            pipeline=mock_pipeline_proxy,
            config=config_true,
            name="test_narrow_true",
            weight=1.0,
        )
        assert isinstance(fpm_true.pipeline, FakePipelineProxy)
        fpm_true.pipeline.report = SurfReport(
            title="Test Report True", warnings=[warning_submodule, warning_diff_module]
        )

        fpm_true._compute_method_ids()
        fpm_true._compute_filters()

        expected_trace_filters_true = {
            f"({re.escape('com.another.module')}|{re.escape('org.example')}){re.escape('.')}.*",
        }
        assert fpm_true.trace_filters == expected_trace_filters_true

    def test_compute_filters_redundancy_removal(
        self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Test that redundant trace filters (more specific ones covered by broader ones) are removed."""
        warning1_args = warning_args_base.copy()
        warning1_args["extra"] = warning_args_base["extra"].copy()
        warning1_args["extra"]["packageName"] = "org.example"
        warning1_args["extra"]["vuln_id_from_tool"] = "SNYK-JAVA-ORGEXAMPLE-MAIN"
        warning1 = SurfWarning(**warning1_args, unique_id=uuid.uuid4())

        warning2_args = warning_args_base.copy()
        warning2_args["extra"] = warning_args_base["extra"].copy()
        warning2_args["extra"]["packageName"] = "org.example.sub"
        warning2_args["extra"]["vuln_id_from_tool"] = "SNYK-JAVA-ORGEXAMPLE-SUB-1"
        warning2_args["description"] = "Uses org.example.sub.Something"
        warning2 = SurfWarning(**warning2_args, unique_id=uuid.uuid4())

        warning3_args = warning_args_base.copy()
        warning3_args["extra"] = warning_args_base["extra"].copy()
        warning3_args["extra"]["packageName"] = "org.example"
        warning3_args["extra"]["vuln_id_from_tool"] = "SNYK-JAVA-ORGPARTIAL"
        warning3_args["description"] = "Uses org.partial.Thing"
        warning3 = SurfWarning(**warning3_args, unique_id=uuid.uuid4())

        warning4_args = warning_args_base.copy()
        warning4_args["extra"] = warning_args_base["extra"].copy()
        warning4_args["extra"]["packageName"] = "org.example"
        warning4_args["extra"]["vuln_id_from_tool"] = "SNYK-JAVA-ORGPARTIAL-SUB-1"
        warning4_args["description"] = "Uses org.partial.subpartial.Thing"
        warning4 = SurfWarning(**warning4_args, unique_id=uuid.uuid4())

        warning5_args = warning_args_base.copy()
        warning5_args["extra"] = warning_args_base["extra"].copy()
        warning5_args["extra"]["packageName"] = "com.another"
        warning5_args["extra"]["vuln_id_from_tool"] = "SNYK-JAVA-COMANOTHER"
        warning5_args["description"] = "Uses com.another.Thing"
        warning5 = SurfWarning(**warning5_args, unique_id=uuid.uuid4())

        warning6_args = warning_args_base.copy()
        warning6_args["extra"] = warning_args_base["extra"].copy()
        warning6_args["extra"]["packageName"] = "org.partial"
        warning6_args["extra"]["vuln_id_from_tool"] = "SNYK-JAVA-ORGREVERSE"
        warning6_args["description"] = "Uses org.example"
        warning6 = SurfWarning(**warning6_args, unique_id=uuid.uuid4())

        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(
            title="Test Report", warnings=[warning1, warning2, warning3, warning4, warning5, warning6]
        )

        def mock_extract(id: str, **kwargs: Any) -> Optional[List[MethodID]]:
            if id == "SNYK-JAVA-ORGEXAMPLE-MAIN":
                return [{"module_name": "org.example", "class_name": "Main", "method_name": "mainMethod"}]
            elif id == "SNYK-JAVA-ORGEXAMPLE-SUB-1":
                return [{"module_name": "org.example.sub", "class_name": "Sub", "method_name": "subMethod"}]
            elif id == "SNYK-JAVA-ORGPARTIAL":
                return [{"module_name": "org.partial", "class_name": "Thing", "method_name": "doThing"}]
            elif id == "SNYK-JAVA-ORGPARTIAL-SUB-1":
                return [{"module_name": "org.partial.subpartial", "class_name": "Thing", "method_name": "doThing"}]
            elif id == "SNYK-JAVA-COMANOTHER":
                return [{"module_name": "com.another", "class_name": "Thing", "method_name": "doThing"}]
            elif id == "SNYK-JAVA-ORGREVERSE":
                return [{"module_name": "org.example", "class_name": "Reverse", "method_name": "reverseMethod"}]
            return None

        mocker.patch.object(snyk_fpm.extractor, "extract_method_ids", side_effect=mock_extract)

        caplog.set_level(logging.DEBUG)
        snyk_fpm._compute_method_ids()
        snyk_fpm._compute_filters()

        broader_filter = re.escape("org.example.") + ".*"
        specific_filter = re.escape("org.example.sub.") + ".*"
        partial_filter = "(" + re.escape("org.partial") + "|" + re.escape("org.example") + ")" + re.escape(".") + ".*"
        subpartial_filter = (
            "(" + re.escape("org.partial.subpartial") + "|" + re.escape("org.example") + ")" + re.escape(".") + ".*"
        )
        unrelated_filter = re.escape("com.another.") + ".*"
        reverse_filter = "(" + re.escape("org.example") + "|" + re.escape("org.partial") + ")" + re.escape(".") + ".*"

        assert snyk_fpm.filters is not None
        assert specific_filter in [
            f["package_pattern"].pattern
            for f in snyk_fpm.filters[warning2.unique_id]
            if f["package_pattern"] is not None
        ]

        expected_final_trace_filters = {reverse_filter, unrelated_filter}
        assert snyk_fpm.trace_filters == expected_final_trace_filters

        assert f"Removing redundant filter: {broader_filter} is covered by" in caplog.text
        assert f"Removing redundant filter: {specific_filter} is covered by" in caplog.text
        assert f"Removing redundant filter: {subpartial_filter} is covered by" in caplog.text
        assert f"Removing redundant filter: {partial_filter} is covered by" in caplog.text
        assert f"Removing redundant filter: {reverse_filter}" not in caplog.text
        assert f"Removing redundant filter: {unrelated_filter}" not in caplog.text

    def test_compute_filters_error(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        """Test that predict raises SurfException if self.trace is None."""
        snyk_fpm.filters = None

        mocker.patch.object(snyk_fpm, "_compute_filters")

        with pytest.raises(SurfException, match="Failed to compute filters."):
            snyk_fpm._compute_trace()

        cast(MagicMock, snyk_fpm._compute_filters).assert_called_once()

    def test_compute_trace_error(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        """Test that predict raises SurfException if self.trace is None."""
        snyk_fpm.trace = None

        mocker.patch.object(snyk_fpm, "_compute_trace")

        dummy_warning = SurfWarning(**warning_args_base)

        with pytest.raises(SurfException, match="Failed to compute the trace."):
            snyk_fpm.predict(dummy_warning)

        cast(MagicMock, snyk_fpm._compute_trace).assert_called_once()

    def test_predict_method_match(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        warning = SurfWarning(**warning_args_base)
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])
        method_ids: List[MethodID] = [
            {"module_name": "org.example.vuln", "class_name": "VulnClass", "method_name": "vulnerableMethod"}
        ]
        mocker.patch.object(snyk_fpm.extractor, "extract_method_ids", return_value=method_ids)
        assert snyk_fpm.accessor is not None
        mocker.patch.object(snyk_fpm.accessor, "run_with_trace", return_value=sample_trace_data)
        score = snyk_fpm.predict(warning)
        assert score == 0.0

    def test_predict_class_match_no_method(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        warning_args = warning_args_base.copy()
        warning_args["description"] = "Uses `org.example.vuln.VulnClass`"
        warning = SurfWarning(**warning_args)
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])
        method_ids: List[MethodID] = [
            {"module_name": "org.example.vuln", "class_name": "VulnClass", "method_name": None}
        ]
        mocker.patch.object(snyk_fpm.extractor, "extract_method_ids", return_value=method_ids)
        trace_data = ["org.example.vuln.VulnClass.safeMethod()V", "org.example.vuln.AnotherClass.anotherMethod()Z"]
        assert snyk_fpm.accessor is not None
        mocker.patch.object(snyk_fpm.accessor, "run_with_trace", return_value=trace_data)
        score = snyk_fpm.predict(warning)
        assert score == 0.0

    def test_predict_class_match(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        warning_args = warning_args_base.copy()
        warning_args["description"] = "Uses `org.example.vuln.VulnClass`"
        warning = SurfWarning(**warning_args)
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])
        method_ids: List[MethodID] = [
            {"module_name": "org.example.vuln", "class_name": "VulnClass", "method_name": "unsafeMethod"}
        ]
        mocker.patch.object(snyk_fpm.extractor, "extract_method_ids", return_value=method_ids)
        trace_data = ["org.example.vuln.VulnClass.safeMethod()V", "org.example.vuln.AnotherClass.anotherMethod()Z"]
        assert snyk_fpm.accessor is not None
        mocker.patch.object(snyk_fpm.accessor, "run_with_trace", return_value=trace_data)
        score = snyk_fpm.predict(warning)
        assert score == 0.0

    def test_predict_module_match(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        warning_args = warning_args_base.copy()
        warning_args["description"] = "Module `org.module.vuln` is vulnerable."
        warning = SurfWarning(**warning_args)
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])
        method_ids: List[MethodID] = [{"module_name": "org.module.vuln", "class_name": None, "method_name": None}]
        mocker.patch.object(snyk_fpm.extractor, "extract_method_ids", return_value=method_ids)
        trace_data = [
            "org.example.vuln.SomeClass.someMethod()Z",
            "org.module.vuln.AnotherClass.anotherMethod()Z",
            "org.example.safe.SafeClass.safeMethod()V",
        ]
        assert snyk_fpm.accessor is not None
        mocker.patch.object(snyk_fpm.accessor, "run_with_trace", return_value=trace_data)
        mock_score_method = mocker.patch.object(snyk_fpm, "_score", return_value=0.1)
        score = snyk_fpm.predict(warning)
        assert score == 0.1
        mock_score_method.assert_called()

    def test_predict_no_matches(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        warning = SurfWarning(**warning_args_base)
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])
        method_ids: List[MethodID] = [
            {"module_name": "org.example.vuln", "class_name": "VulnClass", "method_name": "vulnerableMethod"}
        ]
        mocker.patch.object(snyk_fpm.extractor, "extract_method_ids", return_value=method_ids)
        trace_data = ["org.example.safe.SafeClass.safeMethod()V", "com.unrelated.package.Class.method()V"]
        assert snyk_fpm.accessor is not None
        mocker.patch.object(snyk_fpm.accessor, "run_with_trace", return_value=trace_data)
        mock_score_method = mocker.patch.object(snyk_fpm, "_score")
        score = snyk_fpm.predict(warning)
        assert score == 1.0
        mock_score_method.assert_not_called()

    def test_predict_empty_trace(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        warning = SurfWarning(**warning_args_base)
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])
        method_ids: List[MethodID] = [
            {"module_name": "org.example.vuln", "class_name": "VulnClass", "method_name": "vulnerableMethod"}
        ]
        mocker.patch.object(snyk_fpm.extractor, "extract_method_ids", return_value=method_ids)
        assert snyk_fpm.accessor is not None
        mocker.patch.object(snyk_fpm.accessor, "run_with_trace", return_value=[])
        score = snyk_fpm.predict(warning)
        assert score is None

    def test_predict_no_filters(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        warning_args = warning_args_base.copy()
        warning_args["description"] = "No specific methods mentioned."
        warning = SurfWarning(**warning_args)
        assert warning.extra is not None
        warning.extra.pop("packageName")
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])
        mocker.patch.object(snyk_fpm.extractor, "extract_method_ids", return_value=None)
        assert snyk_fpm.accessor is not None
        mocker.patch.object(snyk_fpm.accessor, "run_with_trace", return_value=sample_trace_data)
        snyk_fpm._compute_method_ids()
        snyk_fpm._compute_filters()
        assert snyk_fpm.filters is not None
        print(snyk_fpm.filters)
        print(snyk_fpm.pipeline.report.warnings)
        warning_filters = snyk_fpm.filters[warning.unique_id]
        assert len(warning_filters) > 0
        print(warning_filters)
        assert all(all(value is None for key, value in f.items() if key.endswith("_pattern")) for f in warning_filters)
        score = snyk_fpm.predict(warning)
        assert score is None

    def test_predict_no_filters_computed(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        """Test predict returns None if filters haven't been computed."""
        warning = SurfWarning(**warning_args_base)
        snyk_fpm.filters = None
        snyk_fpm.trace = sample_trace_data

        score = snyk_fpm.predict(warning)
        assert score is None

    def test_predict_warning_not_in_filters(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        """Test predict handles case where warning ID is not in the computed filters dict."""
        warning = SurfWarning(**warning_args_base)
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[])

        mocker.patch.object(snyk_fpm.extractor, "extract_method_ids", return_value=None)
        assert snyk_fpm.accessor is not None
        mocker.patch.object(snyk_fpm.accessor, "run_with_trace", return_value=sample_trace_data)
        snyk_fpm._compute_method_ids()
        snyk_fpm._compute_filters()
        snyk_fpm._compute_trace()

        with pytest.raises(KeyError):
            snyk_fpm.predict(warning)

    def test_predict_filter_list_is_empty(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        """Test predict when the filter list for a warning is empty."""
        warning = SurfWarning(**warning_args_base)
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])

        mocker.patch.object(snyk_fpm.extractor, "extract_method_ids", return_value=None)
        assert snyk_fpm.accessor is not None
        mocker.patch.object(snyk_fpm.accessor, "run_with_trace", return_value=sample_trace_data)
        snyk_fpm._compute_method_ids()
        snyk_fpm._compute_filters()
        snyk_fpm._compute_trace()
        assert snyk_fpm.filters is not None
        snyk_fpm.filters[warning.unique_id] = []

        score = snyk_fpm.predict(warning)
        assert score is None

    def test_predict_all_filters_are_none(self, snyk_fpm: SnykTraceFpm, mocker: MockerFixture) -> None:
        """Test predict when all patterns in a warning's filter list are None."""
        warning = SurfWarning(**warning_args_base)
        assert isinstance(snyk_fpm.pipeline, FakePipelineProxy)
        snyk_fpm.pipeline.report = SurfReport(title="Test Report", warnings=[warning])

        mocker.patch.object(snyk_fpm.extractor, "extract_method_ids", return_value=None)
        assert snyk_fpm.accessor is not None
        mocker.patch.object(snyk_fpm.accessor, "run_with_trace", return_value=sample_trace_data)
        snyk_fpm._compute_method_ids()
        snyk_fpm._compute_filters()
        snyk_fpm._compute_trace()
        assert snyk_fpm.filters is not None
        snyk_fpm.filters[warning.unique_id] = [empty_filter()]

        score = snyk_fpm.predict(warning)
        assert score is None

    def test_score_zero_matches(self, snyk_fpm: SnykTraceFpm) -> None:
        """Test _score returns 0.0 when matches is 0."""
        snyk_fpm.trace = sample_trace_data
        snyk_fpm.n_effective_filters = 1
        score = snyk_fpm._score(matches=0, min=10, max=600)
        assert score == 0.0

    def test_score_empty_trace(self, snyk_fpm: SnykTraceFpm) -> None:
        """Test _score returns 0.0 when trace is None or empty."""
        snyk_fpm.trace = None
        score_none = snyk_fpm._score(matches=10, min=10, max=600)
        assert score_none == 0.0

        snyk_fpm.trace = []
        score_empty = snyk_fpm._score(matches=10, min=10, max=600)
        assert score_empty == 0.0

    def test_score_invalid_min_max(self, snyk_fpm: SnykTraceFpm) -> None:
        """Test _score returns 0.0 when max <= min."""
        snyk_fpm.trace = sample_trace_data
        snyk_fpm.n_effective_filters = 1

        score_equal = snyk_fpm._score(matches=10, min=50, max=50)
        assert score_equal == 0.0

        score_inverted = snyk_fpm._score(matches=10, min=60, max=1)
        assert score_inverted == 0.0

    def test_score_linear(self, snyk_fpm: SnykTraceFpm) -> None:
        """Test _score with linear easing."""
        snyk_fpm.trace = ["a"] * 100
        snyk_fpm.n_effective_filters = 10
        score = snyk_fpm._score(matches=300, min=0, max=600, easing="linear")
        assert score == pytest.approx(0.5)

    def test_score_ease_out(self, snyk_fpm: SnykTraceFpm) -> None:
        """Test _score with easeOut easing."""
        snyk_fpm.trace = ["a"] * 100
        snyk_fpm.n_effective_filters = 10
        score = snyk_fpm._score(matches=300, min=0, max=600, easing="easeOut")
        assert score == pytest.approx(math.pow(0.5, 4))

    def test_score_ease_in(self, snyk_fpm: SnykTraceFpm) -> None:
        """Test _score with easeIn easing."""
        snyk_fpm.trace = ["a"] * 100
        snyk_fpm.n_effective_filters = 10
        score = snyk_fpm._score(matches=300, min=0, max=600, easing="easeIn")
        assert score == pytest.approx(1 - math.pow(1 - 0.5, 4))

    def test_extract_method_ids_llm_temperature_retry(
        self, snyk_fpm: SnykTraceFpm, mock_llama: MagicMock, mocker: MockerFixture
    ) -> None:
        """Verify that temperature increases on LLM call retries."""
        test_id = "temp_retry_vuln"
        description = "Temp retry description"

        mock_llama.create_chat_completion.return_value = {"choices": [{"message": {"content": "invalid"}}]}

        spy_create_chat = mocker.spy(snyk_fpm.extractor.llm, "create_chat_completion")

        object.__setattr__(snyk_fpm.config.extractor_config, "temperature", 0.1)
        object.__setattr__(snyk_fpm.config.extractor_config, "max_retry_temperature", 0.5)
        object.__setattr__(snyk_fpm.config.extractor_config, "max_retries", 3)

        snyk_fpm.extractor.extract_method_ids(test_id, description)

        assert spy_create_chat.call_count == 3

        temps_used = [call.kwargs.get("temperature") for call in spy_create_chat.call_args_list]

        expected_temps = [
            clamp(0.1 + 0 * 0.1, 0.0, 0.5),
            clamp(0.1 + 1 * 0.1, 0.0, 0.5),
            clamp(0.1 + 2 * 0.1, 0.0, 0.5),
        ]

        assert temps_used[0] == pytest.approx(expected_temps[0])
        assert temps_used[1] == pytest.approx(expected_temps[1])
        assert temps_used[2] == pytest.approx(expected_temps[2])

        object.__setattr__(
            snyk_fpm.config.extractor_config,
            "temperature",
            DescriptionExtractorConfig.model_fields["temperature"].default,
        )
        object.__setattr__(
            snyk_fpm.config.extractor_config,
            "max_retry_temperature",
            DescriptionExtractorConfig.model_fields["max_retry_temperature"].default,
        )
        object.__setattr__(
            snyk_fpm.config.extractor_config,
            "max_retries",
            DescriptionExtractorConfig.model_fields["max_retries"].default,
        )

    def test_count_matches_no_trace(self, snyk_fpm: SnykTraceFpm) -> None:
        """Test that count_matches returns an empty Matches object if trace is None."""
        snyk_fpm.trace = None
        matches = snyk_fpm._count_matches(empty_filter())
        assert matches is not None
        assert matches == Matches(
            package_pattern=0,
            module_pattern=0,
            class_pattern=0,
            method_pattern=0,
        )
