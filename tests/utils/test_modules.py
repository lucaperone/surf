import pytest

from surf.core.exceptions import ConfigError
from surf.core.pipeline_proxy import FakePipelineProxy
from surf.modules.exporters.base import Exporter
from surf.modules.importers.base import Importer
from surf.utils.modules import init_module
from surf.utils.typing import ImporterConfig, ProprietaryConfig, SurfModuleConfig


class TestModules:
    def test_init_module(self) -> None:
        """Tests the initialization of a module."""

        dummy_pipeline = FakePipelineProxy()
        dummy_module_config = ImporterConfig(
            module="surf.modules.importers.snyk_opensource_json.SnykOpenSourceJsonImporter", config=ProprietaryConfig()
        )
        module: Importer = init_module(Importer, dummy_pipeline, dummy_module_config)
        assert module is not None
        assert isinstance(module, Importer)

    def test_init_module_no_name(self) -> None:
        """Tests the initialization of a module with an empty name."""
        dummy_pipeline = FakePipelineProxy()
        dummy_module_config = ImporterConfig(module="", config=ProprietaryConfig())
        with pytest.raises(ConfigError, match="Module name cannot be empty."):
            init_module(Importer, dummy_pipeline, dummy_module_config)

    def test_init_module_not_subclass(self) -> None:
        """Tests the initialization of a module that is not a subclass of the expected class."""
        dummy_pipeline = FakePipelineProxy()
        dummy_module_config = ImporterConfig(
            module="surf.modules.importers.snyk_opensource_json.SnykOpenSourceJsonImporter", config=ProprietaryConfig()
        )
        with pytest.raises(ConfigError, match="is not a subclass of Exporter."):
            init_module(Exporter, dummy_pipeline, dummy_module_config)

    def test_init_module_invalid_class(self) -> None:
        """Tests the initialization of a module with an invalid class."""
        dummy_pipeline = FakePipelineProxy()
        dummy_module_config = ImporterConfig(
            module="surf.modules.importers.snyk_opensource_json.InvalidImporter", config=ProprietaryConfig()
        )
        with pytest.raises(
            ConfigError,
            match="ConfigError: Module 'surf.modules.importers.snyk_opensource_json' "
            "does not define a class 'InvalidImporter'.",
        ):
            init_module(Importer, dummy_pipeline, dummy_module_config)

    def test_init_module_invalid_module(self) -> None:
        """Tests the initialization of a module with an invalid module name."""
        dummy_pipeline = FakePipelineProxy()
        dummy_module_config = ImporterConfig(
            module="surf.modules.importers.non_existent_module.NonExistentImporter", config=ProprietaryConfig()
        )
        with pytest.raises(ModuleNotFoundError, match="No module named 'surf.modules.importers.non_existent_module'"):
            init_module(Importer, dummy_pipeline, dummy_module_config)

    def test_init_module_invalid_params(self) -> None:
        """Tests the initialization of a module with invalid parameters."""
        dummy_pipeline = FakePipelineProxy()

        class CustomConfig(SurfModuleConfig):
            """Custom configuration for testing."""

            extra_param: str = "default_value"

        dummy_module_config = CustomConfig(
            module="surf.modules.importers.snyk_opensource_json.SnykOpenSourceJsonImporter",
            config=ProprietaryConfig(),
            extra_param="extra_value",
        )
        with pytest.raises(
            ConfigError,
            match="Failed to initialize module "
            "'surf.modules.importers.snyk_opensource_json.SnykOpenSourceJsonImporter'",
        ):
            init_module(Importer, dummy_pipeline, dummy_module_config)
