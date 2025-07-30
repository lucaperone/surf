import importlib
from abc import ABC
from typing import Type, TypeVar, Union

from surf.core.exceptions import ConfigError
from surf.core.module import SurfModule
from surf.core.pipeline_proxy import PipelineProxy
from surf.utils.typing import SurfModuleConfig

T = TypeVar("T", bound=SurfModule)


def init_module(
    module_super_class: Union[Type[T], Type[ABC]],
    pipeline: PipelineProxy,
    module_config: SurfModuleConfig,
) -> T:
    """
    Initializes a SurfModule with the given name, class, and proprietary configuration.

    Args:
        module_config (SurfModuleConfig): The configuration for the module.
        module_class (Type[T]): The class of the module to be initialized.
        params (dict): Additional parameters for initialization.
    """
    if module_config.module == "":
        raise ConfigError("Module name cannot be empty.")
    module_name, class_name = module_config.module.rsplit(".", 1)
    module = importlib.import_module(module_name)
    try:
        module_class: Type[T] = getattr(module, class_name)
    except AttributeError:
        raise ConfigError(f"Module '{module_name}' does not define a class '{class_name}'.")

    if not issubclass(module_class, module_super_class):
        raise ConfigError(
            f"Module class '{module_name}.{class_name}' is not a subclass of {module_super_class.__name__}."
        )
    try:
        params = module_config.model_dump(exclude={"module", "config"})
        initialized_module = module_class(pipeline=pipeline, config=module_config.config, **params)
    except Exception as e:
        raise ConfigError(f"Failed to initialize module '{module_name}.{class_name}': {e}")

    return initialized_module
