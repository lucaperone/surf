import importlib.resources as resources
import logging
import subprocess
import sys
from pathlib import Path
from typing import Optional, Type

from colorlog import ColoredFormatter
from pydantic import Field

from surf.accessors.base import Accessor
from surf.core.pipeline_proxy import FakePipelineProxy, PipelineProxy
from surf.utils.typing import ProprietaryConfig

logger = logging.getLogger(__name__)


class SimplePythonAccessorConfig(ProprietaryConfig):
    """Configuration for python app accessor."""

    root_path: str = Field(..., description="Path to the source code's root.")
    target_app_path: str = Field(..., description="Path to the target application.")
    target_python_path: str = Field(..., description="Path to the Python executable.")
    pytest_arguments: str = Field(..., description="Arguments for pytest.")
    output_trace_file: Optional[str] = Field("./trace.json", description="Path to the output trace file (JSON).")


class SimplePythonAccessor(Accessor):
    """Python app accessor."""

    config: SimplePythonAccessorConfig

    def __init__(self, pipeline: PipelineProxy, config: SimplePythonAccessorConfig) -> None:
        super().__init__(pipeline=pipeline, config=config)

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        return SimplePythonAccessorConfig

    def _get_tracer_script_path(self) -> Path:
        """
        Gets the filesystem path to the trace_runner_template.py script reliably.

        Assumes the template file is located within the package at:
        surf/trace_runners/pytest.py
        """
        try:
            template_ref = resources.files("surf.trace_runners").joinpath("pytest.py")
            script_path = Path(str(template_ref))
            if not script_path.exists():
                logger.warning(
                    f"Resolved tracer script path {script_path} does not seem to exist. Execution might fail.",
                )

            return script_path

        except (ImportError, FileNotFoundError, Exception) as e:
            error_msg = f"Failed to locate the tracer script template: {e}. Ensure the package structure is correct."
            logger.error(error_msg)
            raise RuntimeError(error_msg)

    def run_tests_with_trace(self) -> bool:
        """
        Runs the target application's test suite with tracing enabled.

        Returns:
            True if the trace execution seemed successful (output file created), False otherwise.
        """
        logger.debug(f"Initiating test trace for app at: {self.config.target_app_path}")
        try:
            script_path = self._get_tracer_script_path()
            logger.debug(f"Located tracer script template at: {script_path}")

            # Ensure the resolved script path actually exists before proceeding
            if not script_path.is_file():
                error_msg = f"Tracer script template resolved to {script_path}, but it is not a file or does not exist."
                logger.error(error_msg)
                raise FileNotFoundError(error_msg)

        except (RuntimeError, FileNotFoundError) as e:
            logger.error(f"Error: Failed to prepare tracer script. {e}")
            return False  # Indicate failure

        try:
            target_python_executable = self.config.target_python_path
            logger.debug(f"Using target Python executable: {target_python_executable}")

            # --- Construct the command array ---
            # Using an array avoids shell=True issues if test_command is complex/unsafe
            # However, trace_runner_template.py currently uses shell=True internally.
            # For consistency or security, you might modify trace_runner_template.py
            # to accept command parts and run subprocess without shell=True.
            # For now, we pass the command as it is, matching the template's expectation.
            cmd_args = [
                target_python_executable,
                str(script_path),  # The path to trace_runner_template.py
                f"--pytest-arguments={pytest_arguments}",
                "--output-file",
                str(self.config.output_trace_file),
                "--filter-prefixes",
                "jinja2.",
                # "yaml",
            ]

            logger.debug(f"Executing trace command array: {cmd_args}")  # More accurate representation

            # Execute the tracer script using the target's Python in the target's directory
            result = subprocess.run(
                cmd_args,
                cwd=self.config.target_app_path,  # Run from the application's root directory
                capture_output=True,  # Capture stdout/stderr
                text=True,  # Decode as text
                check=False,  # Don't raise exception on non-zero exit
                encoding="utf-8",  # Specify encoding
                errors="replace",  # Handle potential decoding errors
            )

            # --- Process results ---
            logger.debug(f"Trace runner script finished with exit code: {result.returncode}")
            # Always print stderr from the tracer script, as it contains logs/errors
            if result.stderr:
                logger.info("--- Trace Runner STDERR ---\n")
                print(result.stderr)
                logger.info("--- End Trace Runner STDERR ---")
            # Optionally print stdout if needed (can be verbose)
            if result.stdout:
                logger.debug("--- Trace Runner STDOUT ---")
                logger.debug(result.stdout)
                logger.debug("--- End Trace Runner STDOUT ---")
            else:
                logger.warning("Trace Runner STDOUT is empty. Did the test produce any output?")

            # --- Verify Success ---
            # Primary success condition: Did the output file get created?
            output_file_path = Path(self.config.target_app_path, self.config.output_trace_file or "trace.json")
            if not output_file_path.is_file():
                logger.error(
                    f"Error: Trace runner completed, but the expected output file was not found: "
                    f"{self.config.output_trace_file}",
                )
                # Check tracer's stderr above for clues.
                return False

            # Optional: Check the tracer script's exit code (though 0 doesn't guarantee useful trace data)
            if result.returncode != 0:
                logger.error(
                    f"Warning: Trace runner script exited with non-zero code ({result.returncode})."
                    f"Output file might be incomplete or missing.",
                )
                # Decide if this constitutes failure based on your needs

            logger.debug(f"Trace successfully generated: {self.config.output_trace_file}")
            return True  # Indicate success

        except FileNotFoundError as e:
            # Usually means target_python_executable or script_path wasn't found by subprocess
            logger.error(f"Error: Could not execute trace command. File not found: {e}")
            return False
        except Exception as e:
            # Catch any other unexpected errors during subprocess execution
            logger.error(f"Error during trace subprocess execution: {e}")
            return False


if __name__ == "__main__":
    app_path = "C:\\dev\\SURF\\jrnl"
    pytest_arguments = "-v"
    trace_output = "..\\jrnl-trace.json"
    target_python_path = "C:\\Users\\Luca Perone\\AppData\\Local\\pypoetry\\Cache\\virtualenvs\\jrnl-rISWMuJu-py3.13\\Scripts\\python.exe"  # noqa: E501
    accessor = SimplePythonAccessor(
        pipeline=FakePipelineProxy(),
        config=SimplePythonAccessorConfig(
            root_path=app_path,
            target_app_path=app_path,
            target_python_path=target_python_path,
            pytest_arguments=pytest_arguments,
            output_trace_file=trace_output,
        ),
    )

    formatter = ColoredFormatter(
        "%(asctime)s - %(log_color)s%(levelname)s%(reset)s - %(message)s",
        datefmt=None,
        reset=True,
        log_colors={
            "DEBUG": "cyan",
            "INFO": "green",
            "WARNING": "yellow",
            "ERROR": "red",
            "CRITICAL": "red,bg_white",
        },
    )
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)
    logging.basicConfig(level=logging.DEBUG, handlers=[handler])

    logger.debug("Starting test trace...")
    logger.debug(f"Using Python executable: {sys.executable}")
    logger.debug(f"Using pytest arguments: {pytest_arguments}")
    logger.debug(f"Using trace output file: {trace_output}")
    logger.debug(f"Using target application path: {app_path}")

    success = accessor.run_tests_with_trace()

    if success:
        logger.info(f"\nTrace run successful. Results in {trace_output}")
    else:
        logger.error("\nTrace run failed. Check logs above.")
