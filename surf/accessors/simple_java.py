import json
import logging
import subprocess
import sys
from pathlib import Path
import threading
import glob
import os
from typing import Dict, List, Literal, Optional, Type, cast

from colorlog import ColoredFormatter
from pydantic import Field, field_validator

from surf.accessors.base import Accessor
from surf.core.exceptions import SurfException
from surf.core.pipeline_proxy import FakePipelineProxy, PipelineProxy

from surf.utils.typing import ProprietaryConfig

logger = logging.getLogger(__name__)

DEFAULT_JVM_ARG_PROPERTIES: Dict[str, str] = {
    "maven": "argLine",  # Used by Surefire/Failsafe plugins
    "gradle": "org.gradle.jvmargs",  # Standard Gradle test JVM args property
    "unknown": "surf.jvm.args",  # Default if type unknown, requires user build config
}


class SimpleJavaAccessorConfig(ProprietaryConfig):
    """Configuration for the Java Application Accessor."""

    target_app_path: str = Field(..., description="Absolute path to the root of the target Java application.")
    test_command: List[str] = Field(
        ..., description="Command list to run the tests (e.g., ['mvn', 'test'], ['./gradlew', 'test'])."
    )
    agent_jar_path: str = Field(..., description="Absolute path to the compiled Java TraceAgent JAR file.")
    filters_file: str = Field(
        ...,
        description="Path where the filter list will be written as a JSON file for the Java agent.",
    )
    delete_filters_file: bool = Field(
        default=False,
        description="Delete the filters file after execution. Default is False.",
    )
    trace_file: str = Field("./java_trace.json", description="Absolute path for the final merged trace file (JSON).")
    delete_temp_trace_files: bool = Field(
        default=True,
        description="Delete the temporary PID-specific trace files after merging. Default is True.",
    )
    delete_trace_file: bool = Field(
        default=False,
        description="Delete the trace file after execution. Default is False.",
    )
    build_system_type: Literal["maven", "gradle"] = Field(
        ...,
        description="Specify build system ('maven', 'gradle') to use default JVM arg property."
        "Overrides auto-detection.",
        examples=["maven", "gradle"],
    )
    jvm_arg_property: str = Field(
        ...,
        description="Explicitly specify the system property name used to pass JVM args to the test process"
        "(e.g., 'argLine', 'org.gradle.jvmargs'). Overrides build_system_type and auto-detection.",
    )

    @field_validator("target_app_path", "agent_jar_path", "filters_file", "trace_file", mode="before")
    @classmethod
    def resolve_paths(cls, v: str) -> str:
        """Ensures specified paths are resolved to absolute paths."""
        if isinstance(v, str):
            try:
                return str(Path(v).resolve())
            except Exception as e:
                logger.error(f"Error resolving path '{v}': {e}")
                raise ValueError(f"Invalid path provided: {v}") from e
        return v


class SimpleJavaAccessor(Accessor):
    """
    Accessor for running Java application tests with a tracing Java Agent attached.
    Handles merging trace files from multiple JVM processes.
    """

    config: SimpleJavaAccessorConfig
    target_path: Path
    agent_path: Path
    output_path: Path
    filters_file: Path

    def __init__(self, pipeline: PipelineProxy, config: SimpleJavaAccessorConfig) -> None:
        super().__init__(pipeline=pipeline, config=config)
        self.target_path = Path(self.config.target_app_path)
        self.agent_path = Path(self.config.agent_jar_path)
        self.output_path = Path(self.config.trace_file)
        self.filters_file = Path(self.config.filters_file)

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        return SimpleJavaAccessorConfig

    def _build_agent_string(self) -> str:
        """Builds the -javaagent:/path/to/agent.jar=options string."""
        if not self.agent_path.is_file():
            raise FileNotFoundError(f"Java Agent JAR not found at: {self.agent_path}")

        options = []
        options.append(f"outputFile={self.output_path}")
        options.append(f"filtersFile={self.filters_file}")

        agent_string = f"-javaagent:{self.agent_path}"
        if options:
            agent_string += f"={','.join(options)}"

        logger.debug(f"Constructed agent string: {agent_string}")
        return agent_string

    def _build_final_command(self) -> List[str]:
        """Constructs the final command list including JVM args and agent."""
        agent_jvm_arg = self._build_agent_string()
        jvm_prop_name = self.config.jvm_arg_property
        jvm_prop_def = f"-D{jvm_prop_name}={agent_jvm_arg}"

        base_command = list(self.config.test_command)
        executable_name = Path(base_command[0]).name
        is_absolute_path = Path(base_command[0]).is_absolute()

        final_executable_path = base_command[0]

        if not is_absolute_path and executable_name in ["mvn", "mvn.cmd", "gradle", "gradle.bat"]:
            wrapper_to_find = ""
            if executable_name in ["mvn", "mvn.cmd"]:
                wrapper_to_find = "mvnw.cmd" if sys.platform == "win32" else "mvnw"
            elif executable_name in ["gradle", "gradle.bat"]:
                wrapper_to_find = "gradlew.bat" if sys.platform == "win32" else "gradlew"

            potential_wrapper_path = self.target_path / wrapper_to_find
            if potential_wrapper_path.is_file():
                resolved_wrapper_path = str(potential_wrapper_path.resolve())
                logger.debug(f"Using wrapper script: {resolved_wrapper_path}")
                final_executable_path = resolved_wrapper_path
            else:
                logger.warning(
                    f"Configured to use '{executable_name}' but wrapper '{wrapper_to_find}' "
                    f"not found in {self.target_path}. Falling back to command as configured."
                )

        final_command = [final_executable_path] + [jvm_prop_def] + base_command[1:]

        logger.debug(f"Final execution command array: {final_command}")
        return final_command

    def _merge_trace_files(self) -> List[str]:
        """Finds PID-specific trace files, merges them, writes the final file, and cleans up."""
        merged_methods: set[str] = set()
        trace_dir = self.output_path.parent
        base_name = self.output_path.stem  # Name without extension
        extension = self.output_path.suffix  # Extension with dot

        # Construct glob pattern, e.g., /path/to/java_trace_*.json
        glob_pattern = str(trace_dir / f"{base_name}_*{extension}")
        logger.debug(f"Searching for temporary trace files using pattern: {glob_pattern}")

        temp_trace_files = glob.glob(glob_pattern)

        if not temp_trace_files:
            logger.warning("No temporary trace files found to merge.")
            # Write an empty list to the final file if none were generated
            try:
                with open(self.output_path, "w", encoding="utf-8") as f:
                    json.dump([], f)
                logger.info(f"Wrote empty trace file to: {self.output_path}")
            except IOError as e:
                logger.error(f"Failed to write empty final trace file {self.output_path}: {e}")
            return []

        logger.info(f"Found {len(temp_trace_files)} temporary trace files to merge.")

        processed_files_count = 0
        for temp_file_path_str in temp_trace_files:
            temp_file_path = Path(temp_file_path_str)
            try:
                with open(temp_file_path, "r", encoding="utf-8") as tf:
                    methods = json.load(tf)
                    if isinstance(methods, list):
                        merged_methods.update(methods)  # Add methods to set
                        processed_files_count += 1
                    else:
                        logger.warning(f"Skipping invalid trace file (not a list): {temp_file_path}")

                # Delete the temporary file *after* successful processing if configured
                if self.config.delete_temp_trace_files:
                    try:
                        os.remove(temp_file_path)
                        logger.debug(f"Deleted temporary trace file: {temp_file_path}")
                    except OSError as e_del:
                        logger.warning(f"Could not delete temporary trace file {temp_file_path}: {e_del}")

            except json.JSONDecodeError as e_json:
                logger.error(f"Failed to decode JSON from temporary trace file {temp_file_path}: {e_json}")
            except IOError as e_io:
                logger.error(f"Failed to read temporary trace file {temp_file_path}: {e_io}")
            except Exception as e_other:
                logger.error(f"Unexpected error processing temporary trace file {temp_file_path}: {e_other}")

        sorted_merged_methods = sorted(list(merged_methods))

        # Write the final merged file
        try:
            with open(self.output_path, "w", encoding="utf-8") as f:
                json.dump(sorted_merged_methods, f, indent=2)  # Use indent for readability
            logger.info(
                f"Successfully merged {processed_files_count} trace files ({len(sorted_merged_methods)} unique methods) into: {self.output_path}"
            )
            return sorted_merged_methods
        except IOError as e:
            logger.error(f"Failed to write final merged trace file {self.output_path}: {e}")
            return []  # Return empty on failure to write final file

    def run_tests_with_trace(self, filters: List[str]) -> List[str]:
        """
        Runs the target Java application's test suite with the tracing agent attached,
        then merges the resulting trace files.

        Args:
            filters: A list of class/package name patterns to trace.

        Returns:
            A list of unique method strings found across all traced JVM processes,
            or an empty list if tracing failed or no methods were found.
        """
        logger.info(f"Initiating Java test trace for app at: {self.target_path}")

        filters_file = Path(self.config.filters_file)
        try:
            filters_file.parent.mkdir(parents=True, exist_ok=True)
            with open(filters_file, "w", encoding="utf-8") as f:
                json.dump(filters, f)
            logger.debug(f"Successfully wrote {len(filters)} filters to {filters_file}")

            final_command = self._build_final_command()
        except (FileNotFoundError, IOError, TypeError, Exception) as e:
            logger.error(f"Failed to prepare trace command or write filters JSON: {e}", exc_info=True)
            if filters_file.exists():
                try:
                    filters_file.unlink()
                except OSError:
                    pass
            return []
        except Exception as e:
            logger.error(f"Unexpected error preparing trace command: {e}", exc_info=True)
            return []

        logger.info(f"Executing command: {' '.join(final_command)}")
        process_return_code = 1  # Default to failure
        try:
            self.output_path.parent.mkdir(parents=True, exist_ok=True)

            process = subprocess.Popen(
                final_command,
                cwd=str(self.target_path),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
            )

            def stream_reader(pipe, log_level):
                try:
                    while True:
                        line = pipe.readline()
                        if not line:
                            break
                        logger.log(log_level, f"Subprocess: {line.strip()}")
                except Exception as e:
                    logger.warning(f"Error reading subprocess stream: {e}")
                finally:
                    try:
                        pipe.close()
                    except Exception:
                        pass

            stdout_thread = threading.Thread(target=stream_reader, args=(process.stdout, logging.DEBUG), daemon=True)
            stderr_thread = threading.Thread(target=stream_reader, args=(process.stderr, logging.INFO), daemon=True)
            stdout_thread.start()
            stderr_thread.start()

            timeout_seconds = 14400
            try:
                process.wait(timeout=timeout_seconds)
                process_return_code = process.returncode  # Store actual return code
            except subprocess.TimeoutExpired:
                logger.error(f"Subprocess timed out after {timeout_seconds} seconds. Terminating...")
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    logger.error("Subprocess did not terminate gracefully. Killing...")
                    process.kill()
                logger.error("Subprocess terminated due to timeout.")
                return []  # Return empty on timeout

            stdout_thread.join(timeout=5)
            stderr_thread.join(timeout=5)

            logger.info(f"Test process finished with exit code: {process_return_code}")

            # --- Merge Trace Files ---
            # Merge happens regardless of test success/failure, as long as the process ran
            merged_trace_data = self._merge_trace_files()
            # --- End Merge ---

            # Optional: Check process return code after merging
            if process_return_code != 0:
                logger.error(
                    f"Test subprocess exited with non-zero code: {process_return_code}. Trace data may be incomplete."
                )
                # Decide if you want to return merged data even on test failure
                # return merged_trace_data # Or return [] based on your needs

            if self.config.delete_trace_file and self.output_path.exists():
                try:
                    self.output_path.unlink()
                    logger.debug(f"Deleted trace file: {self.output_path}")
                except OSError as e:
                    logger.warning(f"Could not delete trace file {self.output_path}: {e}")

            return merged_trace_data  # Return the merged data

        except (FileNotFoundError, Exception) as e:
            logger.error(f"Error executing or monitoring subprocess: {e}", exc_info=True)
            if "process" in locals() and process.poll() is None:
                process.kill()
            return []
        finally:
            if filters_file.exists() and self.config.delete_filters_file:
                try:
                    filters_file.unlink()
                    logger.debug(f"Cleaned up filters file: {filters_file}")
                except OSError as e:
                    logger.warning(f"Could not remove temporary filters file {filters_file}: {e}")


# Example usage / testing block
if __name__ == "__main__":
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

    GRADLE = False
    OUTPUT = "../trace-dummy-gradle.json" if GRADLE else "../trace-dummy-maven.json"

    try:
        config = None
        if GRADLE:
            config = SimpleJavaAccessorConfig(
                target_app_path="C:/dev/SURF/dummy-gradle",
                test_command=["gradle", "--no-daemon", "clean", "test"],
                agent_jar_path="C:/dev/SURF/surf/surf/trace_runners/java/target/TraceAgent-1.0-SNAPSHOT.jar",
                filters_file="C:/dev/SURF/filters.json",
                trace_file=OUTPUT,
                build_system_type="gradle",
                jvm_arg_property="surf.javaagent.string",  # Custom property example
            )
        else:
            config = SimpleJavaAccessorConfig(
                target_app_path="C:/dev/SURF/dummy-maven",
                test_command=["mvn", "clean", "test"],
                agent_jar_path="C:/dev/SURF/surf/surf/trace_runners/java/target/TraceAgent-1.0-SNAPSHOT.jar",
                filters_file="C:/dev/SURF/filters.json",
                trace_file=OUTPUT,
                build_system_type="maven",
                jvm_arg_property="argLine",  # Standard Maven Surefire property
            )

        filters = ["com.example", "org.dummy"]  # Example filters

        accessor = SimpleJavaAccessor(pipeline=FakePipelineProxy(), config=config)

        logger.info("--- Starting Accessor Run ---")
        merged_data = accessor.run_tests_with_trace(filters)
        logger.info("--- Accessor Run Finished ---")

        if merged_data:  # Check if the returned list is not empty
            print(f"\nAccessor run successful. Merged {len(merged_data)} unique methods into: {OUTPUT}")
        elif Path(OUTPUT).exists():  # Check if file exists even if list is empty
            print(f"\nAccessor run completed. Merged trace file created (may be empty): {OUTPUT}")
        else:
            print("\nAccessor run failed or produced no trace data. Check logs above.")

    except Exception as e:
        logger.error(f"Error initializing or running accessor: {e}", exc_info=True)
