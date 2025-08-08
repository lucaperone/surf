import glob
import json
import logging
import subprocess
import sys
import threading
from pathlib import Path
from typing import IO, Dict, List, Literal, Set, Type

from pydantic import Field, field_validator

from surf.accessors.callgraph import CallGraphAccessor
from surf.core.exceptions import ConfigError
from surf.core.pipeline_proxy import PipelineProxy
from surf.utils.typing import ProprietaryConfig

logger = logging.getLogger(__name__)

DEFAULT_JVM_ARG_PROPERTIES: Dict[str, str] = {
    "maven": "argLine",
    "gradle": "org.gradle.jvmargs",
    "unknown": "surf.jvm.args",
}  # NOTE: Useless for now, but kept for future reference


class SimpleJavaAccessorConfig(ProprietaryConfig):
    """Configuration for the Java Application Accessor."""

    mode: Literal["tests", "fuzz"] = Field(
        default="tests",
        description="Mode of operation. Currently only 'tests' is supported.",
        examples=["tests", "fuzz"],
    )
    debug: bool = Field(
        default=False,
        description="Enable debug mode.",
    )
    agent_jar_path: str = Field(..., description="Absolute path to the compiled Java TraceAgent JAR file.")
    test_command: List[str] = Field(
        ..., description="Command list to run the tests.", examples=[["mvn", "test"], ["./gradlew", "test"]]
    )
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
        description="Specify build system ('maven', 'gradle') to use default JVM arg property. "
        "Overrides auto-detection.",
        examples=["maven", "gradle"],
    )
    jvm_arg_property: str = Field(
        ...,
        description="Explicitly specify the system property name used to pass JVM args to the test process "
        "(e.g., 'argLine', 'org.gradle.jvmargs'). Overrides build_system_type and auto-detection.",
    )
    timeout: int = Field(
        default=14400,
        description="Timeout in seconds for the test process. Default is 14400 seconds (4 hours).",
    )

    @field_validator("agent_jar_path", "filters_file", "trace_file", mode="before")
    @classmethod
    def resolve_paths(cls, v: str) -> str:
        """Ensures specified paths are resolved to absolute paths."""
        if isinstance(v, str):
            try:
                return str(Path(v).resolve())
            except Exception as e:
                raise ConfigError(f"Invalid path provided: {v}") from e
        else:
            raise ConfigError(f"Invalid path type provided: {type(v)}. Expected string.")


class SimpleJavaAccessor(CallGraphAccessor):
    """
    Accessor for running Java application tests with a tracing Java Agent attached.
    Handles merging uniquely named (PID+UUID) trace files from multiple JVM processes.
    """

    config: SimpleJavaAccessorConfig
    target_path: Path
    agent_path: Path
    output_path: Path
    filters_file: Path

    def __init__(self, pipeline: PipelineProxy, config: SimpleJavaAccessorConfig, target_app_path: str) -> None:
        super().__init__(pipeline=pipeline, config=config, target_app_path=target_app_path)
        self.target_path = Path(target_app_path)
        self.agent_path = Path(self.config.agent_jar_path)
        self.output_path = Path(self.config.trace_file)
        self.filters_file = Path(self.config.filters_file)

    @staticmethod
    def get_proprietary_config() -> Type[ProprietaryConfig]:
        return SimpleJavaAccessorConfig

    def get_callgraph(self, filters: Set[str]) -> List[str]:
        if self.config.mode != "tests":
            raise ConfigError("Only 'tests' mode is supported for SimpleJavaAccessor.")  # pragma: no cover
        return self.run_tests_with_trace(filters)

    def _build_agent_string(self) -> str:
        """Builds the -javaagent:/path/to/agent.jar=options string."""
        if not self.agent_path.is_file():
            raise FileNotFoundError(f"Java Agent JAR not found at: {self.agent_path}")

        options = []
        options.append(f"outputFile={self.output_path}")
        options.append(f"filtersFile={self.filters_file}")
        if self.config.debug:
            options.append("debug=true")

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
        """Finds unique PID-UUID trace files, merges them, writes the final file, and cleans up."""
        merged_methods: set[str] = set()
        trace_dir = self.output_path.parent
        base_name = self.output_path.stem
        extension = self.output_path.suffix

        # Construct glob pattern, e.g., /path/to/java_trace_*.json
        glob_pattern = str(trace_dir / f"{base_name}_*{extension}")
        logger.debug(f"Searching for temporary trace files using pattern: {glob_pattern}")

        temp_trace_files = glob.glob(glob_pattern)

        if not temp_trace_files:
            logger.warning("No temporary trace files found to merge.")
            try:
                with open(self.output_path, "w", encoding="utf-8") as f:
                    json.dump([], f)
                logger.info(f"Wrote empty trace file to: {self.output_path}")
            except IOError as e:
                logger.warning(f"Failed to write empty final trace file {self.output_path}: {e}")
            return []

        logger.info(f"Found {len(temp_trace_files)} temporary trace files to merge.")

        processed_files_count = 0
        for temp_file_path_str in temp_trace_files:
            temp_file_path = Path(temp_file_path_str)
            try:
                if temp_file_path.stat().st_size == 0:
                    logger.warning(f"Skipping empty temporary trace file: {temp_file_path}")
                    if self.config.delete_temp_trace_files:
                        try:
                            temp_file_path.unlink()
                            logger.debug(f"Deleted empty temporary trace file: {temp_file_path}")
                        except OSError as e_del:
                            logger.warning(f"Failed to delete empty temporary trace file {temp_file_path}: {e_del}")
                    continue

                with open(temp_file_path, "r", encoding="utf-8") as tf:
                    methods = json.load(tf)
                    if isinstance(methods, list):
                        merged_methods.update(methods)
                        processed_files_count += 1
                    else:
                        logger.warning(f"Skipping invalid trace file (not a list): {temp_file_path}")

                if self.config.delete_temp_trace_files:
                    try:
                        temp_file_path.unlink()
                        logger.debug(f"Deleted temporary trace file: {temp_file_path}")
                    except OSError as e_del:
                        logger.warning(f"Failed to delete temporary trace file {temp_file_path}: {e_del}")

            except json.JSONDecodeError as e_json:
                logger.warning(f"Failed to decode JSON from temporary trace file {temp_file_path}: {e_json}")
            except IOError as e_io:
                logger.warning(f"Failed to read temporary trace file {temp_file_path}: {e_io}")
            except Exception as e_other:
                logger.warning(f"Unexpected error processing temporary trace file {temp_file_path}: {e_other}")

        sorted_merged_methods = sorted(list(merged_methods))

        # Write the final merged file
        try:
            with open(self.output_path, "w", encoding="utf-8") as f:
                json.dump(sorted_merged_methods, f, indent=2)
            logger.info(
                f"Successfully merged {processed_files_count} trace files "
                f"({len(sorted_merged_methods)} unique methods) into: {self.output_path}"
            )
            return sorted_merged_methods
        except IOError as e:
            logger.warning(f"Failed to write final merged trace file {self.output_path}: {e}")
            return []

    def run_tests_with_trace(self, filters: Set[str]) -> List[str]:
        """
        Runs the target Java application's test suite with the tracing agent attached,
        then merges the resulting uniquely named trace files.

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
                json.dump(sorted(list(filters)), f, indent=2)
            logger.debug(f"Successfully wrote {len(filters)} filters to {filters_file}")

            final_command = self._build_final_command()
        except (FileNotFoundError, IOError, TypeError) as e:
            logger.error(f"Failed to prepare trace command or write filters JSON: {e}", exc_info=True)
            if filters_file.exists() and self.config.delete_filters_file:
                try:
                    filters_file.unlink()
                    logger.debug(f"Cleaned up filters file {filters_file} after error: {e}")
                except OSError:
                    logger.warning(f"Failed to delete filters file {filters_file} after error: {e}")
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

            def stream_reader(pipe: IO[str], log_level: int) -> None:
                """Reads from a subprocess stream and logs the output."""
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
                        logger.debug("Failed to close subprocess stream.")

            stdout_thread = threading.Thread(target=stream_reader, args=(process.stdout, logging.DEBUG), daemon=True)
            stderr_thread = threading.Thread(target=stream_reader, args=(process.stderr, logging.INFO), daemon=True)
            stdout_thread.start()
            stderr_thread.start()

            try:
                process_return_code = process.wait(timeout=self.config.timeout)
            except subprocess.TimeoutExpired:
                logger.error(f"Subprocess timed out after {self.config.timeout} seconds. Terminating...")
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    logger.error("Subprocess did not terminate gracefully. Killing...")
                    process.kill()
                logger.error("Subprocess terminated due to timeout.")
                merged_trace_data = self._merge_trace_files()
                return merged_trace_data

            stdout_thread.join(timeout=5)
            stderr_thread.join(timeout=5)

            logger.info(f"Test process finished with exit code: {process_return_code}")

            merged_trace_data = self._merge_trace_files()

            if process_return_code != 0:
                logger.warning(
                    f"Test subprocess exited with non-zero code: {process_return_code}."
                    "Trace data may be incomplete but was merged."
                )

            return merged_trace_data

        except Exception as e:
            logger.error(f"Error executing or monitoring subprocess: {e}", exc_info=True)
            if "process" in locals() and process.poll() is None:
                logger.debug("Subprocess is still running. Killing...")
                process.kill()
            merged_trace_data = self._merge_trace_files()
            return merged_trace_data
        finally:
            if filters_file.exists() and self.config.delete_filters_file:
                try:
                    filters_file.unlink()
                    logger.debug(f"Cleaned up filters file {filters_file}")
                except OSError as e:
                    logger.warning(f"Failed to delete filters file {filters_file}: {e}")
            if self.config.delete_trace_file and self.output_path.exists():
                try:
                    self.output_path.unlink()
                    logger.debug(f"Cleaned up trace file {self.output_path}")
                except OSError as e:
                    logger.warning(f"Failed to delete trace file {self.output_path}: {e}")
