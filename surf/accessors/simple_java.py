import logging
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Literal, Optional, Type, cast

from colorlog import ColoredFormatter
from pydantic import Field, field_validator

from surf.accessors.base import Accessor
from surf.core.pipeline_proxy import FakePipelineProxy, PipelineProxy
from surf.utils.file_handlers import load_json
from surf.utils.typing import ProprietaryConfig

logger = logging.getLogger(__name__)

DEFAULT_JVM_ARG_PROPERTIES: Dict[str, str] = {
    "maven": "argLine",  # Used by Surefire/Failsafe plugins
    "gradle": "org.gradle.jvmargs",  # Standard Gradle test JVM args property
    "unknown": "surf.jvm.args",  # Default if type unknown, requires user build config
}


class JavaAppAccessorConfig(ProprietaryConfig):
    """Configuration for the Java Application Accessor."""

    target_app_path: str = Field(..., description="Absolute path to the root of the target Java application.")
    test_command: List[str] = Field(
        ..., description="Command list to run the tests (e.g., ['mvn', 'test'], ['./gradlew', 'test'])."
    )
    agent_jar_path: str = Field(..., description="Absolute path to the compiled Java TraceAgent JAR file.")
    output_trace_file: str = Field(
        "./java_trace.json", description="Absolute path for the generated trace file (JSON)."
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
    agent_filters: Optional[List[str]] = Field(
        None,
        description="Optional list of package/class filters for the Java agent to trace"
        "(e.g., ['com.mycompany', 'org.example.utils']).",
    )

    # --- Updated Pydantic V2 Validators ---

    # Use @field_validator with mode='before' to modify the input string before standard validation
    @field_validator("target_app_path", "agent_jar_path", "output_trace_file", mode="before")
    @classmethod
    def resolve_paths(cls, v: str) -> str:
        """Ensures specified paths are resolved to absolute paths."""
        if isinstance(v, str):  # Check if it's a string before processing
            try:
                # Resolve the path and convert back to string
                return str(Path(v).resolve())
            except Exception as e:
                # Handle potential errors during path resolution if needed
                logger.error(f"Error resolving path '{v}': {e}")
                # Re-raise or handle as appropriate for your error strategy
                raise ValueError(f"Invalid path provided: {v}") from e
        return v  # Return original value if not a string (or handle error)


class JavaAppAccessor(Accessor):
    """
    Accessor for running Java application tests with a tracing Java Agent attached.

    This accessor constructs the command to run Java tests (e.g., via Maven or Gradle)
    and injects the '-javaagent' flag pointing to a specified TraceAgent JAR.
    It relies on the build system's test execution plugin accepting JVM arguments
    via a system property (like 'argLine' for Maven Surefire/Failsafe or
    'org.gradle.jvmargs' for Gradle).
    """

    config: JavaAppAccessorConfig

    def __init__(self, pipeline: PipelineProxy, config: JavaAppAccessorConfig) -> None:
        super().__init__(pipeline=pipeline, config=config)
        self.target_path = Path(self.config.target_app_path)
        self.agent_path = Path(self.config.agent_jar_path)
        self.output_path = Path(self.config.output_trace_file)

    @staticmethod
    def get_config_model() -> Type[ProprietaryConfig]:
        return JavaAppAccessorConfig

    def _build_agent_string(self) -> str:
        """Builds the -javaagent:/path/to/agent.jar=options string."""
        if not self.agent_path.is_file():
            raise FileNotFoundError(f"Java Agent JAR not found at: {self.agent_path}")

        options = []
        options.append(f"outputFile={self.output_path}")  # Pass output file path

        if self.config.agent_filters:
            # Pass each filter as a separate filter=... option
            # The Java agent will need to handle multiple filter options
            for filter in self.config.agent_filters:
                # Basic sanitization: remove commas/equals if present in filter
                safe_filter = filter.replace(",", "").replace("=", "")
                if safe_filter:
                    options.append(f"filter={safe_filter}")

        agent_string = f"-javaagent:{self.agent_path}"
        if options:
            agent_string += f"={','.join(options)}"  # Comma-separate options

        logger.debug(f"Constructed agent string: {agent_string}")
        return agent_string

    def _build_final_command(self) -> List[str]:
        """Constructs the final command list including JVM args and agent."""
        agent_jvm_arg = self._build_agent_string()
        jvm_prop_name = self.config.jvm_arg_property
        jvm_prop_def = f"-D{jvm_prop_name}={agent_jvm_arg}"

        base_command = list(self.config.test_command)  # Copy the list
        executable_name = Path(base_command[0]).name  # Just the name (e.g., "mvn", "gradlew")
        is_absolute_path = Path(base_command[0]).is_absolute()

        # Default to original executable path
        final_executable_path = base_command[0]

        # Try to use wrapper script if command is not already absolute/relative
        # and uses a standard name like 'mvn' or 'gradle'
        if not is_absolute_path and executable_name in ["mvn", "mvn.cmd", "gradle", "gradle.bat"]:
            wrapper_to_find = ""
            if executable_name in ["mvn", "mvn.cmd"]:
                # On Windows, prefer mvnw.cmd, otherwise use mvnw
                wrapper_to_find = "mvnw.cmd" if sys.platform == "win32" else "mvnw"
            elif executable_name in ["gradle", "gradle.bat"]:
                # On Windows, prefer gradlew.bat, otherwise use gradlew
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
                # Keep original final_executable_path from base_command[0]

        # Construct final command list
        # Place the -D property *after* the executable, but *before* the goals/args
        final_command = [final_executable_path] + [jvm_prop_def] + base_command[1:]

        logger.debug(f"Final execution command array: {final_command}")
        return final_command

    def run_tests_with_trace(self) -> List[str]:
        """
        Runs the target Java application's test suite with the tracing agent attached.

        Returns:
            True if the process runs and the trace output file is created, False otherwise.
        """
        logger.info(f"Initiating Java test trace for app at: {self.target_path}")
        try:
            final_command = self._build_final_command()
        except FileNotFoundError as e:
            logger.error(f"Failed to prepare trace command: {e}")
            return []
        except Exception as e:
            logger.error(f"Unexpected error preparing trace command: {e}", exc_info=True)
            return []

        logger.info(f"Executing command: {' '.join(final_command)}")  # For display
        try:
            # Ensure the output directory exists before running
            self.output_path.parent.mkdir(parents=True, exist_ok=True)

            result = subprocess.run(
                final_command,
                cwd=str(self.target_path),  # Run from the application's root directory
                capture_output=True,  # Capture stdout/stderr
                text=True,  # Decode as text
                check=False,  # Don't raise exception on non-zero exit
                encoding="utf-8",  # Specify encoding
                errors="replace",  # Handle potential decoding errors
            )

            logger.info(f"Test process finished with exit code: {result.returncode}")
            # Log build tool output for debugging
            if result.stdout:
                logger.debug("--- Test Process STDOUT ---")
                logger.debug(result.stdout)
                logger.debug("--- End Test Process STDOUT ---")
            if result.stderr:
                # Stderr might contain agent logs or build tool errors
                logger.info("--- Test Process STDERR ---")
                logger.info(result.stderr)
                logger.info("--- End Test Process STDERR ---")

            # Verify trace file creation
            if not self.output_path.is_file():
                logger.error(f"Trace output file was not found after execution: {self.output_path}")
                logger.error("Check STDERR above for potential Java agent errors or build failures.")
                return []
            else:
                logger.info(f"Trace successfully generated: {self.output_path}")
                # Optional: Basic check if file has content
                if self.output_path.stat().st_size == 0:
                    logger.warning(f"Trace file {self.output_path} was created but is empty.")

                trace_data = load_json(str(self.output_path))
                # Check if the data is a list of strings
                if isinstance(trace_data, list) and all(isinstance(item, str) for item in trace_data):
                    trace_data = cast(List[str], trace_data)  # Explicitly cast to List[str]
                    return trace_data
                else:
                    logger.error(f"Trace file {self.output_path} does not contain a list of strings.")
                    return []

        except FileNotFoundError as e:
            # Usually means the executable (mvn, gradlew, etc.) wasn't found
            logger.error(f"Error: Could not execute command. Executable not found? {e}")
            return []
        except Exception as e:
            # Catch any other unexpected errors during subprocess execution
            logger.error(f"Error during subprocess execution: {e}", exc_info=True)
            return []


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
    OUTPUT = "../trace-openmrs.json"
    try:
        config = None
        if GRADLE:
            config = JavaAppAccessorConfig(
                target_app_path="C:/dev/SURF/dummy-gradle",
                test_command=["gradle", "--no-daemon", "clean", "test"],
                agent_jar_path="C:/dev/SURF/surf/surf/trace_runners/java/target/TraceAgent-1.0-SNAPSHOT.jar",
                output_trace_file=OUTPUT,
                agent_filters=["com.example", "org.springframework"],
                build_system_type="gradle",
                jvm_arg_property="surf.javaagent.string",
            )
        else:
            config = JavaAppAccessorConfig(
                target_app_path="C:/dev/SURF/dummy-maven",
                test_command=["mvn", "clean", "test"],
                agent_jar_path="C:/dev/SURF/surf/surf/trace_runners/java/target/TraceAgent-1.0-SNAPSHOT.jar",
                output_trace_file=OUTPUT,
                agent_filters=["com.example", "org.springframework*BCryptPasswordEncoder"],
                build_system_type="maven",
                jvm_arg_property="argLine",
            )

        config.target_app_path = "C:/dev/SURF/openmrs-core"
        config.agent_filters = ["demo.couchbaseOfflineApp"]

        accessor = JavaAppAccessor(pipeline=FakePipelineProxy(), config=config)

        logger.info("--- Starting Accessor Run ---")
        success = accessor.run_tests_with_trace()
        logger.info("--- Accessor Run Finished ---")

        if success:
            print(f"\nAccessor run seemed successful. Check trace file: {OUTPUT}")
            # Optionally load and print some results here
            # try:
            #     with open(TEST_OUTPUT_TRACE_FILE, 'r') as f:
            #         data = json.load(f)
            #     print(f"Read {len(data)} methods from trace file.")
            # except Exception as e:
            #     print(f"Could not read/parse trace file: {e}")

        else:
            print("\nAccessor run failed. Check logs above.")

    except Exception as e:
        logger.error(f"Error initializing or running accessor: {e}", exc_info=True)
