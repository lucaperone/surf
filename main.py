import argparse
import logging
import sys

from colorlog import ColoredFormatter

from surf.core.config import ConfigModel, load_config
from surf.core.pipeline import Pipeline


def setup_logging(level: int) -> None:
    """Configures logging for the application with color support."""
    formatter = ColoredFormatter(
        "%(asctime)s - [%(log_color)s%(levelname)s%(reset)s] - %(message)s",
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
    logging.basicConfig(level=level, handlers=[handler])


def main() -> None:
    """Main entry point for the Surf SAST Framework."""
    parser = argparse.ArgumentParser(description="Surf SAST Framework")
    parser.add_argument(
        "--config",
        "-c",
        type=str,
        default="config.yaml",
        help="Path to the configuration file",
    )
    parser.add_argument(
        "--debug",
        "-d",
        action="store_true",
        help="Enable debug logging",
    )
    args = parser.parse_args()

    log_level = logging.DEBUG if args.debug else logging.INFO
    setup_logging(log_level)
    logger = logging.getLogger(__name__)

    config: ConfigModel = load_config(args.config)

    try:
        pipeline = Pipeline(config)
        pipeline.run()
        logger.info("Pipeline execution completed successfully.")
    except Exception as e:
        logger.exception(f"An error occurred during pipeline execution: {e}")


if __name__ == "__main__":
    main()
