import argparse
import logging
import sys

from surf.core.config import ConfigModel, load_config
from surf.core.pipeline import Pipeline


def setup_logging() -> None:
    """Configures logging for the application."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)],
    )


def main() -> None:
    """Main entry point for the Surf SAST Framework."""
    setup_logging()
    logger = logging.getLogger(__name__)

    parser = argparse.ArgumentParser(description="Surf SAST Framework")
    parser.add_argument(
        "--config",
        "-c",
        type=str,
        default="config.yaml",
        help="Path to the configuration file",
    )
    args = parser.parse_args()

    try:
        config: ConfigModel = load_config(args.config)
        pipeline = Pipeline(config)
        pipeline.run()
        logger.info("Pipeline execution completed successfully.")
    except Exception as e:
        logger.exception(f"An error occurred during pipeline execution: {e}")


if __name__ == "__main__":
    main()
