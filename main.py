import argparse
from surf.core.config import load_config
from surf.core.pipeline import Pipeline
from surf.utils.typing import ConfigDict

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
    args = parser.parse_args()

    config: ConfigDict = load_config(args.config)
    pipeline = Pipeline(config)
    pipeline.run()

if __name__ == "__main__":
    main()