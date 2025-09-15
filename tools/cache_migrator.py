import argparse
import json
import logging
import sys
from datetime import datetime

from surf.core.pipeline_proxy import FakePipelineProxy
from surf.core.report import SurfWarning
from surf.modules.fpm.method_ids.cache import MethodIdCache
from surf.modules.fpm.method_ids.extractors.description_anthropic import (
    DescriptionAnthropicExtractor,
    DescriptionAnthropicExtractorConfig,
)

logging.basicConfig(level=logging.DEBUG, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)


def create_mock_warning(id: str, package_name: str, language: str, description: str) -> SurfWarning:
    return SurfWarning(
        title=f"Warning {id}",
        description=description,
        scanner="CacheMigration",
        date=datetime.now(),
        extra={
            "vuln_id_from_tool": id,
            "packageName": package_name,
            "language": language,
        },
    )


def migrate_cache(source_cache_path: str, target_cache_path: str) -> None:
    """
    Migrate cache data from source to target, re-extracting method IDs.

    Args:
        source_cache_path: Path to the source cache database
        target_cache_path: Path to the target cache database
    """
    logger.info(f"Starting cache migration from {source_cache_path} to {target_cache_path}")

    source_cache = MethodIdCache(source_cache_path)
    target_cache = MethodIdCache(target_cache_path)

    try:
        records = source_cache.get_all()
        logger.info(f"Found {len(records)} records in source cache")

        if not records:
            logger.warning("No records found in source cache")
            return

        pipeline = FakePipelineProxy()

        # Initialize Extractor with target config
        # config = DescriptionLocalExtractorConfig(
        #     local_model_path="C:/dev/SURF/surf/surf/fpm/method_ids/extractors/models/DeepSeek-Coder-V2-Lite-Instruct-Q6_K.gguf",
        #     llama_config={"n_ctx": 0, "n_gpu_layers": -1, "verbose": True},
        # )

        # extractor = DescriptionLocalExtractor(
        #     pipeline=pipeline,
        #     config=config,
        #     cache_path=None,
        #     cache_only=False,
        #     refresh_cache=False,
        #     cache_empty=False,
        # )

        # config = DescriptionGeminiExtractorConfig(
        #     model="gemini-2.5-pro",
        #     thinking=True,
        #     max_retries=3,
        # )

        # extractor = DescriptionGeminiExtractor(
        #     pipeline=pipeline,
        #     config=config,
        #     cache_path=None,
        #     cache_only=False,
        #     refresh_cache=False,
        #     cache_empty=False,
        # )

        config = DescriptionAnthropicExtractorConfig(
            model="claude-opus-4-1-20250805",
        )

        extractor = DescriptionAnthropicExtractor(
            pipeline=pipeline,
            config=config,
            cache_path=None,
            cache_only=False,
            refresh_cache=False,
            cache_empty=False,
        )

        # config = DescriptionOpenaiExtractorConfig(
        #     model="gpt-5-mini",
        # )

        # extractor = DescriptionOpenaiExtractor(
        #     pipeline=pipeline,
        #     config=config,
        #     cache_path=None,
        #     cache_only=False,
        #     refresh_cache=False,
        #     cache_empty=False,
        # )

        successful_migrations = 0
        failed_migrations = 0

        for i, (id, package_name, language, _old_method_ids, description, attempts) in enumerate(records, 1):
            logger.info(f"Processing record {i}/{len(records)}: {id}")
            if target_cache.get(id) is not None:
                logger.info(f"Record {id} already exists in target cache, skipping.")
                continue

            try:
                warning = create_mock_warning(id, package_name, language, description)

                new_method_ids, attempts = extractor._extract(warning)

                method_ids_json = json.dumps(new_method_ids)

                target_cache.set(id, package_name, language, method_ids_json, description, attempts)

                if new_method_ids:
                    logger.info(f"✓ Migrated {id}: {len(new_method_ids)} method IDs extracted")
                else:
                    logger.info(f"✓ Migrated {id}: No method IDs extracted")
                successful_migrations += 1

            except Exception as e:
                logger.error(f"✗ Failed to migrate {id}: {e}")
                failed_migrations += 1

                # Optionally, save empty result to target cache to mark as processed
                target_cache.set(id, package_name, language, "[]", description)

        logger.info(f"Migration completed: {successful_migrations} successful, {failed_migrations} failed")

    finally:
        source_cache.close()
        target_cache.close()
        logger.info("Cache connections closed")


def main() -> None:
    """Main entry point for the script."""
    parser = argparse.ArgumentParser(description="Migrate method ID cache data using DescriptionGeminiExtractor")
    parser.add_argument("source", help="Path to the source cache database")
    parser.add_argument("target", help="Path to the target cache database")

    args = parser.parse_args()

    try:
        migrate_cache(args.source, args.target)
    except KeyboardInterrupt:
        logger.info("Migration interrupted by user")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Migration failed: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
