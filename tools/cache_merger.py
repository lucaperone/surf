import json
import logging
from typing import List

from surf.modules.fpm.method_ids.cache import MethodIdCache
from surf.utils.typing import MethodID

logger = logging.getLogger(__name__)


def merge_caches(source_cache_paths: list[str], target_cache_path: str) -> None:
    """
    Merges multiple MethodIdCache databases into a single target database.

    Args:
        source_cache_paths: List of paths to source cache databases
        target_cache_path: Path to the target cache database
    """
    logger.info(f"Merging caches from {source_cache_paths} into {target_cache_path}")

    target_cache = MethodIdCache(target_cache_path)

    source_caches = [MethodIdCache(path) for path in source_cache_paths]
    all_records = source_caches[0].get_all()

    for id, package_name, language, _, description, _ in all_records:
        merged_method_ids: List[MethodID] = []
        for source_cache in source_caches:
            m_ids = source_cache.get(id) or []
            if m_ids:
                merged_method_ids.extend(m_ids)

        target_cache.set(
            id=id,
            package_name=package_name,
            language=language,
            method_ids=json.dumps(merged_method_ids),
            description=description,
            attempts=0,
        )


def main() -> None:
    gemini_cache_path = "C:/dev/SURF/surf/surf/fpm/method_ids/caches/Gemini_2.5_pro-thinking-full_prompt.db"
    openai_cache_path = "C:/dev/SURF/surf/surf/fpm/method_ids/caches/OpenAI_gpt-5-full_prompt.db"
    anthropic_cache_path = "C:/dev/SURF/surf/surf/fpm/method_ids/caches/Claude_Opus_4.1-full_prompt.db"
    target_cache_path = "C:/dev/SURF/surf/surf/fpm/method_ids/caches/merged_cache-full_prompt.db"

    merge_caches([gemini_cache_path, openai_cache_path, anthropic_cache_path], target_cache_path)


if __name__ == "__main__":
    main()
