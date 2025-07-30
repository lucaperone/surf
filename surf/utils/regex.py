def get_effective_prefixes(filter_str: str) -> set[str]:
    # Removes the trailing ".*?"
    prefix_part = filter_str[:-3]

    if prefix_part.startswith("(") and prefix_part.endswith(")\\."):
        inner_content = prefix_part[1:-3]
        if not inner_content:  # Handles "()\..*?" case
            return {""}
        return set(inner_content.split("|"))
    else:
        return {prefix_part}


def is_covered(target_prefixes: set[str], covering_prefixes: set[str]) -> bool:
    if not target_prefixes:
        return True

    for target_prefix in target_prefixes:
        covered = False
        for covering_prefix in covering_prefixes:
            if target_prefix.startswith(covering_prefix):
                covered = True
                break
        if not covered:
            return False
    return True
