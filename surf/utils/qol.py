from typing import TYPE_CHECKING, Any, Optional, TypeAlias, TypeVar

if TYPE_CHECKING:  # pragma: no cover
    from _typeshed import SupportsDunderGT, SupportsDunderLT

    SupportsRichComparison: TypeAlias = SupportsDunderLT[Any] | SupportsDunderGT[Any]
    SupportsRichComparisonT = TypeVar("SupportsRichComparisonT", bound=SupportsRichComparison)


def clamp(
    n: "SupportsRichComparisonT", smallest: "SupportsRichComparisonT", largest: "SupportsRichComparisonT"
) -> "SupportsRichComparisonT":
    return max(smallest, min(n, largest))


def safe_float_parse(value: Any) -> Optional[float]:
    """Safely parse a value to float, returning None if parsing fails."""
    if value is None:
        return None
    try:
        return float(value)
    except (ValueError, TypeError):
        return None
