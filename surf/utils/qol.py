from typing import TYPE_CHECKING, Any, TypeAlias, TypeVar

if TYPE_CHECKING:
    from _typeshed import SupportsDunderLT, SupportsDunderGT

    SupportsRichComparison: TypeAlias = SupportsDunderLT[Any] | SupportsDunderGT[Any]
    SupportsRichComparisonT = TypeVar("SupportsRichComparisonT", bound=SupportsRichComparison)


def clamp(
    n: "SupportsRichComparisonT", smallest: "SupportsRichComparisonT", largest: "SupportsRichComparisonT"
) -> "SupportsRichComparisonT":
    return max(smallest, min(n, largest))
