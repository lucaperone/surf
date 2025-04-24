from typing import TYPE_CHECKING, Any, TypeAlias, TypeVar

if TYPE_CHECKING:  # pragma: no cover
    from _typeshed import SupportsDunderGT, SupportsDunderLT

    SupportsRichComparison: TypeAlias = SupportsDunderLT[Any] | SupportsDunderGT[Any]
    SupportsRichComparisonT = TypeVar("SupportsRichComparisonT", bound=SupportsRichComparison)


def clamp(
    n: "SupportsRichComparisonT", smallest: "SupportsRichComparisonT", largest: "SupportsRichComparisonT"
) -> "SupportsRichComparisonT":
    return max(smallest, min(n, largest))
