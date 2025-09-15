#!/usr/bin/env python3
"""
Hierarchical Extraction Scorer for Method ID Caches

Compares two MethodIdCache instances and provides scoring metrics using
hierarchical partial matching that respects module -> class -> method relationships.
"""

import argparse
import json
import statistics
import sys
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Set, Tuple

from surf.modules.fpm.method_ids.cache import MethodIdCache
from surf.utils.typing import MethodID


class MatchType(Enum):
    """Types of matches between ground truth and candidate method IDs."""

    EXACT = "exact"
    PARTIAL_OVER = "partial_over"
    PARTIAL_UNDER = "partial_under"
    NO_MATCH = "no_match"


class MethodMatch(NamedTuple):
    """Represents a match between ground truth and candidate method IDs."""

    gt_method: str
    candidate_method: str
    match_type: MatchType
    match_score: float


class HierarchicalMethodID(NamedTuple):
    """Structured representation of a method ID for comparison."""

    module_name: str
    class_name: str
    method_name: str

    @classmethod
    def from_method_id(cls, method_id: MethodID) -> "HierarchicalMethodID":
        """Create from a MethodID dict."""
        return cls(
            module_name=method_id.get("module_name", "") or "",
            class_name=method_id.get("class_name", "") or "",
            method_name=method_id.get("method_name", "") or "",
        )

    def specificity_level(self) -> int:
        """Return bitmask representing which fields are present."""
        level = 0
        if self.module_name:
            level |= int(b"001")
        if self.class_name:
            level |= int(b"010")
        if self.method_name:
            level |= int(b"100")
        return level

    def score_match(self, other: "HierarchicalMethodID") -> Tuple[MatchType, float]:
        """Score the match against another HierarchicalMethodID. self is the ground truth."""
        if self == other:
            return (MatchType.EXACT, 1.0)

        if (
            self.module_name.startswith(other.module_name)
            and self.class_name == other.class_name
            and self.method_name == other.method_name
        ):
            return (MatchType.PARTIAL_UNDER, 0.9)

        if self.module_name != other.module_name and not other.module_name.startswith(self.module_name):
            return (MatchType.NO_MATCH, 0.0)

        if self.class_name == other.class_name:
            match_type = (
                MatchType.PARTIAL_OVER
                if other.specificity_level() > self.specificity_level()
                else MatchType.PARTIAL_UNDER
            )
            score = 0.8 if self.class_name else 0.6
            return (match_type, score)

        if self.class_name:
            score = 0.6 if self.method_name == other.method_name else 0.4
            return (MatchType.PARTIAL_UNDER, score)

        return (MatchType.NO_MATCH, 0.0)

    def to_string(self) -> str:
        """Convert to string representation."""
        return f"{self.module_name}::{self.class_name}::{self.method_name}"


class ExtractionScorer:
    """Scores candidate method ID extractions against ground truth."""

    def __init__(self, ground_truth_path: str, candidate_path: str):
        """Initialize with paths to ground truth and candidate cache files."""
        self.ground_truth_cache = MethodIdCache(ground_truth_path)
        self.candidate_cache = MethodIdCache(candidate_path)

        # Load all data from both caches
        self.ground_truth_data = self._load_cache_data(self.ground_truth_cache)
        self.candidate_data = self._load_cache_data(self.candidate_cache)

    def _load_cache_data(self, cache: MethodIdCache) -> Dict[str, List[MethodID]]:
        """Load all method IDs from cache into dictionary keyed by cache ID."""
        data = {}
        for id, _package_name, _language, method_ids, _description, _attempts in cache.get_all():
            data[id] = method_ids
        return data

    def _method_id_to_hierarchical(self, method_id: MethodID) -> HierarchicalMethodID:
        """Convert MethodID to HierarchicalMethodID."""
        return HierarchicalMethodID.from_method_id(method_id)

    def _method_ids_to_hierarchical_set(self, method_ids: List[MethodID]) -> Set[HierarchicalMethodID]:
        """Convert list of MethodIDs to set of HierarchicalMethodID objects."""
        return {self._method_id_to_hierarchical(mid) for mid in method_ids}

    def _find_best_match(
        self, gt_method: HierarchicalMethodID, candidate_methods: Set[HierarchicalMethodID]
    ) -> MethodMatch:
        """Find the best match for a ground truth method among candidates."""
        best_match = None
        best_score = 0.0

        for candidate in candidate_methods:
            match_type, score = gt_method.score_match(candidate)
            if score > best_score:
                best_score = score
                best_match = MethodMatch(
                    gt_method=gt_method.to_string(),
                    candidate_method=candidate.to_string(),
                    match_type=match_type,
                    match_score=score,
                )

        return best_match or MethodMatch(
            gt_method=gt_method.to_string(), candidate_method="", match_type=MatchType.NO_MATCH, match_score=0.0
        )

    def _calculate_metrics(
        self, gt_methods: Set[HierarchicalMethodID], candidate_methods: Set[HierarchicalMethodID]
    ) -> Dict[str, float]:
        """Calculate precision, recall, and F1 with hierarchical partial matching."""
        if not gt_methods and not candidate_methods:
            return {
                "precision": 1.0,
                "recall": 1.0,
                "f1_score": 1.0,
                "weighted_score": 1.0,
                "weighted_precision": 1.0,
                "weighted_recall": 1.0,
                "weighted_f1": 1.0,
                "coverage": 1.0,
                "exact_matches": 0,
                "partial_matches": 0,
                "no_matches": 0,
                "total_gt": 0,
                "total_candidates": 0,
            }

        if not candidate_methods:
            return {
                "precision": 0.0,
                "recall": 0.0,
                "f1_score": 0.0,
                "weighted_score": 0.0,
                "weighted_precision": 0.0,
                "weighted_recall": 0.0,
                "weighted_f1": 0.0,
                "coverage": 0.0,
                "exact_matches": 0,
                "partial_matches": 0,
                "no_matches": len(gt_methods),
                "total_gt": len(gt_methods),
                "total_candidates": 0,
            }

        if not gt_methods:
            return {
                "precision": 0.0,
                "recall": 1.0,
                "f1_score": 0.0,
                "weighted_score": 0.0,
                "weighted_precision": 0.0,
                "weighted_recall": 1.0,
                "weighted_f1": 0.0,
                "coverage": 0.0,
                "exact_matches": 0,
                "partial_matches": 0,
                "no_matches": 0,
                "total_gt": 0,
                "total_candidates": len(candidate_methods),
            }

        # Find best matches for each ground truth method
        matches: List[MethodMatch] = []
        used_candidates: Set[HierarchicalMethodID] = set()

        for gt_method in sorted(gt_methods, key=lambda x: x.specificity_level(), reverse=True):
            best_match = self._find_best_match(gt_method, candidate_methods)
            matches.append(best_match)

            if best_match.match_type != MatchType.NO_MATCH:
                matched_candidate = next(
                    (c for c in candidate_methods if c.to_string() == best_match.candidate_method), None
                )
                if matched_candidate:
                    used_candidates.add(matched_candidate)

        # Calculate metrics
        true_positives = len([m for m in matches if m.match_score > 0])
        false_negatives = len([m for m in matches if m.match_score == 0])
        false_positives = len(candidate_methods) - len(used_candidates)

        precision = (
            true_positives / (true_positives + false_positives) if (true_positives + false_positives) > 0 else 0.0
        )
        recall = true_positives / (true_positives + false_negatives) if (true_positives + false_negatives) > 0 else 0.0
        f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

        # Weighted metrics that account for match quality
        total_possible_score = len(gt_methods)  # Max score if all exact matches
        achieved_score = sum(m.match_score for m in matches)
        weighted_recall = achieved_score / total_possible_score if total_possible_score > 0 else 0.0

        # Weighted precision: quality of predictions made
        total_prediction_score = sum(m.match_score for m in matches if m.match_score > 0)
        weighted_precision = total_prediction_score / len(candidate_methods) if candidate_methods else 0.0

        weighted_f1 = (
            (2 * weighted_precision * weighted_recall) / (weighted_precision + weighted_recall)
            if (weighted_precision + weighted_recall) > 0
            else 0.0
        )

        # Overall weighted score (average match quality)
        weighted_score = achieved_score / len(gt_methods) if gt_methods else 0.0

        # Coverage: fraction of GT methods that have any match
        coverage = (len(gt_methods) - false_negatives) / len(gt_methods) if gt_methods else 0.0

        # Count match types
        exact_matches = sum(1 for m in matches if m.match_type == MatchType.EXACT)
        partial_matches = sum(1 for m in matches if m.match_type in [MatchType.PARTIAL_OVER, MatchType.PARTIAL_UNDER])
        no_matches = sum(1 for m in matches if m.match_type == MatchType.NO_MATCH)

        return {
            "precision": precision,
            "recall": recall,
            "f1_score": f1,
            "weighted_score": weighted_score,
            "weighted_precision": weighted_precision,
            "weighted_recall": weighted_recall,
            "weighted_f1": weighted_f1,
            "coverage": coverage,
            "exact_matches": exact_matches,
            "partial_matches": partial_matches,
            "no_matches": no_matches,
            "total_gt": len(gt_methods),
            "total_candidates": len(candidate_methods),
        }

    def score_individual_entries(self) -> Dict[str, Dict[str, float]]:
        """Score each individual cache entry using hierarchical matching."""
        individual_scores: Dict[str, Dict[str, float]] = {}

        for cache_id in self.ground_truth_data:
            gt_methods = self._method_ids_to_hierarchical_set(self.ground_truth_data[cache_id])
            candidate_methods = self._method_ids_to_hierarchical_set(self.candidate_data.get(cache_id, []))
            metrics = self._calculate_metrics(gt_methods, candidate_methods)
            individual_scores[cache_id] = metrics

        return individual_scores

    def calculate_median(self, individual_scores: Dict[str, Dict[str, float]], key: str) -> float:
        """Calculate the median of a list of float values."""
        values = [scores[key] for scores in individual_scores.values()]
        return statistics.median(values) if values else 0.0

    def score_overall(self) -> Dict[str, float]:
        """Calculate overall scoring metrics across all entries."""
        individual_scores = self.score_individual_entries()

        if not individual_scores:
            return {}

        # Average metrics across all entries, but sum match counts
        metrics_sum: Dict[str, float] = {}
        match_counts = {"exact_matches": 0, "partial_matches": 0, "no_matches": 0}

        for scores in individual_scores.values():
            for key, value in scores.items():
                if key in match_counts:
                    match_counts[key] += int(value)
                else:
                    metrics_sum[key] = metrics_sum.get(key, 0) + value

        # Calculate median metrics for key scores
        median_precision = self.calculate_median(individual_scores, "precision")
        median_recall = self.calculate_median(individual_scores, "recall")
        median_f1 = self.calculate_median(individual_scores, "f1_score")
        weighted_median_precision = self.calculate_median(individual_scores, "weighted_precision")
        weighted_median_recall = self.calculate_median(individual_scores, "weighted_recall")
        weighted_median_f1 = self.calculate_median(individual_scores, "weighted_f1")

        entry_count = len(individual_scores)
        avg_metrics = {key: value / entry_count for key, value in metrics_sum.items()}

        # Calculate coverage
        covered_entries = len([cid for cid in self.ground_truth_data if cid in self.candidate_data])
        coverage = covered_entries / len(self.ground_truth_data) if self.ground_truth_data else 0.0

        avg_metrics.update(
            {
                "median_precision": median_precision,
                "median_recall": median_recall,
                "median_f1": median_f1,
                "weighted_median_precision": weighted_median_precision,
                "weighted_median_recall": weighted_median_recall,
                "weighted_median_f1": weighted_median_f1,
                "coverage": coverage,
                "total_gt_entries": len(self.ground_truth_data),
                "total_candidate_entries": len(self.candidate_data),
                "covered_entries": covered_entries,
                "partial_or_exact_matches": match_counts["exact_matches"] + match_counts["partial_matches"],
                **match_counts,
            }
        )

        return avg_metrics

    def generate_report(self) -> Dict[str, Any]:
        """Generate comprehensive report with individual and overall scores."""
        individual_scores = self.score_individual_entries()
        overall_scores = self.score_overall()

        missing_entries = [cid for cid in self.ground_truth_data if cid not in self.candidate_data]
        extra_entries = [cid for cid in self.candidate_data if cid not in self.ground_truth_data]

        return {
            "overall_scores": overall_scores,
            "individual_scores": individual_scores,
            "missing_entries": missing_entries,
            "extra_entries": extra_entries,
            "summary": {
                "total_comparisons": len(individual_scores),
                "perfect_matches": len([s for s in individual_scores.values() if s["f1_score"] == 1.0]),
                "zero_scores": len([s for s in individual_scores.values() if s["f1_score"] == 0.0]),
            },
        }

    def print_report(self, detailed: bool = False) -> None:
        """Print human-readable report to stdout."""
        report = self.generate_report()
        overall = report["overall_scores"]

        print("=" * 60)
        print("HIERARCHICAL EXTRACTION SCORER REPORT")
        print("=" * 60)

        print("\nOVERALL SCORES:")
        print(f"  Precision:           {overall['precision']:.3f} ({overall['median_precision']:.3f})")
        print(f"  Recall:              {overall['recall']:.3f} ({overall['median_recall']:.3f})")
        print(f"  F1 Score:            {overall['f1_score']:.3f} ({overall['median_f1']:.3f})")
        print(
            f"  Weighted Precision:  {overall['weighted_precision']:.3f} ({overall['weighted_median_precision']:.3f})"
        )
        print(f"  Weighted Recall:     {overall['weighted_recall']:.3f} ({overall['weighted_median_recall']:.3f})")
        print(f"  Weighted F1:         {overall['weighted_f1']:.3f} ({overall['weighted_median_f1']:.3f})")
        print(f"  Weighted Score:      {overall['weighted_score']:.3f}")
        print(f"  Coverage:            {overall['coverage']:.3f}")

        print("\nMATCH BREAKDOWN:")
        print(f"  Partial or Exact Matches: {overall['partial_or_exact_matches']}")
        print(f"  Exact Matches:   {overall['exact_matches']}")
        print(f"  Partial Matches: {overall['partial_matches']}")
        print(f"  No Matches:      {overall['no_matches']}")

        print("\nSUMMARY:")
        summary = report["summary"]
        print(f"  Total comparisons:        {summary['total_comparisons']}")
        print(f"  Perfect matches (F1=1.0): {summary['perfect_matches']}")
        print(f"  Zero scores (F1=0.0):     {summary['zero_scores']}")
        print(f"  Missing entries:          {len(report['missing_entries'])}")
        print(f"  Extra entries:            {len(report['extra_entries'])}")

        if detailed:
            print("\nDETAILED SCORES:")
            for cache_id, scores in report["individual_scores"].items():
                print(f"  {cache_id}:")
                print(
                    f"    Binary:   P={scores['precision']:.3f} "
                    f"R={scores['recall']:.3f} F1={scores['f1_score']:.3f}"
                )
                print(
                    f"    Weighted: P={scores['weighted_precision']:.3f} "
                    f"R={scores['weighted_recall']:.3f} F1={scores['weighted_f1']:.3f}"
                )
                print(f"    Coverage: {scores['coverage']:.3f}, Weighted Score: {scores['weighted_score']:.3f}")
                print(
                    f"    Matches: {scores['exact_matches']} exact, "
                    f"{scores['partial_matches']} partial, {scores['no_matches']} none"
                )

        print("=" * 60)

    def save_report_json(self, output_path: str) -> None:
        """Save detailed report as JSON file."""
        report = self.generate_report()
        with open(output_path, "w") as f:
            json.dump(report, f, indent=2)
        print(f"Report saved to: {output_path}")

    def close(self) -> None:
        """Close database connections."""
        self.ground_truth_cache.close()
        self.candidate_cache.close()


def main() -> None:
    """Main function for command-line usage."""
    parser = argparse.ArgumentParser(
        description="Score candidate method ID extractions against ground truth",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
        "  python extraction_scorer.py ground_truth.db candidate.db\n"
        "  python extraction_scorer.py ground_truth.db candidate.db --detailed\n"
        "  python extraction_scorer.py ground_truth.db candidate.db --output report.json",
    )

    parser.add_argument("ground_truth_path", help="Path to ground truth MethodIdCache database")
    parser.add_argument("candidate_path", help="Path to candidate MethodIdCache database")
    parser.add_argument("--detailed", "-d", action="store_true", help="Show detailed individual scores")
    parser.add_argument("--output", "-o", help="Save detailed report as JSON to specified file")

    args = parser.parse_args()

    # Validate input files
    for path_name, path_value in [("Ground truth", args.ground_truth_path), ("Candidate", args.candidate_path)]:
        if not Path(path_value).exists():
            print(f"Error: {path_name} file not found: {path_value}", file=sys.stderr)
            sys.exit(1)

    try:
        scorer = ExtractionScorer(args.ground_truth_path, args.candidate_path)
        scorer.print_report(detailed=args.detailed)

        if args.output:
            scorer.save_report_json(args.output)

        scorer.close()

    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


def score_all_caches() -> None:
    """Score all caches against the ground truth."""
    ground_truth_path = "C:/dev/SURF/surf/surf/fpm/method_ids/caches/ground_truth.db"
    db_files = list(Path("C:/dev/SURF/surf/surf/fpm/method_ids/caches").glob("*.db"))
    # db_files = [f for f in db_files if f.name != "ground_truth.db"]

    scores: dict[str, dict[str, float]] = {}
    for db_file in db_files:
        print(f"Scoring cache: {db_file.name}")
        try:
            scorer = ExtractionScorer(ground_truth_path, str(db_file))
            scores[db_file.name] = scorer.score_overall()
            scorer.close()
        except Exception as e:
            print(f"Error scoring {db_file.name}: {e}", file=sys.stderr)

    csv_path = "C:/dev/SURF/llm_scores.csv"
    with open(csv_path, "w") as f:
        headers = [
            "cache",
            "precision",
            "recall",
            "f1_score",
            "weighted_precision",
            "weighted_recall",
            "weighted_f1",
            "median_precision",
            "median_recall",
            "median_f1",
            "weighted_median_precision",
            "weighted_median_recall",
            "weighted_median_f1",
            "coverage",
            "partial_or_exact_matches",
            "exact_matches",
            "partial_matches",
            "no_matches",
        ]
        f.write(",".join(headers) + ",prompt" + "\n")
        for cache_name, metrics in scores.items():
            # Extract substring between the last `-` and `_prompt.db`
            prompt = "N/A"
            if "-" in cache_name and "_prompt.db" in cache_name:
                start_idx = cache_name.rfind("-") + 1
                end_idx = cache_name.rfind("_prompt.db")
                if start_idx < end_idx:
                    prompt = cache_name[start_idx:end_idx]

            row = (
                [cache_name]
                + [
                    f"{metrics.get(h, 0):.3f}" if isinstance(metrics.get(h, 0), float) else str(metrics.get(h, 0))
                    for h in headers[1:]
                ]
                + [prompt]
            )
            f.write(",".join(row) + "\n")


if __name__ == "__main__":
    main()
