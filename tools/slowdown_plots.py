#!/usr/bin/env python3
"""
SURF Agent Test Suite Slowdown Analysis

This script analyzes the performance impact of adding the SURF agent to project test suites.
It reads a CSV file containing timing data and creates visualizations showing the slowdown factor.

Expected CSV format:
- 8 columns: project_name, run1, run2, run3, run4, run5, methods_recorded, agent_instances
- 6 rows: 3 projects × 2 variants (without agent, with agent "-surf" suffix)
- Timing values in microseconds
- methods_recorded: number of method signatures recorded by the agent (0 for baseline)
- agent_instances: number of agent instances initialized (0 for baseline)

Usage: python slowdown.py <path_to_csv_file>
"""

import argparse
import statistics
import sys
from pathlib import Path
from typing import Dict

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

TICKS_TO_SECONDS = 0.000_000_1
TICKS_TO_MILLISECONDS = 0.000_1


def read_timing_data(csv_path: str) -> pd.DataFrame:
    """
    Read timing data from CSV file.

    Args:
        csv_path: Path to the CSV file

    Returns:
        DataFrame with timing data

    Raises:
        FileNotFoundError: If CSV file doesn't exist
        ValueError: If CSV format is invalid
    """
    if not Path(csv_path).exists():
        raise FileNotFoundError(f"CSV file not found: {csv_path}")

    try:
        df = pd.read_csv(csv_path)

        # Validate structure - now expecting 8 columns
        if df.shape[1] != 8:
            raise ValueError(f"Expected 8 columns, got {df.shape[1]}")

        if df.shape[0] != 6:
            raise ValueError(f"Expected 6 rows, got {df.shape[0]}")

        # Set column names if not present
        if df.columns[0] != "project_name":
            df.columns = ["project_name", "run1", "run2", "run3", "run4", "run5", "methods_recorded", "agent_instances"]

        return df

    except Exception as e:
        raise ValueError(f"Error reading CSV file: {e}")


def parse_timing_data(df: pd.DataFrame) -> Dict[str, Dict[str, Dict]]:
    """
    Parse timing data and organize by project and variant.

    Args:
        df: DataFrame with timing data

    Returns:
        Dictionary organized as {project_name: {'baseline': {...}, 'surf': {...}}}
        Each variant contains: timing_values, methods_recorded, agent_instances
    """
    projects = {}

    for _, row in df.iterrows():
        project_name = row["project_name"]
        timing_values = [float(row[f"run{i}"]) for i in range(1, 6)]
        methods_recorded = int(row["methods_recorded"])
        agent_instances = int(row["agent_instances"])

        variant_data = {
            "timing_values": timing_values,
            "methods_recorded": methods_recorded,
            "agent_instances": agent_instances,
        }

        if project_name.endswith("-surf"):
            base_name = project_name[:-5]  # Remove '-surf' suffix
            if base_name not in projects:
                projects[base_name] = {}
            projects[base_name]["surf"] = variant_data
        else:
            if project_name not in projects:
                projects[project_name] = {}
            projects[project_name]["baseline"] = variant_data

    # Validate that each project has both baseline and surf data
    for project, data in projects.items():
        if "baseline" not in data or "surf" not in data:
            raise ValueError(f"Project '{project}' missing baseline or surf data")

    return projects


def calculate_slowdown_metrics(projects: Dict[str, Dict[str, Dict]]) -> Dict[str, Dict[str, float]]:
    """
    Calculate slowdown metrics and overhead analysis for each project.

    Args:
        projects: Timing data organized by project with additional metrics

    Returns:
        Dictionary with comprehensive slowdown and overhead metrics for each project
    """
    metrics = {}

    for project, data in projects.items():
        baseline_times = data["baseline"]["timing_values"]
        surf_times = data["surf"]["timing_values"]
        methods_recorded = data["surf"]["methods_recorded"]
        agent_instances = data["surf"]["agent_instances"]

        # Calculate means
        baseline_mean = statistics.mean(baseline_times)
        surf_mean = statistics.mean(surf_times)

        # Calculate slowdown factor (how many times slower)
        slowdown_factor = surf_mean / baseline_mean

        # Calculate absolute difference in milliseconds
        absolute_diff_ms = (surf_mean - baseline_mean) * TICKS_TO_MILLISECONDS

        # Calculate percentage increase
        percentage_increase = ((surf_mean - baseline_mean) / baseline_mean) * 100

        # Calculate overhead analysis
        total_overhead_us = surf_mean - baseline_mean
        overhead_per_method = total_overhead_us / methods_recorded if methods_recorded > 0 else 0
        overhead_per_agent = total_overhead_us / agent_instances if agent_instances > 0 else 0

        metrics[project] = {
            "baseline_mean": baseline_mean,
            "surf_mean": surf_mean,
            "slowdown_factor": slowdown_factor,
            "absolute_diff_ms": absolute_diff_ms,
            "percentage_increase": percentage_increase,
            "baseline_std": statistics.stdev(baseline_times),
            "surf_std": statistics.stdev(surf_times),
            "methods_recorded": methods_recorded,
            "agent_instances": agent_instances,
            "total_overhead_us": total_overhead_us,
            "overhead_per_method_us": overhead_per_method,
            "overhead_per_agent_us": overhead_per_agent,
        }

    return metrics


def create_slowdown_visualization(
    projects: Dict[str, Dict[str, Dict]], metrics: Dict[str, Dict[str, float]], output_path: str | None = None
) -> None:
    """
    Create comprehensive visualization of slowdown analysis.

    Args:
        projects: Raw timing data
        metrics: Calculated slowdown metrics
        output_path: Optional path to save the figure
    """
    # Set modern style
    plt.style.use("seaborn-v0_8-whitegrid")
    plt.rcParams["font.family"] = "sans-serif"
    plt.rcParams["font.sans-serif"] = ["Arial", "DejaVu Sans", "Liberation Sans"]

    project_names = list(projects.keys())
    # Pastel colors - more muted and readable
    pastel_colors = ["#a8d8ea", "#bae1ba", "#ffb3ba"]  # Pastel blue, green, pink

    # Convert ticks to seconds for display
    baseline_means_seconds = [metrics[p]["baseline_mean"] * TICKS_TO_SECONDS for p in project_names]
    surf_means_seconds = [metrics[p]["surf_mean"] * TICKS_TO_SECONDS for p in project_names]

    # Convert standard deviations to seconds for error bars
    baseline_stds_seconds = [metrics[p]["baseline_std"] * TICKS_TO_SECONDS for p in project_names]
    surf_stds_seconds = [metrics[p]["surf_std"] * TICKS_TO_SECONDS for p in project_names]

    # Create first plot: execution times
    fig1, ax1 = plt.subplots(figsize=(10, 6))

    x = np.arange(len(project_names))
    width = 0.35

    bars1 = ax1.bar(
        x - width / 2,
        baseline_means_seconds,
        width,
        yerr=baseline_stds_seconds,
        label="Baseline",
        color="#bae1ba",
        edgecolor="white",
        linewidth=1.2,
        capsize=3,
        error_kw={"elinewidth": 0.8, "capthick": 0.8, "ecolor": "#666666", "alpha": 0.7},
    )
    bars2 = ax1.bar(
        x + width / 2,
        surf_means_seconds,
        width,
        yerr=surf_stds_seconds,
        label="With SURF Agent",
        color="#a8d8ea",
        edgecolor="white",
        linewidth=1.2,
        capsize=3,
        error_kw={"elinewidth": 0.8, "capthick": 0.8, "ecolor": "#666666", "alpha": 0.7},
    )

    ax1.set_ylabel("Mean Execution Time (seconds)", fontsize=12, fontweight="medium")
    # ax1.set_title("Mean Test Suite Execution Times with Standard Deviation", fontsize=14, fontweight="bold", pad=20)
    ax1.set_xticks(x)
    ax1.set_xticklabels(project_names, fontsize=11)

    # Simplified legend styling - remove 3D effects
    legend = ax1.legend(frameon=True, fancybox=False, shadow=False, fontsize=11)
    legend.get_frame().set_facecolor("white")
    legend.get_frame().set_alpha(0.9)

    # Remove grid lines for cleaner look
    ax1.grid(False)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.spines["left"].set_color("#cccccc")
    ax1.spines["bottom"].set_color("#cccccc")

    # Add value labels on bars with better formatting, accounting for error bars
    for bar, value, std in zip(bars1, baseline_means_seconds, baseline_stds_seconds):
        height = bar.get_height()
        # Position label above the error bar
        label_y = height + std + height * 0.02
        ax1.text(
            bar.get_x() + bar.get_width() / 2.0,
            label_y,
            f"{value:.1f}s",
            ha="center",
            va="bottom",
            fontsize=10,
            fontweight="medium",
        )
    for bar, value, std in zip(bars2, surf_means_seconds, surf_stds_seconds):
        height = bar.get_height()
        # Position label above the error bar
        label_y = height + std + height * 0.02
        ax1.text(
            bar.get_x() + bar.get_width() / 2.0,
            label_y,
            f"{value:.1f}s",
            ha="center",
            va="bottom",
            fontsize=10,
            fontweight="medium",
        )

    plt.tight_layout()

    # Save first plot
    if output_path:
        base_path = output_path.rsplit(".", 1)[0] if "." in output_path else output_path
        execution_time_path = f"{base_path}_execution_times.png"
        plt.savefig(execution_time_path, dpi=300, bbox_inches="tight", facecolor="white")
        print(f"Execution times plot saved to: {execution_time_path}")

    plt.show()

    # Create second plot: slowdown factors
    fig2, ax2 = plt.subplots(figsize=(10, 6))

    slowdown_factors = [metrics[p]["slowdown_factor"] for p in project_names]
    bars = ax2.bar(project_names, slowdown_factors, color=pastel_colors, edgecolor="white", linewidth=1.2)

    # Add horizontal reference line with contrasting color
    ax2.axhline(y=1, color="#d32f2f", linestyle="--", linewidth=2, alpha=0.9, label="No slowdown (1.0×)")

    ax2.set_ylabel("Slowdown Factor (× times slower)", fontsize=12, fontweight="medium")
    # ax2.set_title("SURF Agent Slowdown Factor", fontsize=14, fontweight="bold", pad=20)

    # Simplified legend styling - remove 3D effects
    legend = ax2.legend(frameon=True, fancybox=False, shadow=False, fontsize=11)
    legend.get_frame().set_facecolor("white")
    legend.get_frame().set_alpha(0.9)

    # Remove grid lines for cleaner look
    ax2.grid(False)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.spines["left"].set_color("#cccccc")
    ax2.spines["bottom"].set_color("#cccccc")

    # Add value labels with better formatting
    for bar, factor in zip(bars, slowdown_factors):
        height = bar.get_height()
        ax2.text(
            bar.get_x() + bar.get_width() / 2.0,
            height + height * 0.01,
            f"{factor:.2f}×",
            ha="center",
            va="bottom",
            fontsize=11,
            fontweight="bold",
        )

    plt.tight_layout()

    # Save second plot
    if output_path:
        base_path = output_path.rsplit(".", 1)[0] if "." in output_path else output_path
        slowdown_factor_path = f"{base_path}_slowdown_factors.png"
        plt.savefig(slowdown_factor_path, dpi=300, bbox_inches="tight", facecolor="white")
        print(f"Slowdown factors plot saved to: {slowdown_factor_path}")

    plt.show()


def print_summary_report(metrics: Dict[str, Dict[str, float]]) -> None:
    """
    Print a detailed summary report of the slowdown analysis.

    Args:
        metrics: Calculated slowdown metrics
    """
    print("\n" + "=" * 80)
    print("SURF AGENT PERFORMANCE IMPACT SUMMARY REPORT")
    print("=" * 80)

    for project, data in metrics.items():
        print(f"\n📊 PROJECT: {project.upper()}")
        print("-" * 50)
        print(
            f"Baseline execution time:     {data['baseline_mean'] * TICKS_TO_MILLISECONDS:.3f} ± "
            f"{data['baseline_std'] * TICKS_TO_MILLISECONDS:.3f} ms"
        )
        print(
            f"SURF agent execution time:   {data['surf_mean'] * TICKS_TO_MILLISECONDS:.3f} ± "
            f"{data['surf_std'] * TICKS_TO_MILLISECONDS:.3f} ms"
        )
        print(f"Slowdown factor:             {data['slowdown_factor']:.2f}×")
        print(f"Absolute difference:         +{data['absolute_diff_ms']:.1f} ms")
        print(f"Percentage increase:         +{data['percentage_increase']:.1f}%")
        print(f"Methods recorded:            {data['methods_recorded']:,}")
        print(f"Agent instances:             {data['agent_instances']}")
        print(f"Overhead per method:         {data['overhead_per_method_us']:.1f} μs")
        print(f"Overhead per agent:          {data['overhead_per_agent_us']:,.0f} μs")

    # Overall statistics
    all_slowdowns = [data["slowdown_factor"] for data in metrics.values()]
    all_percentages = [data["percentage_increase"] for data in metrics.values()]

    print("\n🔍 OVERALL ANALYSIS")
    print("-" * 50)
    print(f"Average slowdown factor:     {statistics.mean(all_slowdowns):.2f}x")
    print(f"Range of slowdown factors:   {min(all_slowdowns):.2f}x - {max(all_slowdowns):.2f}x")
    print(f"Average percentage increase: +{statistics.mean(all_percentages):.1f}%")
    print(f"Range of percentage increase: +{min(all_percentages):.1f}% - +{max(all_percentages):.1f}%")

    print("\n" + "=" * 80)


def main():
    """Main function to run the slowdown analysis."""
    parser = argparse.ArgumentParser(
        description="Analyze SURF agent test suite performance impact",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Example usage:
  python slowdown.py data/timing_results.csv
  python slowdown.py data/timing_results.csv --output slowdown_analysis.png
        """,
    )
    parser.add_argument("csv_file", help="Path to CSV file with timing data")
    parser.add_argument("--output", "-o", help="Path to save visualization (optional)")

    args = parser.parse_args()

    try:
        # Read and parse data
        print("📁 Reading timing data...")
        df = read_timing_data(args.csv_file)

        print("🔍 Parsing project data...")
        projects = parse_timing_data(df)

        print("📊 Calculating slowdown metrics...")
        metrics = calculate_slowdown_metrics(projects)

        print("📈 Creating visualizations...")
        create_slowdown_visualization(projects, metrics, args.output)

        print_summary_report(metrics)

    except Exception as e:
        print(f"❌ Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
