#!/usr/bin/env python3
"""
SURF Severity Remapping Visualization

This script analyzes the impact of SURF's severity remapping by reading CSV data
containing severity counts for different projects before and after SURF processing.
It creates a stacked bar plot showing the distribution of findings by severity level.

Expected CSV format:
- 6 columns: project_name, critical, high, medium, low, info
- 6 rows: 3 projects × 2 variants (original, SURF remapped with "-surf" suffix)
- Severity counts as integers

Usage: python remap_plot.py <path_to_csv_file>
"""

import argparse
import sys
import statistics
from pathlib import Path
from typing import Any, Dict, List, Tuple

import matplotlib
from matplotlib.patches import Patch

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd


def read_severity_data(csv_path: str) -> pd.DataFrame:
    """
    Read severity remapping data from CSV file.

    Args:
        csv_path: Path to the CSV file

    Returns:
        DataFrame with severity data

    Raises:
        FileNotFoundError: If CSV file doesn't exist
        ValueError: If CSV format is invalid
    """
    if not Path(csv_path).exists():
        raise FileNotFoundError(f"CSV file not found: {csv_path}")

    try:
        df = pd.read_csv(csv_path)

        # Validate structure - expecting 6 columns
        expected_columns = ["project_name", "critical", "high", "medium", "low", "info"]
        if df.shape[1] != 6:
            raise ValueError(f"Expected 6 columns, got {df.shape[1]}")

        if df.shape[0] != 6:
            raise ValueError(f"Expected 6 rows, got {df.shape[0]}")

        # Set column names if not present
        if list(df.columns) != expected_columns:
            df.columns = expected_columns

        # Validate project names
        expected_projects = ["OpenMRS", "DataHelix", "OWT", "OpenMRS-surf", "DataHelix-surf", "OWT-surf"]
        actual_projects = set(df["project_name"].tolist())
        expected_projects_set = set(expected_projects)

        if actual_projects != expected_projects_set:
            missing = expected_projects_set - actual_projects
            extra = actual_projects - expected_projects_set
            error_msg = f"Project name mismatch."
            if missing:
                error_msg += f" Missing: {missing}."
            if extra:
                error_msg += f" Extra: {extra}."
            raise ValueError(error_msg)

        return df

    except Exception as e:
        raise ValueError(f"Error reading CSV file: {e}")


def parse_severity_data(df: pd.DataFrame) -> Dict[str, Dict[str, Dict[str, int]]]:
    """
    Parse severity data and organize by project and variant.

    Args:
        df: DataFrame with severity data

    Returns:
        Dictionary organized as {project_name: {'original': {...}, 'surf': {...}}}
        Each variant contains severity counts
    """
    projects = {}
    severity_columns = ["critical", "high", "medium", "low", "info"]

    for _, row in df.iterrows():
        project_name = row["project_name"]
        severity_counts = {col: int(row[col]) for col in severity_columns}

        if project_name.endswith("-surf"):
            # Remove -surf suffix to get base project name
            base_project = project_name[:-5]
            if base_project not in projects:
                projects[base_project] = {}
            projects[base_project]["surf"] = severity_counts
        else:
            # Original project data
            if project_name not in projects:
                projects[project_name] = {}
            projects[project_name]["original"] = severity_counts

    # Validate that each project has both original and surf data
    for project, data in projects.items():
        if "original" not in data or "surf" not in data:
            raise ValueError(f"Missing data for project {project}. Need both original and SURF variants.")

    return projects


def calculate_severity_metrics(projects: Dict[str, Dict[str, Dict[str, int]]]) -> Dict[str, Dict[str, Any]]:
    """
    Calculate metrics for severity remapping analysis.

    Args:
        projects: Severity data organized by project

    Returns:
        Dictionary with comprehensive metrics for each project
    """
    metrics = {}
    severity_levels = ["critical", "high", "medium", "low", "info"]

    for project, data in projects.items():
        original_counts = data["original"]
        surf_counts = data["surf"]

        # Calculate totals
        original_total = sum(original_counts.values())
        surf_total = sum(surf_counts.values())

        # Calculate high-priority findings (critical + high)
        original_high_priority = original_counts["critical"] + original_counts["high"]
        surf_high_priority = surf_counts["critical"] + surf_counts["high"]

        # Calculate changes in each severity level
        severity_changes = {}
        for severity in severity_levels:
            change = surf_counts[severity] - original_counts[severity]
            severity_changes[f"{severity}_change"] = change

        # Calculate percentage changes for high-priority findings
        high_priority_change = surf_high_priority - original_high_priority
        high_priority_pct_change = (
            (high_priority_change / original_high_priority * 100) if original_high_priority > 0 else 0
        )

        metrics[project] = {
            "original_total": original_total,
            "surf_total": surf_total,
            "original_high_priority": original_high_priority,
            "surf_high_priority": surf_high_priority,
            "high_priority_change": high_priority_change,
            "high_priority_pct_change": high_priority_pct_change,
            **severity_changes,
        }

    return metrics


def create_severity_visualization(
    projects: Dict[str, Dict[str, Dict[str, int]]], metrics: Dict[str, Dict[str, Any]], output_path: str | None = None
) -> None:
    """
    Create percentage-based stacked bar plot visualization of severity remapping.

    Args:
        projects: Raw severity data
        metrics: Calculated metrics
        output_path: Optional path to save the figure
    """
    # Set modern style consistent with other tools
    plt.style.use("seaborn-v0_8-whitegrid")
    plt.rcParams["font.family"] = "sans-serif"
    plt.rcParams["font.sans-serif"] = ["Arial", "DejaVu Sans", "Liberation Sans"]

    # Define colors for each severity level (from most severe to least severe)
    severity_colors = {
        "critical": "#982a23",
        "high": "#ba582b",
        "medium": "#c6842d",
        "low": "#f5dd61",
        "info": "#b1b1b1",
    }

    severity_levels = ["info", "low", "medium", "high", "critical"]
    project_names = list(projects.keys())

    # Calculate positions for bars with spacing
    bar_width = 0.35
    spacing = 0.075  # Space between the two bars of each project
    group_spacing = 0.3  # Space between projects

    # Create positions for each bar
    x_positions = []
    for i in range(len(project_names)):
        base_pos = i * (2 * bar_width + spacing + group_spacing)
        x_positions.append([base_pos, base_pos + bar_width + spacing])

    # Flatten positions for easier indexing
    all_positions = [pos for pair in x_positions for pos in pair]

    # Prepare percentage data for stacked bar plot
    original_percentages = {severity: [] for severity in severity_levels}
    surf_percentages = {severity: [] for severity in severity_levels}

    for project in project_names:
        original_total = metrics[project]["original_total"]
        surf_total = metrics[project]["surf_total"]

        for severity in severity_levels:
            original_count = projects[project]["original"][severity]
            surf_count = projects[project]["surf"][severity]

            original_pct = (original_count / original_total * 100) if original_total > 0 else 0
            surf_pct = (surf_count / surf_total * 100) if surf_total > 0 else 0

            original_percentages[severity].append(original_pct)
            surf_percentages[severity].append(surf_pct)

    # Create the plot
    fig, ax = plt.subplots(figsize=(10, 6))

    # Create stacked bars for original data
    bottom_original = np.zeros(len(project_names))
    for severity in severity_levels:
        original_positions = [x_positions[i][0] for i in range(len(project_names))]
        bars = ax.bar(
            original_positions,
            original_percentages[severity],
            bar_width,
            bottom=bottom_original,
            color=severity_colors[severity],
            # edgecolor="white",
            # linewidth=1,
        )

        # Add percentage labels for segments > 5%
        for i, (bar, pct) in enumerate(zip(bars, original_percentages[severity])):
            if pct > 5:  # Only label if segment is large enough
                height = bar.get_height()
                y_pos = bottom_original[i] + height / 2
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    y_pos,
                    f"{pct:.0f}%",
                    ha="center",
                    va="center",
                    fontsize=9,
                    fontweight="medium",
                    color="white" if severity in ["critical", "high", "medium"] else "black",
                )

        bottom_original += original_percentages[severity]

    # Create stacked bars for SURF data
    bottom_surf = np.zeros(len(project_names))
    for severity in severity_levels:
        surf_positions = [x_positions[i][1] for i in range(len(project_names))]
        bars = ax.bar(
            surf_positions,
            surf_percentages[severity],
            bar_width,
            bottom=bottom_surf,
            color=severity_colors[severity],
            # edgecolor="white",
            # linewidth=1,
        )

        # Add percentage labels for segments > 5%
        for i, (bar, pct) in enumerate(zip(bars, surf_percentages[severity])):
            if pct > 5:  # Only label if segment is large enough
                height = bar.get_height()
                y_pos = bottom_surf[i] + height / 2
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    y_pos,
                    f"{pct:.0f}%",
                    ha="center",
                    va="center",
                    fontsize=9,
                    fontweight="medium",
                    color="white" if severity in ["critical", "high", "medium"] else "black",
                )

        bottom_surf += surf_percentages[severity]

    # Customize the plot
    ax.set_ylabel("Percentage of Findings (%)", fontsize=12, fontweight="medium")
    # ax.set_title(
    #     "Security Finding Severity Distribution: Original vs SURF Remapped", fontsize=14, fontweight="bold", pad=20
    # )
    ax.set_ylim(0, 100)

    # Create custom x-axis labels
    # Add "Original" and "Remapped" labels for each project group
    for i in range(len(project_names)):
        # Position labels at the center of each bar
        ax.text(x_positions[i][0], -2, "Original", ha="center", va="top", fontsize=10, fontweight="medium")
        ax.text(x_positions[i][1], -2, "Remapped", ha="center", va="top", fontsize=10, fontweight="medium")

    # Add project names below - centered between the two bars of each project
    for i, project in enumerate(project_names):
        project_center = (x_positions[i][0] + x_positions[i][1]) / 2
        ax.text(project_center, -7, project, ha="center", va="top", fontsize=12, fontweight="bold")

    ax.set_xticks([])
    ax.set_ylim(0, 100)

    severity_legend = [
        Patch(facecolor=severity_colors[sev], label=sev.capitalize()) for sev in reversed(severity_levels)
    ]
    ax.legend(
        handles=severity_legend,
        title="Severity Levels",
        loc="upper left",
        bbox_to_anchor=(1.02, 1),
        frameon=True,
        fancybox=False,
        shadow=False,
        fontsize=11,
    )

    # Clean up styling
    ax.grid(True, alpha=0.3, axis="y")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#cccccc")
    ax.spines["bottom"].set_visible(False)  # Hide bottom spine since we have custom labels

    # Extend the plot area to accommodate custom labels
    ax.set_xlim(-0.2, max([max(pair) for pair in x_positions]) + 0.2)

    plt.tight_layout()

    # Save the plot
    if output_path:
        plt.savefig(output_path, dpi=300, bbox_inches="tight", facecolor="white")
        print(f"Severity remapping plot saved to: {output_path}")

    # Only show if in interactive environment
    try:
        plt.show()
    except Exception:
        # If show fails (e.g., no display), that's fine - the plot was saved if output_path was provided
        pass


def print_summary_report(projects: Dict[str, Dict[str, Dict[str, int]]], metrics: Dict[str, Dict[str, Any]]) -> None:
    """
    Print a detailed summary report of the severity remapping analysis.

    Args:
        projects: Raw severity data
        metrics: Calculated metrics
    """
    print("\n" + "=" * 80)
    print("SURF SEVERITY REMAPPING SUMMARY REPORT")
    print("=" * 80)

    severity_levels = ["critical", "high", "medium", "low", "info"]

    for project, data in projects.items():
        print(f"\n📊 PROJECT: {project.upper()}")
        print("-" * 50)

        original = data["original"]
        surf = data["surf"]
        project_metrics = metrics[project]

        print(f"Total findings - Original: {project_metrics['original_total']}, SURF: {project_metrics['surf_total']}")
        print(f"High-priority findings (Critical + High):")
        print(f"  Original: {project_metrics['original_high_priority']}")
        print(f"  SURF: {project_metrics['surf_high_priority']}")
        print(
            f"  Change: {project_metrics['high_priority_change']:+d} ({project_metrics['high_priority_pct_change']:+.1f}%)"
        )

        print(f"\nSeverity breakdown:")
        for severity in severity_levels:
            change = surf[severity] - original[severity]
            print(f"  {severity.capitalize():>8}: {original[severity]:>3} → {surf[severity]:>3} ({change:+d})")

    # Overall statistics
    all_projects = list(projects.keys())
    total_original_high_priority = sum(metrics[p]["original_high_priority"] for p in all_projects)
    total_surf_high_priority = sum(metrics[p]["surf_high_priority"] for p in all_projects)
    total_high_priority_change = total_surf_high_priority - total_original_high_priority
    total_high_priority_pct_change = (
        (total_high_priority_change / total_original_high_priority * 100) if total_original_high_priority > 0 else 0
    )

    print(f"\n🔍 OVERALL ANALYSIS")
    print("-" * 50)
    print(f"Total high-priority findings across all projects:")
    print(f"  Original: {total_original_high_priority}")
    print(f"  SURF: {total_surf_high_priority}")
    print(f"  Overall change: {total_high_priority_change:+d} ({total_high_priority_pct_change:+.1f}%)")

    # Calculate severity-specific totals
    print(f"\nSeverity-specific changes across all projects:")
    for severity in severity_levels:
        total_original = sum(projects[p]["original"][severity] for p in all_projects)
        total_surf = sum(projects[p]["surf"][severity] for p in all_projects)
        total_change = total_surf - total_original
        print(f"  {severity.capitalize():>8}: {total_original:>3} → {total_surf:>3} ({total_change:+d})")

    print("\n" + "=" * 80)


def main():
    """Main function to run the severity remapping analysis."""
    parser = argparse.ArgumentParser(
        description="Analyze SURF severity remapping impact",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Example usage:
  python remap_plot.py data/severity_counts.csv
  python remap_plot.py data/severity_counts.csv --output severity_analysis.png
        """,
    )
    parser.add_argument("csv_file", help="Path to CSV file with severity data")
    parser.add_argument("--output", "-o", help="Path to save visualization (optional)")

    args = parser.parse_args()

    try:
        # Read and process data
        print("Reading severity remapping data...")
        df = read_severity_data(args.csv_file)

        print(f"Loaded severity data for {len(df)} project variants")

        # Parse and organize data
        projects = parse_severity_data(df)
        print(f"Analyzed {len(projects)} projects with original and SURF variants")

        # Calculate metrics
        metrics = calculate_severity_metrics(projects)

        # Create visualization
        print("Creating severity remapping visualization...")
        create_severity_visualization(projects, metrics, args.output)

        # Print summary report
        print_summary_report(projects, metrics)

    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
