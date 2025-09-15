# Hierarchical Extraction Scorer Metrics

This document explains the intuition and computation behind each metric used in the hierarchical extraction scorer for evaluating method ID extraction quality.

## Overview

The hierarchical extraction scorer evaluates how well a candidate method ID extraction performs compared to ground truth, using metrics that respect the hierarchical nature of method identifiers (module → class → method) and give appropriate credit for partial matches.

## Match Types

Before diving into metrics, it's important to understand the four types of matches:

### EXACT

All specified fields match exactly.

- **Example**: GT: `com.example::MyClass::myMethod` ↔ Candidate: `com.example::MyClass::myMethod`
- **Score**: 1.0

### PARTIAL_OVER

Candidate provides more specific information than ground truth.

- **Example**: GT: `com.example::::` ↔ Candidate: `com.example::MyClass::myMethod`
- **Score**: 0.6-0.8 (depending on specificity)

### PARTIAL_UNDER

Candidate provides less specific but hierarchically compatible information.

- **Example**: GT: `com.example::MyClass::myMethod` ↔ Candidate: `com.example::MyClass::`
- **Score**: 0.4-0.8 (depending on overlap)

### NO_MATCH

No hierarchical relationship exists (different modules or no overlap).

- **Example**: GT: `com.example::MyClass::myMethod` ↔ Candidate: `com.different::OtherClass::otherMethod`
- **Score**: 0.0

## Core Metrics

### Binary Classification Metrics

These treat any non-zero match as a "positive" result, ignoring match quality.

#### Precision

**Intuition**: Of all the method IDs the candidate system extracted, what fraction correspond to actual ground truth methods?

**Computation**: `True Positives / (True Positives + False Positives)`

Where:

- **True Positives**: Ground truth methods that have any match (score > 0)
- **False Positives**: Candidate methods that don't correspond to any ground truth method

**Example**: If candidate extracts 10 methods, and 8 of them match some ground truth method (even partially), precision = 8/10 = 0.8

#### Recall

**Intuition**: Of all the ground truth methods, what fraction did the candidate system find (even partially)?

**Computation**: `True Positives / (True Positives + False Negatives)`

Where:

- **True Positives**: Ground truth methods that have any match (score > 0)
- **False Negatives**: Ground truth methods with no match (score = 0)

**Example**: If there are 15 ground truth methods, and candidate finds 12 of them (even partially), recall = 12/15 = 0.8

#### F1 Score

**Intuition**: Harmonic mean of precision and recall, balancing both concerns.

**Computation**: `2 × (Precision × Recall) / (Precision + Recall)`

**Why harmonic mean?**: Penalizes extreme values. If either precision or recall is very low, F1 will be low.

### Weighted Classification Metrics

These account for the quality of matches, giving more credit to better matches.

#### Weighted Precision

**Intuition**: Of all the predictions made by the candidate system, what's the average quality?

**Computation**: `Sum of match scores for matched methods / Total candidate methods`

**Example**:

- Candidate extracts 4 methods with scores [1.0, 0.8, 0.6, 0.0]
- Weighted Precision = (1.0 + 0.8 + 0.6 + 0.0) / 4 = 0.6

#### Weighted Recall

**Intuition**: What fraction of the maximum possible score did we achieve?

**Computation**: `Sum of all match scores / Total ground truth methods`

**Example**:

- 5 ground truth methods with achieved scores [1.0, 0.8, 0.6, 0.4, 0.0]
- Weighted Recall = (1.0 + 0.8 + 0.6 + 0.4 + 0.0) / 5 = 0.56

#### Weighted F1

**Intuition**: Harmonic mean of weighted precision and weighted recall.

**Computation**: `2 × (Weighted Precision × Weighted Recall) / (Weighted Precision + Weighted Recall)`

#### Weighted Score

**Intuition**: Average match quality across all ground truth methods. This is the primary quality indicator.

**Computation**: `Sum of all match scores / Total ground truth methods`

**Interpretation**:

- 1.0: Perfect extraction (all exact matches)
- 0.8: Excellent (mostly exact with some high-quality partial)
- 0.6: Good (mix of exact and partial matches)
- 0.4: Fair (mostly partial matches)
- 0.2: Poor (few low-quality partial matches)
- 0.0: Failed (no matches found)

### Coverage Metrics

#### Coverage

**Intuition**: What fraction of ground truth methods received any attention (even poor matches)?

**Computation**: `(Total GT methods - Methods with no match) / Total GT methods`

**Example**: If 20 ground truth methods exist and 3 have no match, coverage = (20-3)/20 = 0.85

**Why important**: Distinguishes between "tried but failed" vs "completely ignored". A system with low weighted score but high coverage might need tuning, while low coverage might indicate missing entire categories.

### Count Metrics

#### Exact Matches

**Intuition**: Number of perfect matches where all fields align exactly.

**Computation**: Count of matches with score = 1.0

#### Partial Matches

**Intuition**: Number of hierarchically compatible but incomplete matches.

**Computation**: Count of matches with 0.0 < score < 1.0

#### No Matches

**Intuition**: Number of ground truth methods that were completely missed.

**Computation**: Count of matches with score = 0.0

## Metric Relationships and Interpretation

### Binary vs Weighted Metrics

- **Binary metrics** answer: "Did we get it right or wrong?"
- **Weighted metrics** answer: "How well did we get it?"

### Key Relationships

1. **Weighted Score ≤ Weighted Recall** (weighted score is same as weighted recall in our implementation)
2. **Coverage ≥ Binary Recall** (coverage counts any match, recall counts good matches)
3. **High coverage + Low weighted score** = Finding things but getting them wrong
4. **Low coverage + High weighted score** = Missing things but getting found things right

### Interpretation Guidelines

#### Excellent Performance (0.8-1.0)

- High exact matches
- Few or no missed methods
- Strong precision and recall

#### Good Performance (0.6-0.8)

- Mix of exact and high-quality partial matches
- Most methods covered
- Acceptable precision/recall balance

#### Fair Performance (0.4-0.6)

- Mostly partial matches
- Reasonable coverage
- May indicate extraction is finding right areas but lacking precision

#### Poor Performance (0.2-0.4)

- Few good matches
- Low-quality partial matches dominate
- Coverage may still be reasonable

#### Failed Performance (0.0-0.2)

- Almost no useful matches
- Low coverage
- System likely not working

## Edge Cases

### Empty Ground Truth

All metrics return perfect scores (1.0) since there's nothing to miss.

### Empty Candidate

- Precision: 0.0 (no predictions made)
- Recall: 0.0 (nothing found)
- Coverage: 0.0 (nothing covered)
- Weighted metrics: 0.0

### No Overlap

When ground truth and candidate have completely different method signatures:

- All binary metrics approach 0.0
- All weighted metrics = 0.0
- Coverage = 0.0

## Practical Usage

### For System Development

1. **Start with Coverage**: Are we finding the right areas?
2. **Check Weighted Score**: Are we getting reasonable quality?
3. **Examine Precision/Recall**: Are we balanced or biased?
4. **Review Match Type Distribution**: Where are the problems?

### For Comparison

- **Weighted F1**: Best single metric for comparing systems
- **Coverage**: Understand completeness differences
- **Match type counts**: Diagnose specific issues

### For Debugging

- Low coverage → Missing entire categories
- High coverage, low weighted score → Recognition problems
- High precision, low recall → Too conservative
- Low precision, high recall → Too aggressive

## Example Scenarios

### Scenario A: Conservative System

- Precision: 0.95, Recall: 0.60
- Coverage: 0.60, Weighted Score: 0.75
- **Interpretation**: Finds fewer methods but gets them very right

### Scenario B: Aggressive System

- Precision: 0.60, Recall: 0.95
- Coverage: 0.95, Weighted Score: 0.65
- **Interpretation**: Finds almost everything but with more errors

### Scenario C: Partial Information System

- Precision: 0.70, Recall: 0.70
- Coverage: 0.85, Weighted Score: 0.55
- **Interpretation**: Good coverage, decent binary performance, but matches are often incomplete

The weighted metrics help distinguish these scenarios and guide improvement efforts.
