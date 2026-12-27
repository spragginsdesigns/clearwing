# Compare the same cases before changing the default workflow

An increase from two successes to four can hide the loss of both earlier
successes. Reviewers need to see which cases changed and whether the two
workflows had the same inputs. This change uses saved evaluation data only.

## Approaches

- **Extend the existing baseline and cutover commands (chosen).** CI and
  reviewers see the same decision, with the cases behind it. Existing
  aggregate-only baselines must be rebuilt from saved observations.
- A separate report would leave CI able to pass an unmatched comparison.
- Checking only the totals would still hide losses behind gains.

## Decision and review

Keep all four release thresholds. Frontier recall and pooled precision
must hold steady or improve. Local recall must gain at least ten percentage
points, including exactly ten. Mean cost may rise to 1.25 times its old
value. Use the counts for the recall comparison.

Compare legacy with proof separately for each model tier. Show the case,
replicate, model, outcomes and recorded costs in JSON and Markdown. On
positive cases distinguish gains, regressions, retained hits and misses
by both. Keep negative controls separate and flag new false alarms.
Call out losses for review in the terminal even on a passing run. These
warnings do not add a fifth threshold.

Example for ten local cases with four new hits and two lost hits

```text
Local    2/10 -> 4/10    4 gained    2 regressed    0 retained    4 missed by both
Review   sample-00, sample-01
```

## Data and compatibility

Store a compact record for each Level 1 run in the baseline, without
session paths or raw evidence. Pair on case, pinned context, replicate
and tier, requiring the same model within a tier. Reject missing or
duplicate partners and counts inconsistent with the summary. Assisted
levels stay diagnostic. Single-workflow baselines remain useful on their own.

Keep exit 0 for a numeric pass and 1 for a numeric failure. Return 2 with
an explanation and no new decision for an invalid comparison, including
an old baseline that lacks case records. Rebuilding the baseline from the
original plan and observations requires no model calls. Leave discovery,
scoring of individual sessions and the default workflow unchanged.

## Verification

Run the existing CLI with controlled observations. Compare identical
totals with different losses, disjoint cases, missing repeats, changed
inputs, negative controls and improvements below, at and above the
threshold. Check both output files and exit codes. These checks establish
whether the comparison is correct. Measuring model performance requires
actual model runs.
