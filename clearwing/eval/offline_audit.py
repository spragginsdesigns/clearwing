"""Deterministic scoring of exported pass/fail decisions. A failure is positive."""

from typing import Any


def score(labels: dict, reports: list[dict]) -> tuple[dict, int]:
    expected = labels["cases"]
    if not expected or any(v not in ("pass", "fail") for v in expected.values()):
        raise ValueError("Labels must contain pass/fail cases")
    if not reports:
        raise ValueError("Supply at least one report")

    runs: list[dict[str, Any]] = []
    for report in reports:
        observed = report["cases"]
        if report["scope"] != labels["scope"] or observed.keys() - expected.keys():
            raise ValueError("Report scope or case IDs do not match labels")
        counts = dict.fromkeys(("tp", "tn", "fp", "fn", "unknown"), 0)
        for key, truth in expected.items():
            outcome = observed.get(key, "unknown")
            if outcome == "unknown":
                counts["unknown"] += 1
            elif outcome == "fail":
                counts["tp" if truth == "fail" else "fp"] += 1
            elif outcome == "pass":
                counts["tn" if truth == "pass" else "fn"] += 1
            else:
                raise ValueError("Invalid case outcome")
        tp = counts["tp"]
        runs.append(
            {
                "counts": counts,
                "precision": _ratio(tp, tp + counts["fp"]),
                "recall": _ratio(tp, tp + counts["fn"]),
            }
        )

    # Missing observations are neither agreement nor disagreement.
    comparable = 0
    agreed = 0
    if len(reports) > 1:
        for key in expected:
            outcomes = {report["cases"].get(key, "unknown") for report in reports}
            if "unknown" not in outcomes:
                comparable += 1
                agreed += len(outcomes) == 1
    result: dict[str, Any] = {
        "scope": labels["scope"],
        "runs": runs,
        "comparable": comparable,
        "agreement": _ratio(agreed, comparable),
    }
    if any(run["counts"]["unknown"] for run in runs):
        return result, 3
    mismatch = any(run["counts"]["fp"] or run["counts"]["fn"] for run in runs)
    return result, 1 if mismatch else 0


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None
