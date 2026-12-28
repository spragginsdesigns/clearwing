"""Deterministic scoring of exported pass/fail decisions. A failure is positive."""

from typing import Any


def score(labels: dict, reports: list[dict]) -> tuple[dict, int]:
    expected = labels["cases"]
    if not expected or any(v not in ("pass", "fail") for v in expected.values()):
        raise ValueError("Labels must contain pass/fail cases")
    if not reports:
        raise ValueError("Supply at least one report")

    numbers = [report.get("run") for report in reports]
    if any(number is not None for number in numbers):
        if any(type(n) is not int or n < 1 for n in numbers) or len(set(numbers)) != len(numbers):
            raise ValueError("Expected distinct run numbers")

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


def _validate_value(key: str, value: Any) -> None:
    kind, _, name = key.partition(".")
    if not name.strip():
        raise ValueError("Missing case name")
    if kind == "access" and value in ("allow", "deny"):
        return
    if kind == "setting" and isinstance(value, (str, int, bool)):
        return
    raise ValueError("Invalid policy case")


def check(policy: dict, snapshot: dict) -> tuple[dict, int]:
    """Compare exported decisions and settings, without disclosing their values."""
    if policy.get("kind") != "policy" or snapshot.get("kind") != "snapshot":
        raise ValueError("Expected a policy and an independent snapshot")
    if type(snapshot.get("run")) is not int or snapshot["run"] < 1:
        raise ValueError("Missing positive run number")
    expected = policy["cases"]
    actual = snapshot["cases"]
    if not expected or snapshot["scope"] != policy["scope"] or actual.keys() - expected.keys():
        raise ValueError("Invalid or mismatched policy")

    outcomes = {}
    for key, required in expected.items():
        _validate_value(key, required)
        if key not in actual:
            outcomes[key] = "unknown"
            continue
        observed = actual[key]
        _validate_value(key, observed)
        # JSON true must not satisfy an integer requirement of 1.
        matches = type(observed) is type(required) and observed == required
        outcomes[key] = "pass" if matches else "fail"

    counts = {
        status: list(outcomes.values()).count(status) for status in ("pass", "fail", "unknown")
    }
    code = 3 if counts["unknown"] else int(counts["fail"] > 0)
    return {
        "scope": policy["scope"],
        "run": snapshot["run"],
        "cases": outcomes,
        "counts": counts,
    }, code


def _status(history: list[str]) -> str:
    """Classify the last transition without treating missing data as a fix."""
    if "unknown" in history:
        return "unknown"
    if history[-1] == "pass":
        if history[-2] == "fail":
            return "fixed"
        return "still_fixed" if "fail" in history else "unchanged_pass"
    if history[-2] == "fail":
        return "still_failing"
    return "returned" if "fail" in history[:-2] else "new_failure"


def verify(policy: dict, snapshots: list[dict]) -> tuple[dict, int]:
    """Re-evaluate the whole series against a single policy."""
    if len(snapshots) < 2:
        raise ValueError("Need a baseline and a recheck")
    reports = [check(policy, snapshot)[0] for snapshot in snapshots]
    runs = [report["run"] for report in reports]
    if runs != sorted(set(runs)):
        raise ValueError("Supply distinct snapshots in increasing run order")

    history = {key: [report["cases"][key] for report in reports] for key in policy["cases"]}
    statuses = {key: _status(outcomes) for key, outcomes in history.items()}
    code = 3 if "unknown" in statuses.values() else int("fail" in reports[-1]["cases"].values())
    return {"scope": policy["scope"], "runs": runs, "history": history, "statuses": statuses}, code
