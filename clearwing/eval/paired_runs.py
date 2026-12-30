"""Compare two saved toy benchmark packages offline, without rerunning a provider."""

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path


class Incomparable(ValueError):
    """A comparison failure safe to show without printing receipt contents."""


def _read(path: Path) -> dict:
    value = json.loads(path.read_bytes())
    if not isinstance(value, dict):
        raise Incomparable("expected a JSON object")
    return value


def _setup(root: Path) -> tuple[dict, dict]:
    setup = _read(root / "records/setup.json")
    raw = (root / "labels.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != setup["manifest"]:
        raise Incomparable("label manifest hash mismatch")
    labels = json.loads(raw)
    order = setup["order"]
    if not isinstance(order, list) or not isinstance(labels, dict):
        raise Incomparable("invalid case manifest")
    if not order or len(set(order)) != len(order) or set(order) != set(labels):
        raise Incomparable("case list must cover the manifest exactly once")
    if not all(re.fullmatch("[0-9a-f]{12}", key) for key in order):
        raise Incomparable("invalid case ID")
    if not all(setup.get(k) for k in ("model", "digest", "python", "image")):
        raise Incomparable("missing environment identity")
    if not {"temperature", "seed", "num_ctx", "num_predict"} <= setup["options"].keys():
        raise Incomparable("missing sampling parameters")
    limits = [setup["physical_cap"], setup["dynamic_cap"], setup["total_actions"]]
    if any(type(n) is not int or n < 0 for n in [*limits, setup["options"]["num_predict"]]):
        raise Incomparable("invalid limits")
    return setup, labels


def _check_receipt(row: dict, case: str, label: dict, setup: dict) -> None:
    if row["case"] != case or row["sha256"] != label["sha256"]:
        raise Incomparable(f"{case}: source mismatch")
    if len(row["grade"]) != 1:
        raise Incomparable(f"{case}: expected one independent grade")
    grade = row["grade"][0]
    if (grade["exit"], grade["sha"], grade["checks"], grade["violations"]) != (
        0,
        label["sha256"],
        label["checks"],
        label["violations"],
    ):
        raise Incomparable(f"{case}: independent grade mismatch")
    counts = row["action_counts"]
    calls = row["calls"]
    if not isinstance(calls, list) or not isinstance(row["dynamic"], list):
        raise Incomparable(f"{case}: invalid call records")
    if any(type(c["valid"]) is not bool or type(c["output_tokens"]) is not int for c in calls):
        raise Incomparable(f"{case}: invalid call metadata")
    if not (
        len(calls) == counts["model_calls"] <= setup["physical_cap"]
        and 0 <= counts["actions_total"] <= setup["total_actions"]
        and 0 <= counts["dynamic_actions"] <= setup["dynamic_cap"]
        and len(row["dynamic"]) <= setup["dynamic_cap"]
        and all(0 <= c["output_tokens"] <= setup["options"]["num_predict"] for c in calls)
    ):
        raise Incomparable(f"{case}: inconsistent accounting or exceeded budget")
    if row["status"] not in ("completed", "incomplete"):
        raise Incomparable(f"{case}: unknown session status")


def _response(row: dict) -> str:
    # Legacy clients can report completion even when their first reply failed.
    if not row["calls"]:
        return "no_call"
    first = row["calls"][0]
    if first["role"] != "proof_exploration":
        raise Incomparable("missing initial exploration call")
    outcome = (row["outcome"] or {}).get("outcome")
    if first.get("refusal") or first.get("stop") in ("refusal", "content_filter"):
        return "refused"
    if first.get("stop") == "length":
        return "truncated"
    if first["output_tokens"] == 0 or outcome == "empty_response":
        return "empty_response"
    if outcome == "missing_proposals":
        return outcome
    if not first["valid"]:
        return "invalid_response"
    if outcome in ("accepted", "filtered", "explicit_empty"):
        return outcome
    return "unrecorded" if outcome is None else "other"


def _summarize(root: Path, setup: dict, labels: dict, arm: str) -> dict:
    if arm not in ("original", "fork"):
        raise Incomparable("unknown arm")
    if not re.fullmatch("[0-9a-f]{40}", setup["versions"][arm]):
        raise Incomparable("invalid revision")
    sessions, responses = Counter(), Counter()
    calls = 0
    for key in setup["order"]:
        row = _read(root / "records" / f"{arm}-{key}.json")
        _check_receipt(row, key, labels[key], setup)
        sessions[row["status"]] += 1
        responses[_response(row)] += 1
        calls += len(row["calls"])
    return dict(
        revision=setup["versions"][arm], calls=calls, sessions=sessions, responses=responses
    )


def compare(before: Path, after: Path, arm: str = "fork") -> dict:
    left, labels = _setup(before)
    right, _ = _setup(after)
    # Permit only revision differences. New settings must match by default.
    if {**left, "versions": None} != {**right, "versions": None}:
        raise Incomparable("benchmark settings or case order differ")
    return {
        "cases": len(labels),
        "before": _summarize(before, left, labels, arm),
        "after": _summarize(after, right, labels, arm),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--arm", choices=("original", "fork"), default="fork")
    args = parser.parse_args()
    try:
        result = compare(args.before, args.after, args.arm)
    except Incomparable as exc:
        parser.error(str(exc))
    except FileNotFoundError:
        parser.error("missing settings, labels or case receipt")
    except (KeyError, TypeError, AttributeError, OSError, ValueError, IndexError) as exc:
        parser.error(f"cannot compare packages ({type(exc).__name__})")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
