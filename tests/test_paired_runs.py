import hashlib
import json

import pytest

from clearwing.eval.paired_runs import compare


def run(root, *, status="completed", outcome="filtered"):
    records = root / "records"
    records.mkdir(parents=True)
    digest = hashlib.sha256(b"quiz").hexdigest()
    case = digest[:12]
    labels = json.dumps({case: {"sha256": digest, "checks": 2, "violations": 0}}).encode()
    (root / "labels.json").write_bytes(labels)
    setup = {
        "versions": {"fork": "a" * 40},
        "order": [case],
        "manifest": hashlib.sha256(labels).hexdigest(),
        "model": "toy",
        "digest": "d" * 64,
        "image": "demo",
        "python": "3.12.3",
        "options": {"temperature": 0, "seed": 230, "num_ctx": 8192, "num_predict": 768},
        "physical_cap": 12,
        "dynamic_cap": 4,
        "total_actions": 200,
    }
    row = {
        "case": case,
        "sha256": digest,
        "status": status,
        "outcome": {"outcome": outcome} if outcome else None,
        "calls": [{"role": "proof_exploration", "valid": True, "output_tokens": 2}],
        "action_counts": {"model_calls": 1, "actions_total": 1, "dynamic_actions": 0},
        "dynamic": [],
        "grade": [{"sha": digest, "checks": 2, "violations": 0, "exit": 0}],
    }
    (records / "setup.json").write_text(json.dumps(setup))
    receipt = records / f"fork-{case}.json"
    receipt.write_text(json.dumps(row))
    return receipt


def test_completed_session_does_not_hide_a_missing_decision(tmp_path):
    left, right = tmp_path / "before", tmp_path / "after"
    run(left, status="incomplete", outcome="missing_proposals")
    run(right)
    result = compare(left, right)
    assert result["before"]["sessions"] == {"incomplete": 1}
    assert result["after"]["sessions"] == {"completed": 1}
    assert result["before"]["responses"] == {"missing_proposals": 1}
    assert result["after"]["responses"] == {"filtered": 1}


@pytest.mark.parametrize("outcome", ["explicit_empty", "filtered", None])
def test_outcomes_are_separate_from_completion(tmp_path, outcome):
    run(tmp_path, outcome=outcome)
    result = compare(tmp_path, tmp_path)
    assert result["before"]["responses"] == {outcome or "unrecorded": 1}


@pytest.mark.parametrize(
    ("metadata", "expected"),
    [
        ({"valid": False}, "invalid_response"),
        ({"output_tokens": 0}, "empty_response"),
        ({"stop": "length"}, "truncated"),
        ({"refusal": True}, "refused"),
    ],
)
def test_legacy_completion_does_not_certify_the_reply(tmp_path, metadata, expected):
    receipt = run(tmp_path, outcome=None)
    row = json.loads(receipt.read_bytes())
    row["calls"][0].update(metadata)
    receipt.write_text(json.dumps(row))
    result = compare(tmp_path, tmp_path)["before"]
    assert result["sessions"] == {"completed": 1}
    assert result["responses"] == {expected: 1}


@pytest.mark.parametrize(
    "change", ["budget", "model", "order", "hash", "grade", "overrun", "missing", "invalid", "type"]
)
def test_incomparable_runs_fail_closed(tmp_path, change):
    left, right = tmp_path / "before", tmp_path / "after"
    run(left)
    receipt = run(right)
    setup = receipt.parent / "setup.json"
    meta, row = json.loads(setup.read_bytes()), json.loads(receipt.read_bytes())
    if change == "budget":
        meta["physical_cap"] += 1
    elif change == "model":
        meta["digest"] = "e" * 64
    elif change == "order":
        meta["order"] *= 2
    elif change == "hash":
        row["sha256"] = "0" * 64
    elif change == "grade":
        row["grade"] = []
    elif change == "overrun":
        row["calls"][0]["output_tokens"] = 769
    elif change == "invalid":
        row["status"] = "unknown"
    elif change == "type":
        row["calls"][0]["valid"] = "false"
    setup.write_text(json.dumps(meta))
    receipt.write_text(json.dumps(row))
    if change == "missing":
        receipt.unlink()
    with pytest.raises((ValueError, FileNotFoundError)):
        compare(left, right)
