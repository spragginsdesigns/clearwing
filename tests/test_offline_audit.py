"""The audit commands use only local, synthetic observations."""

import io
import json
from pathlib import Path

import pytest
from rich.console import Console

from clearwing.ui.cli import CLI


def run(*args, code=0):
    output = io.StringIO()
    cli = CLI()
    cli.console = Console(file=output, width=80)
    with pytest.raises(SystemExit) as exit_info:
        cli.run(["audit", *map(str, args)])
    assert exit_info.value.code == code
    return json.loads(output.getvalue())


def save(path, cases, scope="demo", **metadata):
    path.write_text(json.dumps({"scope": scope, "cases": cases, **metadata}), encoding="utf-8")
    return path


def test_labeled_cases():
    root = Path(__file__).parents[1] / "evaluations" / "audit"
    result = run("score", root / "labels.json", root / "first.json", root / "second.json", code=1)
    assert result["runs"][0]["counts"] == {"tp": 1, "tn": 1, "fp": 1, "fn": 1, "unknown": 0}
    assert result["runs"][0]["precision"] == result["runs"][0]["recall"] == 0.5
    assert result["runs"][1]["recall"] == 1
    assert result["agreement"] == 0.5


def test_missing_is_not_a_negative(tmp_path):
    labels = save(tmp_path / "labels", {"a": "fail", "b": "pass"})
    one = save(tmp_path / "one", {"b": "pass"})
    result = run("score", labels, one, code=3)
    assert result["runs"][0]["counts"]["unknown"] == 1
    assert result["runs"][0]["recall"] is None
    assert result["agreement"] is None
    assert run("score", labels, labels)["runs"][0]["precision"] == 1


@pytest.mark.parametrize(
    "bad",
    [
        '{"scope":"demo","cases":{"a":"pass","a":"fail"}}',
        '{"scope":"elsewhere","cases":{"a":"pass"}}',
        '{"scope":"demo","cases":{"extra":"pass"}}',
        '{"scope":"demo","cases":{"a":true}}',
    ],
)
def test_bad_inputs_are_rejected(tmp_path, bad):
    labels = save(tmp_path / "labels", {"a": "pass"})
    path = tmp_path / "bad"
    path.write_text(bad)
    assert "error" in run("score", labels, path, code=2)


def test_policy_decisions_feed_the_scorer(tmp_path):
    root = Path(__file__).parents[1] / "evaluations" / "audit"
    policy = root / "policy.json"
    assert "error" in run("check", policy, policy, code=2)
    report = run("check", policy, root / "before.json", code=1)
    assert report["cases"] == {
        "access.viewer.own.read": "pass",
        "access.viewer.other.read": "fail",
        "setting.audit_logging": "fail",
        "setting.retention_days": "pass",
    }
    assert report["counts"] == {"pass": 2, "fail": 2, "unknown": 0}
    saved = tmp_path / "report"
    saved.write_text(json.dumps(report))
    labels = save(
        tmp_path / "labels",
        {
            "access.viewer.own.read": "pass",
            "access.viewer.other.read": "fail",
            "setting.audit_logging": "fail",
            "setting.retention_days": "pass",
        },
    )
    assert run("score", labels, saved)["runs"][0]["counts"]["tp"] == 2
    assert "error" in run("score", labels, saved, saved, code=2)
    assert run("check", policy, root / "after.json")["counts"]["pass"] == 4


def test_absent_unknown_and_mistyped_settings(tmp_path):
    policy = save(tmp_path / "policy", {"setting.limit": 1, "access.a": "deny"}, kind="policy")
    observed = save(tmp_path / "snapshot", {"setting.limit": True}, kind="snapshot", run=1)
    result = run("check", policy, observed, code=3)
    assert result["cases"] == {"setting.limit": "fail", "access.a": "unknown"}
    for wrong in ({"access.a": "maybe"}, {"setting.unplanned": False}):
        save(observed, wrong, kind="snapshot", run=2)
        assert "error" in run("check", policy, observed, code=2)
    save(observed, {}, scope="other", kind="snapshot", run=3)
    assert "error" in run("check", policy, observed, code=2)


def test_values_do_not_appear_in_output(tmp_path):
    policy = save(tmp_path / "policy", {"setting.mode": "private"}, kind="policy")
    snapshot = save(
        tmp_path / "snapshot", {"setting.mode": "sensitive-value"}, kind="snapshot", run=1
    )
    result = run("check", policy, snapshot, code=1)
    assert "sensitive-value" not in json.dumps(result)


def test_fix_holds_or_returns():
    root = Path(__file__).parents[1] / "evaluations" / "audit"
    files = [root / f"{name}.json" for name in ("policy", "before", "after", "recheck")]
    fixed = run("verify", *files[:3])
    assert fixed["statuses"]["setting.audit_logging"] == "fixed"
    assert fixed["statuses"]["access.viewer.other.read"] == "fixed"
    recheck = run("verify", *files, code=1)
    assert recheck["runs"] == [1, 2, 3]
    assert recheck["statuses"] == {
        "access.viewer.own.read": "unchanged_pass",
        "access.viewer.other.read": "still_fixed",
        "setting.audit_logging": "returned",
        "setting.retention_days": "unchanged_pass",
    }
    assert recheck["history"]["setting.audit_logging"] == ["fail", "pass", "fail"]
    assert "error" in run("verify", *files[:3], files[2], code=2)
    assert "error" in run("verify", files[0], files[2], files[1], code=2)


def test_partial_evidence_cannot_verify_remediation(tmp_path):
    wanted = {"setting.a": True, "setting.b": True, "setting.c": True}
    policy = save(tmp_path / "policy", wanted, kind="policy")
    first = save(
        tmp_path / "one", {**wanted, "setting.a": False, "setting.b": False}, kind="snapshot", run=1
    )
    later = save(tmp_path / "two", {"setting.b": False, "setting.c": False}, kind="snapshot", run=2)
    result = run("verify", policy, first, later, code=3)
    assert result["statuses"] == {
        "setting.a": "unknown",
        "setting.b": "still_failing",
        "setting.c": "new_failure",
    }


def test_latest_pass_does_not_hide_an_evidence_gap(tmp_path):
    policy = save(tmp_path / "policy", {"setting.a": True}, kind="policy")
    series = [
        save(tmp_path / str(i), cases, kind="snapshot", run=i)
        for i, cases in enumerate([{"setting.a": False}, {}, {"setting.a": True}], start=1)
    ]
    result = run("verify", policy, *series, code=3)
    assert result["statuses"]["setting.a"] == "unknown"
