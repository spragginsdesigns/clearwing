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


def save(path, cases, scope="demo"):
    path.write_text(json.dumps({"scope": scope, "cases": cases}), encoding="utf-8")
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
