"""Paths, names and errors from outside the program are printed literally.

Each case put its text straight into a Rich markup string, so "[slug]" was
dropped as an unknown style tag and "[/slug]" raised MarkupError.
"""

from __future__ import annotations

import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from rich.console import Console

from clearwing.runners.cicd.runner import CICDResult
from clearwing.runners.parallel.executor import ParallelExecutor, TargetResult
from clearwing.ui import llm_activity
from clearwing.ui.cli import CLI
from clearwing.ui.commands import ci, remediate, sessions, setup

DROPPED = "app/[slug]/page"
RAISES = "app/[/slug]/page"


@pytest.fixture(autouse=True)
def _isolate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLEARWING_HOME", str(tmp_path / "home"))
    monkeypatch.setattr("logging.basicConfig", lambda **kwargs: None)
    monkeypatch.chdir(tmp_path)


def _run_cli(*args: str) -> str:
    cli = CLI()
    output = io.StringIO()
    cli.console = Console(file=output, width=300)
    try:
        cli.run(list(args))
    except SystemExit:
        pass  # many commands end by exiting with a status code
    return output.getvalue()


@pytest.mark.parametrize("text", [DROPPED, RAISES])
@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        (["asm", "scan", "TEXT"], "TEXT"),
        (["bench", "compare", "TEXT", "TEXT"], "No such file or directory: 'TEXT'"),
        (["campaign", "run", "TEXT"], "Config error: [Errno 2] No such file or directory: 'TEXT'"),
        (["config", "--set-provider", "TEXT"], "'TEXT' is not a KEY=VALUE pair"),
        (["config", "--set", "a.b", "TEXT"], "Set a.b = TEXT"),
        (["disclose", "verify", "TEXT", "--document", "x"], "No commitments found for TEXT"),
        (["models", "--task", "TEXT"], "TEXT  (unmapped task"),
        (["prestage", "--import", "TEXT"], "loading bundle from TEXT"),
        (["remediate", "policy-init", "TEXT"], "Wrote remediation policy to TEXT"),
        (["report", "TEXT"], "Target TEXT not found in database"),
        (["setup", "--provider", "TEXT"], "unknown provider 'TEXT'"),
        (["sourcehunt", "TEXT", "--watch"], "requires a local git clone path, got 'TEXT'"),
        (["sourcehunt", "TEXT", "--tier-split", "TEXT"], "got 'TEXT'"),
        (["sourcehunt", "x", "--calibrate", "TEXT"], "No verified findings in session TEXT"),
        (["visualize", "--proof", "TEXT"], "TEXT"),
    ],
    ids=lambda value: " ".join(value[:2]) if isinstance(value, list) else "",
)
def test_arguments_and_their_errors(arguments: list[str], expected: str, text: str) -> None:
    printed = _run_cli(*(argument.replace("TEXT", text) for argument in arguments))

    assert expected.replace("TEXT", text) in printed


@pytest.mark.parametrize("text", [DROPPED, RAISES])
def test_ci_error_and_summary(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    class FailingRunner:
        def __init__(self, **kwargs: object) -> None:
            pass

        def run(self) -> CICDResult:
            raise ValueError(f"Target '{text}' is not valid")

    class IncompleteRunner(FailingRunner):
        def run(self) -> CICDResult:
            result = CICDResult(2, text, "quick", [], 1.0, 0.0, 0, text)
            result.incomplete_reason = f"agent error: {text}"
            return result

    monkeypatch.setattr(ci, "CICDRunner", FailingRunner)
    printed = _run_cli("ci", "--target", text)
    assert f"target={text} depth=quick" in printed
    assert f"Error: Target '{text}' is not valid" in printed

    monkeypatch.setattr(ci, "CICDRunner", IncompleteRunner)
    printed = _run_cli("ci", "--target", text)
    assert f"Scan incomplete (agent error: {text})" in printed
    assert f"Output: {text}" in printed


@pytest.mark.parametrize("text", [DROPPED, RAISES])
def test_campaign_plan(tmp_path: Path, text: str) -> None:
    config = {"name": text, "budget": 10, "targets": [{"repo": text, "focus": [text]}]}
    (tmp_path / "campaign.yaml").write_text(json.dumps(config))

    printed = _run_cli("campaign", "run", "campaign.yaml", "--dry-run")

    assert f"Campaign Plan: {text}" in printed
    assert printed.count(text) == 3


def test_campaign_name_may_be_a_number(tmp_path: Path) -> None:
    """YAML reads ``name: 2026`` as an int, which escape() alone rejects."""
    config = {"name": 2026, "budget": 10, "targets": [{"repo": "r"}]}
    (tmp_path / "campaign.yaml").write_text(json.dumps(config))

    assert "Campaign Plan: 2026" in _run_cli("campaign", "run", "campaign.yaml", "--dry-run")


@pytest.mark.parametrize("text", [DROPPED, RAISES])
def test_remediation_finding_id(tmp_path: Path, text: str) -> None:
    output = io.StringIO()
    cli = SimpleNamespace(console=Console(file=output, width=300))
    result = SimpleNamespace(
        finding=SimpleNamespace(id=text), mode="report-only", status="pending", validation=None
    )

    remediate._print_results(cli, [result], tmp_path / text)

    assert output.getvalue().count(text) == 2  # the table cell and the workspace path


@pytest.mark.parametrize("text", [DROPPED, RAISES])
def test_parallel_target(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    def fake_run(executor: ParallelExecutor) -> list[TargetResult]:
        result = TargetResult(target=text, status="completed")
        executor.config.on_target_complete(result)
        return [result]

    monkeypatch.setattr(ParallelExecutor, "run", fake_run)

    assert f"{text}: completed (0 findings" in _run_cli("parallel", "--targets", text)


@pytest.mark.parametrize("text", [DROPPED, RAISES])
def test_session_list(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    session = SimpleNamespace(
        session_id="s1",
        target=text,
        model=f"model {text}",
        status="running",
        start_time=None,
        cost_usd=0.0,
        flags_found=[],
    )
    store = SimpleNamespace(list_sessions=lambda target: [session])
    monkeypatch.setattr(sessions, "SessionStore", lambda: store)

    printed = _run_cli("sessions")

    assert printed.count(text) == 2
    assert f"model {text}" in printed


@pytest.mark.parametrize("text", [DROPPED, RAISES])
def test_setup_config_preview(text: str) -> None:
    output = io.StringIO()
    preset = SimpleNamespace(auth_flow=None, display_name="Custom")

    setup._print_config_preview(Console(file=output, width=300), preset, text, "", f"m {text}")

    assert f"base_url: {text}" in output.getvalue()
    assert f"model: m {text}" in output.getvalue()


@pytest.mark.parametrize("text", [DROPPED, RAISES])
def test_comparison_reports(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    monkeypatch.setattr("clearwing.bench.results.load_result", lambda path: None)
    monkeypatch.setattr("clearwing.bench.results.compare_results", lambda a, b: None)
    monkeypatch.setattr("clearwing.bench.results.format_comparison", lambda c, fmt: text)
    monkeypatch.setattr("clearwing.eval.metrics.load_eval_result", lambda path: None)
    monkeypatch.setattr("clearwing.eval.metrics.format_eval_comparison", lambda r, fmt: text)

    assert text in _run_cli("bench", "compare", "a", "b")
    assert _run_cli("eval", "compare", "a", "b").count(text) == 2


@pytest.mark.parametrize("text", [DROPPED, RAISES])
def test_llm_activity_call_table(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    call = {
        "model": text,
        "ok": True,
        "elapsed_ms": 5,
        "input_tokens": 1,
        "output_tokens": 1,
        "tool_calls": 0,
    }
    totals = {"calls": 1, "failures": 0, "input_tokens": 1, "output_tokens": 1}
    stats = {"totals": totals, "recent": [call]}
    monkeypatch.setattr(llm_activity.native, "recent_call_stats", lambda: stats)
    output = io.StringIO()

    Console(file=output, width=300).print(llm_activity._build_panel())

    assert text in output.getvalue()


def test_emoji_codes_in_a_target_are_not_replaced() -> None:
    """Rich turns ":key:" into an emoji, and escape() does not stop it."""
    cli = CLI()
    cli.console.file = io.StringIO()

    cli.run(["report", "db:key:value"])

    assert "Target db:key:value not found" in cli.console.file.getvalue()
