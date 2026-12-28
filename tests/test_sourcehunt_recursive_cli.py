"""`clearwing sourcehunt --flow recursive` from the command line."""

from __future__ import annotations

import io
from pathlib import Path
from types import SimpleNamespace

import pytest
from rich.console import Console

from clearwing.sourcehunt.runner import SourceHuntRunner
from clearwing.ui.cli import CLI

RESULT = SimpleNamespace(
    status="completed",
    session_id="session-1",
    duration_seconds=1.0,
    files_ranked=1,
    files_hunted=1,
    findings=[],
    verified_findings=[],
    critical_count=0,
    high_count=0,
    reuse_summary="",
    cost_usd=0.0,
    spent_per_tier={},
    output_paths={},
    exit_code=0,
)


@pytest.fixture
def runners(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[SourceHuntRunner]:
    """The real runner is built from the command line; only its run() is replaced."""
    started: list[SourceHuntRunner] = []

    def run(runner: SourceHuntRunner) -> SimpleNamespace:
        started.append(runner)
        return RESULT

    monkeypatch.setenv("CLEARWING_HOME", str(tmp_path / "home"))
    # sourcehunt replaces the root log handlers, which would outlive the test.
    monkeypatch.setattr("logging.basicConfig", lambda **kwargs: None)
    monkeypatch.setattr(SourceHuntRunner, "run", run)
    return started


def _run_sourcehunt(repo: Path, *options: str) -> str:
    cli = CLI()
    output = io.StringIO()
    cli.console = Console(file=output, width=200)
    endpoint = ["--base-url", "http://localhost:1/v1", "--api-key", "unused", "--model", "test"]
    with pytest.raises(SystemExit):
        cli.run(["sourcehunt", str(repo), "--output-dir", str(repo / "out"), *endpoint, *options])
    return output.getvalue()


def test_recursive_flow_starts(tmp_path: Path, runners: list[SourceHuntRunner]) -> None:
    output = _run_sourcehunt(tmp_path, "--flow", "recursive")

    assert "Error" not in output
    assert [runner._flow for runner in runners] == ["recursive"]


def test_legacy_flow_still_gets_its_tier_split(
    tmp_path: Path, runners: list[SourceHuntRunner]
) -> None:
    _run_sourcehunt(tmp_path, "--tier-split", "60/30/10")

    (runner,) = runners
    assert runner.tier_budget.tier_a_fraction == pytest.approx(0.6)


@pytest.mark.parametrize(
    "options",
    [("--tier-split", "60/30/10"), ("--skip-tier-c",)],
    ids=["tier-split", "skip-tier-c"],
)
def test_recursive_flow_refuses_tier_options(
    tmp_path: Path, runners: list[SourceHuntRunner], options: tuple[str, ...]
) -> None:
    """A split that is silently ignored would look as if it were in effect."""
    output = _run_sourcehunt(tmp_path, "--flow", "recursive", *options)

    assert "do not apply to --flow recursive" in output
    assert runners == []


def test_recursive_flow_refuses_a_budget(tmp_path: Path, runners: list[SourceHuntRunner]) -> None:
    output = _run_sourcehunt(tmp_path, "--flow", "recursive", "--budget", "5")

    assert "recursive flow is budget-free" in output
    assert runners == []
