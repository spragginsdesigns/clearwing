"""Text that comes from a target is printed literally, not parsed as Rich markup.

Rich drops "[root]" as a style tag and raises MarkupError on "[/etc/passwd]".
"""

from __future__ import annotations

import io
import time
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from rich.console import Console

from clearwing.agent import operator
from clearwing.agent.operator import OperatorConfig, OperatorResult
from clearwing.asm import assets
from clearwing.providers.catalog import preset_by_key
from clearwing.runners.cicd.runner import CICDResult
from clearwing.runners.parallel.executor import ParallelExecutor, TargetResult
from clearwing.sandbox.image_prestage import PreStageResult
from clearwing.sourcehunt import disclosure_workflow
from clearwing.sourcehunt.disclosure_db import DisclosureDB
from clearwing.ui.cli import CLI
from clearwing.ui.commands import ci, interactive, prestage, setup

TARGET = "192.0.2.10"
TARGET_TEXT = "reads [/etc/passwd] as [root]"


def _run_cli(*args: str) -> str:
    cli = CLI()
    output = io.StringIO()
    cli.console = Console(file=output, width=200)
    try:
        cli.run(list(args))
    except SystemExit:
        pass  # ci and operate end by exiting with the result's status code
    return output.getvalue()


def test_ci_prints_finding_descriptions_literally(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeRunner:
        def __init__(self, **kwargs: object) -> None:
            pass

        def run(self) -> CICDResult:
            finding = {"severity": "high", "description": TARGET_TEXT}
            return CICDResult(2, TARGET, "quick", [finding], 1.0, 0.0, 0, None)

    monkeypatch.setattr(ci, "CICDRunner", FakeRunner)

    assert f"[HIGH] {TARGET_TEXT}" in _run_cli("ci", "--target", TARGET)


def test_operate_prints_agent_and_result_text_literally(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeOperator:
        def __init__(self, config: OperatorConfig) -> None:
            self.config = config

        def run(self) -> OperatorResult:
            assert self.config.on_message is not None
            assert self.config.on_escalate is not None
            self.config.on_message("agent", f"message {TARGET_TEXT}")
            self.config.on_escalate(f"question {TARGET_TEXT}")
            return OperatorResult(
                goals=[],
                target=TARGET,
                status="error",
                findings=[{"severity": "high", "description": f"finding {TARGET_TEXT}"}],
                flags_found=[{"flag": f"flag {TARGET_TEXT}"}],
                escalation_question=f"escalation {TARGET_TEXT}",
                error=f"error {TARGET_TEXT}",
            )

    monkeypatch.setattr(operator, "OperatorAgent", FakeOperator)
    # operate replaces the root log handlers, which would outlive this test.
    monkeypatch.setattr("logging.basicConfig", lambda **kwargs: None)
    monkeypatch.setattr("clearwing.ui.commands.operate.Prompt.ask", lambda *args: "")

    printed = _run_cli("operate", "--target", TARGET, "--goal", "test")

    assert f"message {TARGET_TEXT}" in printed
    assert f"question {TARGET_TEXT}" in printed
    assert f"[HIGH] finding {TARGET_TEXT}" in printed
    assert f"flag {TARGET_TEXT}" in printed
    assert f"Escalation: escalation {TARGET_TEXT}" in printed
    assert f"Error: error {TARGET_TEXT}" in printed


def test_asm_list_prints_asset_values_literally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(assets, "_default_db_path", lambda: tmp_path / "assets.db")
    url = "http://example.com/?a[b]=1"
    store = assets.AssetStore()
    store.record_observations("example_com", [assets.Asset("example_com", "url", url)])
    store.close()

    assert url in _run_cli("asm", "list", "example_com")


def test_disclose_prints_finding_text_literally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLEARWING_HOME", str(tmp_path))
    finding = {
        "id": "[f1]",
        # A Next.js route file: the brackets are part of the real path.
        "file": "app/[slug]/page.tsx",
        "line_number": 9,
        "cwe": "[cwe]",
        "severity": "high",
        "description": TARGET_TEXT,
        "crash_evidence": TARGET_TEXT,
        "evidence_level": "root_cause_explained",
        "verified": True,
    }
    db = DisclosureDB()
    db.queue_findings([finding], "https://example.com/[repo]", "session-1")
    db.close()

    queue = _run_cli("disclose", "queue")
    assert "[f1]" in queue
    assert "app/[slug]/page.tsx:9" in queue
    assert "[cwe]" in queue
    assert TARGET_TEXT in _run_cli("disclose", "review", "[f1]")
    assert "Finding [f1] validated." in _run_cli("disclose", "validate", "[f1]")
    sent = _run_cli("disclose", "send", "[f1]")
    assert "Disclosure sent for [f1]." in sent
    assert TARGET_TEXT in sent
    assert "https://example.com/[repo]" in _run_cli("disclose", "status")

    # Alerts start 60 days after the disclosure.
    sixty_one_days_later = time.time() + 61 * 86400
    monkeypatch.setattr(disclosure_workflow.time, "time", lambda: sixty_one_days_later)
    timeline = _run_cli("disclose", "timeline")
    assert "[f1]" in timeline
    assert "https://example.com/[repo]" in timeline


def test_interactive_prints_agent_text_literally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class FakeGraph:
        """Ask for approval, reply once it is given, then fail on the next message."""

        on_text_delta: Callable[[str], None]
        turn = 0

        async def astream(self, *args: object, **kwargs: object) -> AsyncIterator[dict]:
            self.turn += 1
            if self.turn == 2:
                self.on_text_delta(f"reply {TARGET_TEXT}")
            if self.turn == 3:
                raise RuntimeError(TARGET_TEXT)
            yield {}

        def get_state(self, config: object) -> SimpleNamespace:
            waiting = self.turn == 1
            interrupt = SimpleNamespace(value=f"run: {TARGET_TEXT}")
            tasks = [SimpleNamespace(interrupts=[interrupt])] if waiting else []
            return SimpleNamespace(next=waiting, tasks=tasks, values={})

    monkeypatch.setenv("CLEARWING_HOME", str(tmp_path))
    monkeypatch.setattr(interactive, "create_agent", lambda **kwargs: FakeGraph())
    typed = iter(["first", "y", "second", "quit"])
    monkeypatch.setattr("builtins.input", lambda *args: next(typed))

    printed = _run_cli("interactive", "--no-tui", "--api-key", "unused")

    # The approval question goes to Rich's own console, not to the CLI's.
    assert f"APPROVAL REQUIRED: run: {TARGET_TEXT}" in capsys.readouterr().out
    assert f"reply {TARGET_TEXT}" in printed
    assert f"Error: {TARGET_TEXT}" in printed


def test_parallel_prints_scan_errors_literally(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(executor: ParallelExecutor) -> list[TargetResult]:
        result = TargetResult(target=TARGET, status="error", error=TARGET_TEXT)
        executor._results[TARGET] = result
        return [result]

    monkeypatch.setattr(ParallelExecutor, "run", fake_run)

    assert f"Error: {TARGET_TEXT}" in _run_cli("parallel", "--targets", TARGET)


def test_asm_sweep_prints_the_error_literally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        raise RuntimeError(TARGET_TEXT)

    monkeypatch.setenv("CLEARWING_HOME", str(tmp_path))
    monkeypatch.setattr("clearwing.asm.sweep.sweep_scope", fail)

    printed = _run_cli("asm", "sweep", "example.com", "--output-dir", str(tmp_path))

    assert f"Sweep skipped: {TARGET_TEXT}" in printed


@pytest.mark.parametrize(
    "arguments",
    [
        ["sourcehunt-plan", "--ground-truth", "BAD", "--local-model=a", "--frontier-model=b"],
        ["sourcehunt-observe", "--plan", "BAD", "--ground-truth", "BAD", "--session", "a=b"],
        ["sourcehunt-baseline", "--plan", "BAD", "--observations", "BAD"],
        ["sourcehunt-calibrate", "--observations", "BAD_LIST"],
        ["sourcehunt-promote", "--retrospectives", "BAD"],
    ],
    ids=lambda arguments: arguments[0],
)
def test_eval_prints_the_details_of_a_validation_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, arguments: list[str]
) -> None:
    (tmp_path / "BAD").write_text('{"unexpected": 1}')
    (tmp_path / "BAD_LIST").write_text('[{"unexpected": 1}]')
    monkeypatch.chdir(tmp_path)

    printed = _run_cli("eval", *arguments, "--output", "output.json")

    # Pydantic puts what was wrong with the value in brackets.
    assert "[type=" in printed


def test_setup_prints_the_provider_error_literally(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: object) -> None:
        raise RuntimeError(TARGET_TEXT)

    monkeypatch.setattr("clearwing.providers.ProviderManager.get_native_client", fail)
    monkeypatch.setattr("clearwing.llm.native.AsyncLLMClient", lambda **kwargs: fail())
    output = io.StringIO()
    console = Console(file=output, width=200)

    for provider in ("openai", "openai-oauth"):
        preset = preset_by_key(provider)
        assert preset is not None
        setup._run_test_invoke(console, preset, "http://localhost:1/v1", "unused", "test")

    assert output.getvalue().count(f"Test failed: {TARGET_TEXT}") == 2


def test_prestage_prints_docker_output_literally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    build_step = "#1 [internal] load build definition from Dockerfile"
    pins = str(tmp_path / "pins.json")

    def fake_build(self: object, profile: str, base_ref: str, *, on_output: Any) -> None:
        on_output(build_step)

    def fake_export(*args: object, build_fn: Any, on_output: Any, **kwargs: object) -> Any:
        build_fn("c", "gcc")
        on_output(f"bundle {TARGET_TEXT}")
        return SimpleNamespace(entries=[], images_sha256="")

    def fail_import(*args: object, **kwargs: object) -> None:
        raise RuntimeError(TARGET_TEXT)

    monkeypatch.setattr(prestage, "run_prestage", lambda *args, **kwargs: PreStageResult())
    monkeypatch.setattr(
        "clearwing.sandbox.backend.DockerSandboxBackend.build_offline_image", fake_build
    )
    monkeypatch.setattr("clearwing.sandbox.offline_bundle.export_bundle", fake_export)
    monkeypatch.setattr("clearwing.sandbox.offline_bundle.import_bundle", fail_import)

    exported = _run_cli("prestage", "--pin-path", pins, "--export", str(tmp_path))
    assert build_step in exported
    assert f"bundle {TARGET_TEXT}" in exported
    imported = _run_cli("prestage", "--pin-path", pins, "--import", str(tmp_path))
    assert f"Import failed: {TARGET_TEXT}" in imported

    failed = PreStageResult(failed={"c": TARGET_TEXT})
    monkeypatch.setattr(prestage, "run_prestage", lambda *args, **kwargs: failed)
    exported = _run_cli("prestage", "--pin-path", pins, "--export", str(tmp_path))
    assert f"Base pinning failed: {{'c': '{TARGET_TEXT}'}}" in exported
    manifest = SimpleNamespace(pins={"c": SimpleNamespace(build_ref=lambda: "gcc")})
    monkeypatch.setattr(prestage.ImagePinStore, "load", lambda self: manifest)
    assert f"failed: {TARGET_TEXT}" in _run_cli("prestage", "--pin-path", pins)
