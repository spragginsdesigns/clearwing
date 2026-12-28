"""sourcehunt prints text from the hunted code and the model literally.

Rich drops "[slug]" as a style tag and raises MarkupError on "[/etc/passwd]".
"""

from __future__ import annotations

import io
import json
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from rich.console import Console

from clearwing.llm import ToolCall
from clearwing.sourcehunt.elaboration import ElaborationAgent
from clearwing.sourcehunt.retro_hunt import RetroHuntResult
from clearwing.sourcehunt.state import ElaborationResult
from clearwing.ui.cli import CLI

TEXT = "reads [/etc/passwd] as [root]"
# A Next.js route file: the brackets are part of the real path.
FILE = "app/[slug]/page.tsx"
FINDING = {
    "id": "hunter-[abc]",
    "file": FILE,
    "line_number": 9,
    "cwe": f"cwe {TEXT}",
    "severity": "high",
    "verified": True,
    "evidence_level": "crash_reproduced",
    "description": TEXT,
    "exploit_success": True,
    "exploit_impact": f"impact {TEXT}",
    "exploit_primitive_type": f"primitive {TEXT}",
}


@pytest.fixture(autouse=True)
def isolated_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLEARWING_HOME", str(tmp_path / "home"))
    # sourcehunt replaces the root log handlers, which would outlive the test.
    monkeypatch.setattr("logging.basicConfig", lambda **kwargs: None)
    _use_llm(monkeypatch, SimpleNamespace())


def _use_llm(monkeypatch: pytest.MonkeyPatch, llm: object) -> None:
    monkeypatch.setattr("clearwing.providers.ProviderManager.get_native_client", lambda *_args: llm)


def _run_sourcehunt(repo: Path, *options: str) -> str:
    cli = CLI()
    output = io.StringIO()
    cli.console = Console(file=output, width=200)
    endpoint = ["--base-url", "http://localhost:1/v1", "--api-key", "unused", "--model", "test"]
    with pytest.raises(SystemExit):
        cli.run(["sourcehunt", str(repo), "--output-dir", str(repo / "out"), *endpoint, *options])
    return output.getvalue()


def _save_session(repo: Path) -> None:
    session = repo / "out" / "session-1"
    session.mkdir(parents=True)
    (session / "findings.json").write_text(json.dumps({"findings": [FINDING]}))


def test_top_findings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = SimpleNamespace(
        status="completed",
        session_id="session-1",
        duration_seconds=1.0,
        files_ranked=1,
        files_hunted=1,
        findings=[FINDING],
        verified_findings=[FINDING],
        critical_count=0,
        high_count=1,
        reuse_summary="",
        cost_usd=0.0,
        spent_per_tier={},
        output_paths={},
        exit_code=2,
    )
    monkeypatch.setattr(
        "clearwing.sourcehunt.runner.SourceHuntRunner",
        lambda **_kwargs: SimpleNamespace(run=lambda: result),
    )

    assert f"[HIGH] {FILE}:9 — {TEXT}" in _run_sourcehunt(tmp_path)


def test_runner_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(**_kwargs: object) -> None:
        raise RuntimeError(TEXT)

    monkeypatch.setattr("clearwing.sourcehunt.runner.SourceHuntRunner", fail)

    assert f"Error: {TEXT}" in _run_sourcehunt(tmp_path)


def test_retro_hunt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = RetroHuntResult(
        cve_id="CVE-2024-0001",
        patch_source="fix.patch",
        rule_description=f"rule {TEXT}",
        notes=f"notes {TEXT}",
        findings=[FINDING],  # type: ignore[list-item]
    )
    monkeypatch.setattr(
        "clearwing.sourcehunt.retro_hunt.RetroHunter",
        lambda **_kwargs: SimpleNamespace(hunt=lambda **_kwargs: result),
    )

    options = ["--retro-hunt", "CVE-2024-0001", "--patch-source", "fix.patch"]
    printed = _run_sourcehunt(tmp_path, *options)

    assert f"Rule: rule {TEXT}" in printed
    assert f"Notes: notes {TEXT}" in printed
    assert f"[HIGH] {FILE}:9 — {TEXT}" in printed


def test_reveng_findings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    binary = tmp_path / "program"
    binary.write_bytes(b"\x7fELF")

    async def arun() -> SimpleNamespace:
        return SimpleNamespace(
            binary_path=str(binary),
            status="completed",
            decompilation=None,
            reconstruction=None,
            findings=[FINDING],
            exploit_results=[],
            total_cost_usd=0.0,
            duration_seconds=1.0,
        )

    monkeypatch.setattr(
        "clearwing.sourcehunt.reveng.RevengPipeline",
        lambda **_kwargs: SimpleNamespace(arun=arun),
    )

    printed = _run_sourcehunt(tmp_path, "--reveng", "--local-path", str(binary))

    assert f"[HIGH] {TEXT}" in printed


def test_calibrated_findings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _save_session(tmp_path)
    monkeypatch.setattr("builtins.input", lambda *_args: "skip")

    printed = _run_sourcehunt(tmp_path, "--calibrate", "session-1")

    assert f"[HIGH] hunter-[abc]: {TEXT}" in printed


class TestElaboration:
    @pytest.fixture(autouse=True)
    def saved_session(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _save_session(tmp_path)
        sandbox_manager = SimpleNamespace(spawn=lambda **_kwargs: SimpleNamespace())
        monkeypatch.setattr(
            "clearwing.ui.commands.sourcehunt._elaboration_sandbox",
            lambda *_args: nullcontext(sandbox_manager),
        )

    @staticmethod
    def _elaborate(repo: Path, monkeypatch: pytest.MonkeyPatch, *typed: str) -> str:
        lines = iter(typed)
        monkeypatch.setattr("rich.prompt.Prompt.ask", lambda *_args, **_kwargs: next(lines))
        options = ["--elaborate-session", "session-1", "--elaborate", "hunter-[abc]"]
        return _run_sourcehunt(repo, *options)

    def test_guided_session(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        upgrade = {
            "elaborated": True,
            "upgraded_impact": f"upgraded {TEXT}",
            "upgrade_path": f"path {TEXT}",
            "blocking_mitigations": [f"blocked {TEXT}"],
        }
        record = ToolCall("call-1", "record_elaboration_result", json.dumps(upgrade))

        class FakeLLM:
            async def achat(self, **_kwargs: Any) -> SimpleNamespace:
                reply = f"reply {TEXT}"
                return SimpleNamespace(first_text=reply, texts=[reply], tool_calls=[record])

        _use_llm(monkeypatch, FakeLLM())

        printed = self._elaborate(tmp_path, monkeypatch, "go on")

        assert "Elaboration session for hunter-[abc]" in printed
        assert f"File: {FILE}:9" in printed
        assert f"CWE: cwe {TEXT}" in printed
        assert f"Current impact: impact {TEXT}" in printed
        assert f"Primitive: primitive {TEXT}" in printed
        assert f"Assistant: reply {TEXT}" in printed
        assert f"Upgraded impact: upgraded {TEXT}" in printed
        assert f"Upgrade path: path {TEXT}" in printed
        assert f"Blocking: blocked {TEXT}" in printed

    def test_guided_session_model_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class FailingLLM:
            async def achat(self, **_kwargs: Any) -> None:
                raise RuntimeError(TEXT)

        _use_llm(monkeypatch, FailingLLM())

        printed = self._elaborate(tmp_path, monkeypatch, "go on", "quit")

        assert f"LLM error: {TEXT}" in printed
        assert "[red]" not in printed

    def test_automatic_run(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        async def attempt(_agent: ElaborationAgent, finding: dict) -> ElaborationResult:
            return ElaborationResult(
                original_finding_id=finding["id"],
                elaborated=True,
                upgraded_impact=f"upgraded {TEXT}",
                upgrade_path=f"path {TEXT}",
                blocking_mitigations=[f"blocked {TEXT}"],
            )

        monkeypatch.setattr(ElaborationAgent, "aattempt", attempt)

        printed = _run_sourcehunt(tmp_path, "--elaborate-session", "session-1", "--elaborate-auto")

        assert "Elaborating hunter-[abc]..." in printed
        assert f"Upgraded impact: upgraded {TEXT}" in printed
        assert f"Path: path {TEXT}" in printed
        assert f"Blocking: blocked {TEXT}" in printed


def test_elaboration_sandbox_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(**_kwargs: object) -> None:
        raise RuntimeError(TEXT)

    _save_session(tmp_path)
    monkeypatch.setattr("clearwing.sourcehunt.runner.SourceHuntRunner", fail)

    printed = _run_sourcehunt(tmp_path, "--elaborate-session", "session-1", "--elaborate-auto")

    assert f"Elaboration was not attempted: {TEXT}" in printed
