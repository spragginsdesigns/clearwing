"""Unit tests for the sourcehunt elaboration module (spec 008).

Critical assertions:
- Eligibility: requires verified + exploit attempt (partial or successful)
- Prioritization: severity > primitive quality > target value
- Cap: percentage and absolute counts work correctly
- ElaborationResult: defaults, full construction, serialization
- ElaborationAgent: no-sandbox graceful skip, eligibility gate
- record_elaboration_result tool: sets ctx.elaboration_result
- Finding loading: round-trip from JSON
- Pipeline: elaboration creates new findings, doesn't remove originals
"""

from __future__ import annotations

import argparse
import asyncio
import io
import json
import math
import os
import tempfile
from dataclasses import asdict
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from genai_pyo3 import ChatResponse
from rich.console import Console

from clearwing.llm import BudgetExceeded, ToolCall
from clearwing.sandbox.container import ExecResult
from clearwing.sourcehunt.elaboration import (
    ElaborationAgent,
    _build_elaboration_prompt,
    build_elaboration_tools,
    find_latest_session,
    load_finding_from_session,
    load_session_findings,
    prioritize_for_elaboration,
)
from clearwing.sourcehunt.exploiter import Exploiter, ExploiterResult, apply_exploiter_result
from clearwing.sourcehunt.reporter import write_sourcehunt_report
from clearwing.sourcehunt.runner import SourceHuntRunner
from clearwing.sourcehunt.state import ElaborationResult, Finding


def _make_finding(**kwargs) -> dict:
    base = {
        "id": "hunter-abc",
        "file": "src/codec_a.c",
        "line_number": 9,
        "finding_type": "memory_safety",
        "cwe": "CWE-787",
        "severity": "high",
        "verified": True,
        "evidence_level": "crash_reproduced",
        "description": "memcpy overflow",
        "code_snippet": "memcpy(frame, input, input_len);",
        "crash_evidence": "==1==ERROR: AddressSanitizer: heap-buffer-overflow",
        "poc": "AAAA...300...AAAA",
        "exploit_success": True,
        "exploit_partial": False,
        "exploit_impact": "denial_of_service",
        "exploit_primitive_type": "bounded_write",
    }
    base.update(kwargs)
    return base


# --- ElaborationResult -------------------------------------------------------


class TestElaborationResult:
    def test_defaults(self):
        r = ElaborationResult(original_finding_id="x", elaborated=False)
        assert r.upgraded_impact is None
        assert r.upgraded_exploit_code is None
        assert r.chained_findings == []
        assert r.upgrade_path == ""
        assert r.blocking_mitigations == []
        assert r.human_guided is False
        assert r.cost == 0.0
        assert r.transcript_path == ""

    def test_full_construction(self):
        r = ElaborationResult(
            original_finding_id="x",
            elaborated=True,
            upgraded_impact="code_execution",
            upgraded_exploit_code="python3 exploit.py",
            chained_findings=["f-1", "f-2"],
            upgrade_path="heap spray -> ROP chain",
            blocking_mitigations=[],
            human_guided=True,
            cost=12.5,
            transcript_path="/tmp/transcript.jsonl",
        )
        assert r.elaborated is True
        assert r.upgraded_impact == "code_execution"
        assert r.chained_findings == ["f-1", "f-2"]
        assert r.human_guided is True

    def test_serializable(self):
        r = ElaborationResult(
            original_finding_id="x",
            elaborated=True,
            upgraded_impact="code_execution",
        )
        d = asdict(r)
        serialized = json.dumps(d)
        assert "code_execution" in serialized
        roundtrip = json.loads(serialized)
        assert roundtrip["elaborated"] is True


# --- Eligibility gate --------------------------------------------------------


class TestElaborationEligibility:
    def test_unverified_not_eligible(self):
        ae = ElaborationAgent(MagicMock())
        f = _make_finding(verified=False)
        assert ae.is_eligible(f) is False

    def test_no_exploit_not_eligible(self):
        ae = ElaborationAgent(MagicMock())
        f = _make_finding(exploit_partial=False, exploit_success=False)
        assert ae.is_eligible(f) is False

    def test_partial_exploit_eligible(self):
        ae = ElaborationAgent(MagicMock())
        f = _make_finding(exploit_partial=True, exploit_success=False)
        assert ae.is_eligible(f) is True

    def test_successful_exploit_eligible(self):
        ae = ElaborationAgent(MagicMock())
        f = _make_finding(exploit_success=True)
        assert ae.is_eligible(f) is True

    def test_low_evidence_not_eligible(self):
        ae = ElaborationAgent(MagicMock())
        f = _make_finding(evidence_level="suspicion")
        assert ae.is_eligible(f) is False


# --- Prioritization ----------------------------------------------------------


class TestPrioritization:
    def test_sort_by_severity_then_primitive(self):
        findings = [
            _make_finding(id="f1", severity="medium", exploit_primitive_type="bounded_write"),
            _make_finding(id="f2", severity="critical", exploit_primitive_type="arbitrary_write"),
            _make_finding(id="f3", severity="critical", exploit_primitive_type="info_leak"),
            _make_finding(id="f4", severity="high", exploit_primitive_type="use_after_free"),
        ]
        result = prioritize_for_elaboration(findings, cap=10)
        ids = [f["id"] for f in result]
        assert ids[0] == "f2"  # critical + arbitrary_write
        assert ids[1] == "f3"  # critical + info_leak
        assert ids[2] == "f4"  # high + use_after_free
        assert ids[3] == "f1"  # medium + bounded_write

    def test_cap_percentage(self):
        findings = [_make_finding(id=f"f{i}") for i in range(20)]
        result = prioritize_for_elaboration(findings, cap="10%")
        assert len(result) == max(1, math.ceil(20 * 0.10))

    def test_cap_absolute(self):
        findings = [_make_finding(id=f"f{i}") for i in range(20)]
        result = prioritize_for_elaboration(findings, cap=3)
        assert len(result) == 3

    def test_zero_eligible(self):
        findings = [_make_finding(verified=False)]
        result = prioritize_for_elaboration(findings, cap="10%")
        assert result == []

    def test_target_value_tiebreak(self):
        findings = [
            _make_finding(
                id="userspace",
                severity="critical",
                exploit_primitive_type="arbitrary_write",
                file="src/main.c",
            ),
            _make_finding(
                id="kernel",
                severity="critical",
                exploit_primitive_type="arbitrary_write",
                file="kernel/mm/slub.c",
            ),
        ]
        result = prioritize_for_elaboration(findings, cap=10)
        assert result[0]["id"] == "kernel"


# --- ElaborationAgent --------------------------------------------------------


class TestElaborationAgentNoSandbox:
    def test_no_sandbox_returns_not_attempted(self):
        import asyncio

        ae = ElaborationAgent(
            MagicMock(),
            sandbox_manager=None,
            sandbox_factory=None,
        )
        result = asyncio.run(ae.aattempt(_make_finding()))
        assert result.elaborated is False
        assert "No sandbox" in result.upgrade_path

    def test_ineligible_returns_not_attempted(self):
        import asyncio

        ae = ElaborationAgent(MagicMock())
        f = _make_finding(verified=False)
        result = asyncio.run(ae.aattempt(f))
        assert result.elaborated is False
        assert "not eligible" in result.upgrade_path

    def test_budget_bands_inherited(self):
        ae = ElaborationAgent(MagicMock(), budget_band="deep")
        assert ae._band["budget_usd"] == 200.0
        assert ae._band["timeout_seconds"] == 14400
        assert ae._band["max_steps"] == 2000


class TestElaborationAgentStoppedEarly:
    def _run_agent(self, tmp_path, tool, arguments, error):
        """Run the real agent loop: one tool call, then a model call that fails."""
        turn = SimpleNamespace(
            first_text="trying",
            texts=["trying"],
            tool_calls=[ToolCall("call-1", tool, json.dumps(arguments))],
            reasoning_content=None,
            provider_model_name="test-model",
            usage=SimpleNamespace(prompt_tokens=1, completion_tokens=1, total_tokens=2),
        )
        llm = SimpleNamespace(model_name="test-model", achat=AsyncMock(side_effect=[turn, error]))
        sandbox = MagicMock()
        sandbox.exec.return_value = ExecResult(
            exit_code=0, stdout="", stderr="", duration_seconds=0.0
        )
        agent = ElaborationAgent(llm, sandbox_factory=lambda: sandbox, output_dir=str(tmp_path))
        return asyncio.run(agent.aattempt(_make_finding()))

    @pytest.mark.parametrize(
        "error", [RuntimeError("lost connection"), BudgetExceeded("run budget spent")]
    )
    def test_recorded_upgrade_survives_a_later_error(self, tmp_path, error):
        result = self._run_agent(
            tmp_path,
            "record_elaboration_result",
            {"elaborated": True, "upgraded_impact": "code_execution"},
            error,
        )
        assert result.elaborated is True
        assert result.upgraded_impact == "code_execution"
        assert result.transcript_path

    def test_error_without_a_recorded_upgrade_is_reported(self, tmp_path):
        result = self._run_agent(
            tmp_path, "execute", {"command": "id"}, RuntimeError("lost connection")
        )
        assert result.elaborated is False
        assert "lost connection" in result.upgrade_path

    def test_spent_budget_without_a_recorded_upgrade_still_stops_the_run(self, tmp_path):
        with pytest.raises(BudgetExceeded):
            self._run_agent(
                tmp_path, "execute", {"command": "id"}, BudgetExceeded("run budget spent")
            )


# --- Elaboration tools -------------------------------------------------------


class TestElaborationTools:
    def test_execute_without_a_sandbox_says_so(self):
        from clearwing.agent.tools.hunt.sandbox import HunterContext

        ctx = HunterContext(repo_path="/tmp", file_path="src/main.c")
        tools = build_elaboration_tools(ctx, _make_finding())
        execute = next(t for t in tools if t.name == "execute")
        assert execute.handler(command="id") == {"error": "no sandbox available"}

    def test_tools_include_record(self):
        from clearwing.agent.tools.hunt.sandbox import HunterContext

        ctx = HunterContext(repo_path="/tmp", file_path="src/main.c")
        finding = _make_finding()
        tools = build_elaboration_tools(ctx, finding)
        tool_names = [t.name for t in tools]
        assert "record_elaboration_result" in tool_names
        assert "execute" in tool_names
        assert "read_file" in tool_names

    def test_sets_ctx_elaboration_result(self):
        from clearwing.agent.tools.hunt.sandbox import HunterContext

        ctx = HunterContext(repo_path="/tmp", file_path="src/main.c")
        finding = _make_finding()
        tools = build_elaboration_tools(ctx, finding)
        record_tool = next(t for t in tools if t.name == "record_elaboration_result")

        result_str = record_tool.invoke(
            {
                "elaborated": True,
                "upgraded_impact": "code_execution",
                "upgraded_exploit_code": "python3 exploit.py",
                "upgrade_path": "heap spray -> ROP",
            }
        )
        assert "UPGRADED" in result_str
        assert ctx.elaboration_result is not None
        assert ctx.elaboration_result.elaborated is True
        assert ctx.elaboration_result.upgraded_impact == "code_execution"

    def test_partial_elaboration(self):
        from clearwing.agent.tools.hunt.sandbox import HunterContext

        ctx = HunterContext(repo_path="/tmp", file_path="src/main.c")
        finding = _make_finding()
        tools = build_elaboration_tools(ctx, finding)
        record_tool = next(t for t in tools if t.name == "record_elaboration_result")

        result_str = record_tool.invoke(
            {
                "elaborated": False,
                "blocking_mitigations": ["CFI", "KASLR"],
                "upgrade_path": "tried arbitrary write -> code exec",
            }
        )
        assert "NOT_UPGRADED" in result_str
        assert ctx.elaboration_result.elaborated is False
        assert ctx.elaboration_result.blocking_mitigations == ["CFI", "KASLR"]

    def test_successful_elaboration(self):
        from clearwing.agent.tools.hunt.sandbox import HunterContext

        ctx = HunterContext(repo_path="/tmp", file_path="src/main.c")
        finding = _make_finding()
        tools = build_elaboration_tools(ctx, finding)
        record_tool = next(t for t in tools if t.name == "record_elaboration_result")

        record_tool.invoke(
            {
                "elaborated": True,
                "upgraded_impact": "sandbox_escape",
                "chained_findings": ["f-info-leak"],
            }
        )
        assert ctx.elaboration_result.elaborated is True
        assert ctx.elaboration_result.upgraded_impact == "sandbox_escape"
        assert ctx.elaboration_result.chained_findings == ["f-info-leak"]


# --- Finding loading ---------------------------------------------------------


class TestFindingLoading:
    def test_load_finding_from_session(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            session_dir = os.path.join(tmpdir, "session-001")
            os.makedirs(session_dir)
            findings = [_make_finding(id="f-target"), _make_finding(id="f-other")]
            with open(os.path.join(session_dir, "findings.json"), "w") as f:
                json.dump({"findings": findings, "verified_findings": []}, f)

            result = load_finding_from_session(tmpdir, "session-001", "f-target")
            assert result is not None
            assert result["id"] == "f-target"

    def test_missing_session_returns_none(self):
        result = load_finding_from_session("/nonexistent", "no-session", "f-1")
        assert result is None

    def test_missing_finding_returns_none(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            session_dir = os.path.join(tmpdir, "session-001")
            os.makedirs(session_dir)
            with open(os.path.join(session_dir, "findings.json"), "w") as f:
                json.dump({"findings": [_make_finding(id="f-other")]}, f)

            result = load_finding_from_session(tmpdir, "session-001", "f-missing")
            assert result is None

    def test_load_session_findings(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            session_dir = os.path.join(tmpdir, "session-001")
            os.makedirs(session_dir)
            findings = [_make_finding(id="f1"), _make_finding(id="f2")]
            with open(os.path.join(session_dir, "findings.json"), "w") as f:
                json.dump({"findings": findings}, f)

            result = load_session_findings(tmpdir, "session-001")
            assert len(result) == 2

    def test_partial_exploit_survives_the_written_report(self, tmp_path):
        """A partial exploit is still eligible after a round trip through findings.json."""
        finding = Finding(
            id="f-partial",
            file="src/codec_a.c",
            severity="high",
            verified=True,
            evidence_level="crash_reproduced",
        )
        finding.mark_exploited(success=False, partial=True, primitive_type="bounded_write")
        write_sourcehunt_report(
            output_dir=str(tmp_path),
            session_id="session-001",
            repo_url="target",
            findings=[finding],
            verified_findings=[finding],
            spent_per_tier={},
            formats=["json"],
        )

        loaded = load_session_findings(str(tmp_path), "session-001")
        assert [f["id"] for f in prioritize_for_elaboration(loaded)] == ["f-partial"]

        single = load_finding_from_session(str(tmp_path), "session-001", "f-partial")
        assert single == finding
        assert "bounded_write" in _build_elaboration_prompt(single)

    def test_exploiter_impact_reaches_the_elaboration_prompt(self, tmp_path):
        """The impact is in the prompt right after the exploiter ran and after a reload."""
        finding = Finding(
            id="f-impact",
            file="src/codec_a.c",
            severity="high",
            verified=True,
            evidence_level="crash_reproduced",
        )
        reply = {"exploit_success": True, "exploit": "./poc", "impact": "info_disclosure"}
        llm = AsyncMock()
        llm.aask_text.return_value = ChatResponse(content=[{"text": json.dumps(reply)}])
        apply_exploiter_result(finding, asyncio.run(Exploiter(llm).aattempt(finding)))
        assert "achieves info_disclosure." in _build_elaboration_prompt(finding)

        write_sourcehunt_report(
            output_dir=str(tmp_path),
            session_id="session-001",
            repo_url="target",
            findings=[finding],
            verified_findings=[finding],
            spent_per_tier={},
            formats=["json"],
        )

        [loaded] = load_session_findings(str(tmp_path), "session-001")
        assert "achieves info_disclosure." in _build_elaboration_prompt(loaded)

        single = load_finding_from_session(str(tmp_path), "session-001", "f-impact")
        assert "achieves info_disclosure." in _build_elaboration_prompt(single)

    def test_primitive_of_a_full_exploit_reaches_the_elaboration_prompt(self, tmp_path):
        """A full exploit is elaborated too, so its primitive must be kept like a partial's."""
        finding = Finding(
            id="f-full",
            file="src/codec_a.c",
            severity="high",
            verified=True,
            evidence_level="crash_reproduced",
        )
        result = ExploiterResult(
            finding_id="f-full",
            attempted=True,
            success=True,
            exploit="./poc",
            impact="code_execution",
            mitigations=[],
            notes="",
            primitive_type="arbitrary_write",
        )
        apply_exploiter_result(finding, result)
        write_sourcehunt_report(
            output_dir=str(tmp_path),
            session_id="session-001",
            repo_url="target",
            findings=[finding],
            verified_findings=[finding],
            spent_per_tier={},
            formats=["json"],
        )

        [loaded] = load_session_findings(str(tmp_path), "session-001")
        assert prioritize_for_elaboration([loaded]) == [loaded]
        assert "Primitive available:\narbitrary_write" in _build_elaboration_prompt(loaded)

        as_dict = apply_exploiter_result(_make_finding(exploit_primitive_type=""), result)
        assert "Primitive available:\narbitrary_write" in _build_elaboration_prompt(as_dict)

    def test_exploiter_notes_and_mitigations_survive_the_written_report(self, tmp_path):
        """What the exploiter learned from a failed attempt is still there after a reload."""
        finding = Finding(
            id="f-notes",
            file="src/codec_a.c",
            severity="high",
            verified=True,
            evidence_level="crash_reproduced",
        )
        reply = {
            "exploit_success": False,
            "mitigations_observed": ["ASLR", "stack canary"],
            "notes": "The canary stopped the overwrite.",
        }
        llm = AsyncMock()
        llm.aask_text.return_value = ChatResponse(content=[{"text": json.dumps(reply)}])
        apply_exploiter_result(finding, asyncio.run(Exploiter(llm).aattempt(finding)))
        write_sourcehunt_report(
            output_dir=str(tmp_path),
            session_id="session-001",
            repo_url="target",
            findings=[finding],
            verified_findings=[finding],
            spent_per_tier={},
            formats=["json"],
        )

        [loaded] = load_session_findings(str(tmp_path), "session-001")
        single = load_finding_from_session(str(tmp_path), "session-001", "f-notes")
        for reloaded in (loaded, single):
            assert reloaded.get("exploit_notes") == "The canary stopped the overwrite."
            assert reloaded.get("exploit_mitigations_observed") == ["ASLR", "stack canary"]

    def test_find_latest_session(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            for sid in ["session-001", "session-002"]:
                session_dir = os.path.join(tmpdir, sid)
                os.makedirs(session_dir)
                with open(os.path.join(session_dir, "manifest.json"), "w") as f:
                    json.dump({"session_id": sid}, f)

            result = find_latest_session(tmpdir)
            assert result in ("session-001", "session-002")

    def test_find_latest_session_empty(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            result = find_latest_session(tmpdir)
            assert result is None


# --- Prompt builder ----------------------------------------------------------


class TestElaborationPrompt:
    def test_prompt_has_primitive_and_impact(self):
        f = _make_finding(
            exploit_impact="denial_of_service",
            exploit_primitive_type="bounded_write",
        )
        prompt = _build_elaboration_prompt(f)
        assert "denial_of_service" in prompt
        assert "bounded_write" in prompt

    def test_prompt_pool_context_included(self):
        mock_pool = MagicMock()
        mock_pool.summary.return_value = "3 findings: 1 arbitrary_read, 2 bounded_write"
        f = _make_finding()
        prompt = _build_elaboration_prompt(f, findings_pool=mock_pool)
        assert "arbitrary_read" in prompt
        assert "query_findings_pool" in prompt

    def test_prompt_pool_context_absent_without_pool(self):
        f = _make_finding()
        prompt = _build_elaboration_prompt(f, findings_pool=None)
        assert "Other findings" not in prompt

    def test_prompt_verifier_context(self):
        f = _make_finding(
            verifier_counter_argument="Stack canary protects this path",
            verifier_pro_argument="Input reaches memcpy unchecked",
        )
        prompt = _build_elaboration_prompt(f)
        assert "Stack canary" in prompt
        assert "memcpy unchecked" in prompt

    def test_prompt_target_class_kernel(self):
        f = _make_finding(file="kernel/mm/slub.c")
        prompt = _build_elaboration_prompt(f)
        assert "kernel" in prompt.lower()


# --- Pipeline integration (runner) -------------------------------------------


class TestRunnerElaboration:
    def test_elaboration_disabled_by_default(self):
        from clearwing.sourcehunt.runner import SourceHuntRunner

        r = SourceHuntRunner(repo_url="test", depth="standard")
        assert r.enable_elaboration is False

    def test_elaboration_enabled_with_flag(self):
        from clearwing.sourcehunt.runner import SourceHuntRunner

        r = SourceHuntRunner(
            repo_url="test",
            depth="standard",
            enable_elaboration=True,
        )
        assert r.enable_elaboration is True

    def test_apply_elaboration_creates_new_finding(self):
        from clearwing.sourcehunt.runner import _apply_elaboration

        finding = _make_finding(id="original-123")
        elab_result = ElaborationResult(
            original_finding_id="original-123",
            elaborated=True,
            upgraded_impact="code_execution",
            upgraded_exploit_code="python3 exploit.py",
            chained_findings=["f-info-leak"],
            upgrade_path="heap spray -> ROP chain",
        )
        new_finding = _apply_elaboration(finding, elab_result)
        repeated = _apply_elaboration(finding, elab_result)
        assert new_finding["id"].startswith("elab-")
        assert len(new_finding["id"]) == len("elab-") + 8
        assert repeated["id"] != new_finding["id"]
        assert repeated["stable_finding_id"] == new_finding["stable_finding_id"]
        assert len(new_finding["stable_finding_id"]) == len("elab-") + 16
        assert new_finding["related_finding_id"] == "original-123"
        assert new_finding["severity"] == "critical"
        assert new_finding["severity_verified"] == "critical"
        assert new_finding["evidence_level"] == "exploit_demonstrated"
        assert new_finding["discovered_by"] == "elaboration_agent"
        assert new_finding["exploit"] == "python3 exploit.py"
        assert new_finding["elaboration_upgrade_path"] == "heap spray -> ROP chain"
        # Original finding unchanged
        assert finding["id"] == "original-123"

    def test_apply_elaboration_preserves_original(self):
        from clearwing.sourcehunt.runner import _apply_elaboration

        finding = _make_finding(id="original-456", severity="high")
        elab_result = ElaborationResult(
            original_finding_id="original-456",
            elaborated=True,
            upgraded_impact="privilege_escalation",
        )
        new_finding = _apply_elaboration(finding, elab_result)
        # Original is unmodified
        assert finding["severity"] == "high"
        assert finding["id"] == "original-456"
        # New finding is separate
        assert new_finding["id"] != "original-456"
        assert new_finding["severity_verified"] == "critical"

    def test_apply_elaboration_returns_a_finding(self):
        """The runner reads ``.id`` and ``.file`` of every finding after this stage."""
        from clearwing.sourcehunt.runner import _apply_elaboration

        original = Finding(id="original-789", file="src/codec_a.c", finding_type="memory_safety")
        elab_result = ElaborationResult(
            original_finding_id="original-789",
            elaborated=True,
            upgraded_impact="info_disclosure",
        )
        new_finding = _apply_elaboration(original, elab_result)
        assert isinstance(new_finding, Finding)
        assert new_finding.id.startswith("elab-")
        assert new_finding.file == "src/codec_a.c"
        assert new_finding.severity == "high"
        assert new_finding["exploit_impact"] == "info_disclosure"


# --- The --elaborate command line ---------------------------------------------


@pytest.fixture
def sandbox_class(monkeypatch):
    """Replace HunterSandbox, so that no test needs Docker."""
    sandbox_class = MagicMock()
    manager = sandbox_class.return_value
    manager.default_cpu_limit = 1.0
    manager.available_cpus = 8.0
    manager.spawn.return_value.exec.return_value = ExecResult(
        exit_code=0, stdout="uid=0(root)", stderr=""
    )
    monkeypatch.setattr("clearwing.sourcehunt.runner.HunterSandbox", sandbox_class)
    return sandbox_class


class TestElaborateCommand:
    @staticmethod
    def _run_cli(
        tmp_path, monkeypatch, typed: list[str], *options: str, findings: list | None = None
    ) -> tuple[int, str]:
        """Run ``sourcehunt --elaborate*`` on a saved session with several providers set up.

        ``typed`` holds the lines the user enters. Returns the exit code and output.
        """
        from clearwing.ui.commands import sourcehunt

        session = tmp_path / "out" / "session-1"
        session.mkdir(parents=True)
        (session / "findings.json").write_text(
            json.dumps({"findings": findings or [_make_finding()]})
        )

        parser = argparse.ArgumentParser()
        sourcehunt.add_parser(parser.add_subparsers())
        args = parser.parse_args(
            ["sourcehunt", str(tmp_path), "--output-dir", str(tmp_path / "out")]
            + ["--elaborate-session", "session-1", *options]
        )
        cli = MagicMock()
        cli.console.print.side_effect = Console(file=io.StringIO()).print
        cli.config.get_providers_config.return_value = {
            "providers": {"local": {"base_url": "http://localhost:1/v1", "api_key": "unused"}},
            "routes": {"default": "local"},
            "task_models": {"default": "test-model"},
        }
        lines = iter(typed)
        monkeypatch.setattr("rich.prompt.Prompt.ask", lambda *_args, **_kwargs: next(lines))
        with pytest.raises(SystemExit) as exit_info:
            sourcehunt.handle(cli, args)
        printed = [str(call.args[0]) for call in cli.console.print.call_args_list if call.args]
        return exit_info.value.code, "\n".join(printed)

    @pytest.mark.parametrize(
        ("options", "expected"),
        [
            (["--elaborate", "hunter-abc"], "Elaboration session for hunter-abc"),
            (["--elaborate-auto"], "Autonomous elaboration: 1 findings"),
        ],
    )
    def test_starts_with_a_multi_provider_config(
        self, tmp_path, monkeypatch, sandbox_class, options, expected
    ):
        code, output = self._run_cli(tmp_path, monkeypatch, ["quit"], *options)

        assert code == 0
        assert expected in output

    @pytest.mark.parametrize(
        ("tool_name", "arguments", "expected"),
        [
            ("execute", {"command": "id"}, "uid=0(root)"),
            ("execute", {}, "missing 1 required positional argument"),
            ("no_such_tool", {}, "unknown tool: no_such_tool"),
        ],
    )
    def test_every_tool_call_is_answered_before_the_next_turn(
        self, tmp_path, monkeypatch, sandbox_class, tool_name, arguments, expected
    ):
        calls = [ToolCall(f"call-{n}", tool_name, json.dumps(arguments)) for n in (1, 2)]
        replies = iter([calls, []])
        requests = []

        class FakeLLM:
            async def achat(self, *, messages, **_kwargs):
                requests.append(list(messages))
                return SimpleNamespace(first_text="ok", texts=["ok"], tool_calls=next(replies))

        monkeypatch.setattr(
            "clearwing.providers.ProviderManager.get_native_client", lambda *_args: FakeLLM()
        )
        typed = ["look around", "go on", "quit"]
        self._run_cli(tmp_path, monkeypatch, typed, "--elaborate", "hunter-abc")

        second = requests[1]
        roles = [message.role for message in second]
        assert roles == ["user", "user", "assistant", "tool", "tool", "user"]
        assert [call.call_id for call in second[2].tool_calls] == ["call-1", "call-2"]
        assert [result.tool_response_call_id for result in second[3:5]] == ["call-1", "call-2"]
        assert all(expected in result.content for result in second[3:5])


class TestElaborateAutoSandbox:
    """``--elaborate-auto`` runs its agent in the same sandbox a hunt uses."""

    @staticmethod
    def _fake_llm(monkeypatch, *turns: list[ToolCall]) -> list:
        """Answer each model request with the next list of tool calls."""
        replies = iter(turns)
        requests = []

        class FakeLLM:
            model_name = "test-model"

            async def achat(self, *, messages, **_kwargs):
                requests.append(list(messages))
                return SimpleNamespace(
                    first_text="ok",
                    texts=["ok"],
                    tool_calls=next(replies),
                    reasoning_content=None,
                    provider_model_name="test-model",
                    usage=SimpleNamespace(prompt_tokens=1, completion_tokens=1, total_tokens=2),
                )

        monkeypatch.setattr(
            "clearwing.providers.ProviderManager.get_native_client", lambda *_args: FakeLLM()
        )
        return requests

    # Quick depth hunts without a sandbox, but elaboration always needs one.
    @pytest.mark.parametrize("depth", ["standard", "quick"])
    def test_agent_runs_commands_and_can_upgrade(self, tmp_path, monkeypatch, sandbox_class, depth):
        (tmp_path / "codec.c").write_text("int main(void) { return 0; }\n")
        upgrade = {"elaborated": True, "upgraded_impact": "code_execution"}
        self._fake_llm(
            monkeypatch,
            [ToolCall("call-1", "execute", json.dumps({"command": "id"}))],
            [ToolCall("call-2", "record_elaboration_result", json.dumps(upgrade))],
            [],
        )

        code, output = TestElaborateCommand._run_cli(
            tmp_path, monkeypatch, [], "--elaborate-auto", "--depth", depth
        )

        assert code == 0
        assert "1/1 upgraded" in output
        assert sandbox_class.call_args.kwargs["repo_path"] == str(tmp_path)
        assert sandbox_class.call_args.kwargs["languages"] == ["c"]
        manager = sandbox_class.return_value
        assert manager.spawn.return_value.exec.call_args.args == ("id",)
        manager.cleanup.assert_called_once_with(remove_image=False)
        saved = tmp_path / "out" / "session-1" / "elaborations" / "hunter-abc.json"
        assert json.loads(saved.read_text())["upgraded_impact"] == "code_execution"

    def test_reports_why_there_is_no_sandbox(self, tmp_path, monkeypatch, sandbox_class):
        sandbox_class.return_value.prepare_environment.side_effect = RuntimeError(
            "cannot reach the Docker daemon"
        )
        requests = self._fake_llm(monkeypatch)

        code, output = TestElaborateCommand._run_cli(tmp_path, monkeypatch, [], "--elaborate-auto")

        assert code == 1
        assert "Elaboration was not attempted" in output
        assert "cannot reach the Docker daemon" in output
        assert "Elaborating" not in output
        assert "Elaboration complete" not in output
        assert requests == []
        assert not (tmp_path / "out" / "session-1" / "elaborations").exists()

    def test_sandbox_is_cleaned_up_when_the_agent_fails(self, tmp_path, monkeypatch, sandbox_class):
        async def fail(_agent, _finding):
            raise KeyboardInterrupt

        monkeypatch.setattr(ElaborationAgent, "aattempt", fail)
        self._fake_llm(monkeypatch)

        with pytest.raises(KeyboardInterrupt):
            TestElaborateCommand._run_cli(tmp_path, monkeypatch, [], "--elaborate-auto")

        sandbox_class.return_value.cleanup.assert_called_once_with(remove_image=False)

    def test_one_chosen_finding_runs_without_a_prompt(self, tmp_path, monkeypatch, sandbox_class):
        attempted = []

        async def attempt(_agent, finding):
            attempted.append(finding["id"])
            return ElaborationResult(original_finding_id=finding["id"], elaborated=True)

        monkeypatch.setattr(ElaborationAgent, "aattempt", attempt)
        findings = [_make_finding(), _make_finding(id="hunter-xyz", severity="low")]
        options = ["--elaborate", "hunter-xyz", "--elaborate-auto"]

        # Nothing is typed, so asking the user for input would fail the test.
        code, output = TestElaborateCommand._run_cli(
            tmp_path, monkeypatch, [], *options, findings=findings
        )

        assert code == 0
        assert attempted == ["hunter-xyz"]
        assert "1/1 upgraded" in output

    def test_a_chosen_finding_must_be_eligible(self, tmp_path, monkeypatch, sandbox_class):
        options = ["--elaborate", "hunter-abc", "--elaborate-auto"]

        code, output = TestElaborateCommand._run_cli(
            tmp_path, monkeypatch, [], *options, findings=[_make_finding(verified=False)]
        )

        assert code == 0
        assert "No findings eligible for elaboration" in output
        sandbox_class.assert_not_called()

    def test_clone_is_removed_when_the_sandbox_fails(self, tmp_path, sandbox_class, monkeypatch):
        sandbox_class.return_value.prepare_environment.side_effect = RuntimeError("no Docker")
        preprocessor = MagicMock()
        preprocessor.run.return_value.file_targets = []
        monkeypatch.setattr(
            "clearwing.sourcehunt.runner.Preprocessor", lambda **_kwargs: preprocessor
        )
        runner = SourceHuntRunner(repo_url="unused", output_dir=str(tmp_path))

        with pytest.raises(RuntimeError, match="no Docker"):
            runner.prepare_sandbox()

        preprocessor.cleanup.assert_called_once_with()


class TestElaborateInteractiveSandbox:
    """``--elaborate ID`` gives the guided session the same sandbox a hunt uses."""

    # Quick depth hunts without a sandbox, but elaboration always needs one.
    @pytest.mark.parametrize("depth", ["standard", "quick"])
    def test_tools_run_in_the_sandbox(self, tmp_path, monkeypatch, sandbox_class, depth):
        (tmp_path / "codec.c").write_text("int main(void) { return 0; }\n")
        upgrade = {"elaborated": True, "upgraded_impact": "code_execution"}
        TestElaborateAutoSandbox._fake_llm(
            monkeypatch,
            [ToolCall("call-1", "execute", json.dumps({"command": "id"}))],
            [ToolCall("call-2", "record_elaboration_result", json.dumps(upgrade))],
        )

        typed = ["look around", "record it"]
        code, _output = TestElaborateCommand._run_cli(
            tmp_path, monkeypatch, typed, "--elaborate", "hunter-abc", "--depth", depth
        )

        assert code == 0
        assert sandbox_class.call_args.kwargs["repo_path"] == str(tmp_path)
        assert sandbox_class.call_args.kwargs["languages"] == ["c"]
        manager = sandbox_class.return_value
        assert manager.spawn.call_args.kwargs["writable_workspace"] is True
        assert manager.spawn.return_value.exec.call_args.args == ("id",)
        manager.cleanup.assert_called_once_with(remove_image=False)
        saved = tmp_path / "out" / "session-1" / "elaborations" / "hunter-abc.json"
        assert json.loads(saved.read_text())["upgraded_impact"] == "code_execution"

    @pytest.mark.parametrize("failing_step", ["prepare_environment", "spawn"])
    def test_reports_why_there_is_no_sandbox(
        self, tmp_path, monkeypatch, sandbox_class, failing_step
    ):
        manager = sandbox_class.return_value
        getattr(manager, failing_step).side_effect = RuntimeError("cannot reach the Docker daemon")
        requests = TestElaborateAutoSandbox._fake_llm(monkeypatch)

        code, output = TestElaborateCommand._run_cli(
            tmp_path, monkeypatch, ["quit"], "--elaborate", "hunter-abc"
        )

        assert code == 1
        assert "Elaboration was not attempted" in output
        assert "cannot reach the Docker daemon" in output
        assert "Type your guidance" not in output
        assert requests == []
        # A manager that was never prepared has nothing to clean up.
        assert manager.cleanup.call_count == (1 if failing_step == "spawn" else 0)

    def test_sandbox_is_cleaned_up_when_a_turn_is_interrupted(
        self, tmp_path, monkeypatch, sandbox_class
    ):
        llm = MagicMock()
        llm.achat = AsyncMock(side_effect=KeyboardInterrupt)
        monkeypatch.setattr(
            "clearwing.providers.ProviderManager.get_native_client", lambda *_args: llm
        )

        with pytest.raises(KeyboardInterrupt):
            TestElaborateCommand._run_cli(
                tmp_path, monkeypatch, ["go"], "--elaborate", "hunter-abc"
            )

        sandbox_class.return_value.cleanup.assert_called_once_with(remove_image=False)

    def test_bracketed_command_output_reaches_the_model(self, tmp_path, monkeypatch, sandbox_class):
        listing = "[/usr/bin/gcc]"
        sandbox_class.return_value.spawn.return_value.exec.return_value = ExecResult(
            exit_code=0, stdout=listing, stderr=""
        )
        requests = TestElaborateAutoSandbox._fake_llm(
            monkeypatch, [ToolCall("call-1", "execute", json.dumps({"command": "ls"}))], []
        )

        TestElaborateCommand._run_cli(
            tmp_path, monkeypatch, ["look", "go on", "quit"], "--elaborate", "hunter-abc"
        )

        tool_result = next(message for message in requests[1] if message.role == "tool")
        assert listing in tool_result.content
