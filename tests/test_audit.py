"""Tests for the Audit Logger and Session Metrics modules."""

import asyncio
import json
from types import SimpleNamespace

import pytest
from genai_pyo3 import ToolCall

from clearwing.agent.graph import build_react_graph
from clearwing.agent.runtime import Command, NativeAgentGraph
from clearwing.agent.tooling import interrupt, tool
from clearwing.observability.telemetry import CostTracker
from clearwing.safety.audit import AuditLogger, SessionMetrics
from clearwing.safety.audit.logger import AuditEntry


@pytest.fixture
def logger(tmp_path, monkeypatch):
    """Create an AuditLogger with a temp base directory."""
    monkeypatch.setattr(AuditLogger, "BASE_DIR", tmp_path)
    return AuditLogger("test-session-001")


# --- AuditLogger ---


class TestAuditLogger:
    def test_init_creates_directory(self, logger):
        assert logger.log_dir.exists()
        assert logger.log_dir.name == "test-session-001"

    def test_log_basic_entry(self, logger):
        entry = logger.log("custom_event", details={"key": "value"})
        assert entry.event_type == "custom_event"
        assert entry.session_id == "test-session-001"
        assert entry.details["key"] == "value"
        assert entry.timestamp  # non-empty
        assert logger.entry_count == 1

    def test_log_tool_call(self, logger):
        entry = logger.log_tool_call(
            tool_name="scan_ports",
            args={"target": "10.0.0.1"},
            result="Port 80 open",
            duration_ms=1500,
        )
        assert entry.event_type == "tool_call"
        assert entry.tool_name == "scan_ports"
        assert entry.tool_args == {"target": "10.0.0.1"}
        assert entry.tool_result == "Port 80 open"
        assert entry.duration_ms == 1500

    def test_log_llm_call(self, logger):
        entry = logger.log_llm_call(
            model="claude-sonnet-4-6",
            input_tokens=1000,
            output_tokens=200,
            cost_usd=0.006,
        )
        assert entry.event_type == "llm_call"
        assert entry.details["model"] == "claude-sonnet-4-6"
        assert entry.details["input_tokens"] == 1000

    def test_log_command(self, logger):
        entry = logger.log_command(
            command="nmap -sV 10.0.0.1",
            exit_code=0,
            output="Nmap scan report...",
        )
        assert entry.event_type == "command"
        assert entry.details["command"] == "nmap -sV 10.0.0.1"

    def test_log_finding(self, logger):
        entry = logger.log_finding(
            description="Path traversal in Apache",
            severity="high",
            cve="CVE-2021-41773",
        )
        assert entry.event_type == "finding"
        assert entry.severity == "high"
        assert entry.details["cve"] == "CVE-2021-41773"

    def test_log_approval(self, logger):
        entry = logger.log_approval(
            prompt="Execute exploit?",
            approved=True,
        )
        assert entry.event_type == "approval"
        assert entry.details["approved"] is True

    def test_log_error(self, logger):
        entry = logger.log_error("Connection refused", port=80)
        assert entry.event_type == "error"
        assert entry.severity == "error"
        assert entry.details["error"] == "Connection refused"

    def test_entries_written_to_file(self, logger):
        logger.log_tool_call("scan_ports", {"target": "10.0.0.1"}, "result")
        logger.log_tool_call("detect_services", {"target": "10.0.0.1"}, "result2")

        audit_file = logger.log_dir / "audit.jsonl"
        assert audit_file.exists()
        lines = audit_file.read_text().strip().split("\n")
        assert len(lines) == 2

        parsed = json.loads(lines[0])
        assert parsed["tool_name"] == "scan_ports"

    def test_command_log_separate_file(self, logger):
        logger.log_command("nmap 10.0.0.1", 0, "output")
        cmd_file = logger.log_dir / "commands.jsonl"
        assert cmd_file.exists()
        lines = cmd_file.read_text().strip().split("\n")
        assert len(lines) == 1

    def test_finding_log_separate_file(self, logger):
        logger.log_finding("XSS found", severity="medium")
        findings_file = logger.log_dir / "findings.jsonl"
        assert findings_file.exists()

    def test_agent_log_separate_file(self, logger):
        logger.log("tool_call", agent="recon", tool_name="scan_ports")
        agents_file = logger.log_dir / "agents.jsonl"
        assert agents_file.exists()

    def test_main_agent_not_in_agents_log(self, logger):
        logger.log("tool_call", agent="main", tool_name="scan_ports")
        agents_file = logger.log_dir / "agents.jsonl"
        assert not agents_file.exists()

    def test_read_log(self, logger):
        logger.log_tool_call("scan_ports", {}, "result1")
        logger.log_tool_call("detect_services", {}, "result2")

        entries = logger.read_log("audit.jsonl")
        assert len(entries) == 2
        assert entries[0].tool_name == "scan_ports"
        assert entries[1].tool_name == "detect_services"

    def test_read_empty_log(self, logger):
        entries = logger.read_log("nonexistent.jsonl")
        assert entries == []

    def test_get_findings(self, logger):
        logger.log_finding("vuln1", severity="high")
        logger.log_finding("vuln2", severity="low")
        findings = logger.get_findings()
        assert len(findings) == 2

    def test_get_commands(self, logger):
        logger.log_command("nmap", 0, "output")
        commands = logger.get_commands()
        assert len(commands) == 1

    def test_tool_result_truncation(self, logger):
        long_result = "x" * 5000
        entry = logger.log_tool_call("test", {}, long_result)
        assert len(entry.tool_result) == 2000

    def test_tool_call_redacts_credentials_before_write(self, logger):
        result = json.dumps(
            {
                "bearer_tokens": [
                    {
                        "value": "Bearer alphabeticcredential",
                        "url": "https://target.test/api",
                    }
                ],
                "total_tokens": 1,
            }
        )

        entry = logger.log_tool_call(
            "extract_session_tokens",
            {"token": "argument-secret", "target": "target.test"},
            result,
        )
        persisted = logger.read_log()[0]

        assert entry.tool_args == {"token": "[REDACTED-SECRET]", "target": "target.test"}
        assert json.loads(entry.tool_result)["bearer_tokens"][0]["value"] == (
            "[REDACTED-SECRET]"
        )
        assert persisted.tool_args == entry.tool_args
        assert persisted.tool_result == entry.tool_result
        assert json.loads(entry.tool_result)["total_tokens"] == 1

    def test_entry_count(self, logger):
        assert logger.entry_count == 0
        logger.log("event1")
        logger.log("event2")
        logger.log("event3")
        assert logger.entry_count == 3


# --- SessionMetrics ---


class TestSessionMetrics:
    def _make_entries(self):
        """Create a list of AuditEntry objects for testing."""
        return [
            AuditEntry(
                timestamp="2025-01-01T10:00:00+00:00",
                session_id="test",
                event_type="llm_call",
                details={
                    "model": "claude-sonnet-4-6",
                    "input_tokens": 1000,
                    "output_tokens": 200,
                    "cost_usd": 0.006,
                },
            ),
            AuditEntry(
                timestamp="2025-01-01T10:00:05+00:00",
                session_id="test",
                event_type="tool_call",
                agent="recon",
                tool_name="scan_ports",
            ),
            AuditEntry(
                timestamp="2025-01-01T10:00:10+00:00",
                session_id="test",
                event_type="tool_call",
                agent="main",
                tool_name="scan_ports",
            ),
            AuditEntry(
                timestamp="2025-01-01T10:00:15+00:00",
                session_id="test",
                event_type="command",
                details={"command": "nmap", "exit_code": 0, "output": "..."},
            ),
            AuditEntry(
                timestamp="2025-01-01T10:00:20+00:00",
                session_id="test",
                event_type="finding",
                severity="critical",
                details={"description": "RCE", "cve": "CVE-2021-1234"},
            ),
            AuditEntry(
                timestamp="2025-01-01T10:00:25+00:00",
                session_id="test",
                event_type="finding",
                severity="low",
                details={"description": "Info disclosure"},
            ),
            AuditEntry(
                timestamp="2025-01-01T10:00:30+00:00",
                session_id="test",
                event_type="approval",
                details={"prompt": "Run exploit?", "approved": True},
            ),
            AuditEntry(
                timestamp="2025-01-01T10:00:35+00:00",
                session_id="test",
                event_type="approval",
                details={"prompt": "Delete file?", "approved": False},
            ),
        ]

    def test_from_audit_entries(self):
        entries = self._make_entries()
        metrics = SessionMetrics.from_audit_entries("test", entries)

        assert metrics.session_id == "test"
        assert metrics.total_llm_calls == 1
        assert metrics.total_tool_calls == 2
        assert metrics.total_commands == 1
        assert metrics.total_findings == 2
        assert metrics.total_approvals == 2
        assert metrics.approvals_granted == 1
        assert metrics.approvals_denied == 1

    def test_token_and_cost_aggregation(self):
        entries = self._make_entries()
        metrics = SessionMetrics.from_audit_entries("test", entries)

        assert metrics.total_input_tokens == 1000
        assert metrics.total_output_tokens == 200
        assert metrics.total_cost_usd == pytest.approx(0.006)

    def test_findings_by_severity(self):
        entries = self._make_entries()
        metrics = SessionMetrics.from_audit_entries("test", entries)

        assert metrics.findings_critical == 1
        assert metrics.findings_low == 1
        assert metrics.findings_high == 0

    def test_agent_tool_calls(self):
        entries = self._make_entries()
        metrics = SessionMetrics.from_audit_entries("test", entries)

        assert metrics.agent_tool_calls.get("recon") == 1
        assert metrics.agent_tool_calls.get("main") == 1

    def test_tool_call_counts(self):
        entries = self._make_entries()
        metrics = SessionMetrics.from_audit_entries("test", entries)

        assert metrics.tool_call_counts.get("scan_ports") == 2

    def test_duration(self):
        entries = self._make_entries()
        metrics = SessionMetrics.from_audit_entries("test", entries)

        assert metrics.total_duration_seconds == 35.0

    def test_summary(self):
        entries = self._make_entries()
        metrics = SessionMetrics.from_audit_entries("test", entries)
        summary = metrics.summary()

        assert "test" in summary
        assert "LLM calls: 1" in summary
        assert "Tool calls: 2" in summary
        assert "Findings: 2" in summary

    def test_empty_entries(self):
        metrics = SessionMetrics.from_audit_entries("empty", [])
        assert metrics.total_llm_calls == 0
        assert metrics.total_tool_calls == 0
        assert metrics.total_duration_seconds == 0.0


# --- Runtime -> audit cost reconciliation ---

_MODEL = "claude-sonnet-4-6"


class _StubLLM:
    """Offline model client that replays a fixed list of token usages."""

    provider_name = "offline"

    def __init__(self, usages):
        self._usages = iter(usages)

    async def achat_stream(self, **kwargs):
        prompt, completion = next(self._usages)
        return SimpleNamespace(
            usage=SimpleNamespace(
                prompt_tokens=prompt,
                completion_tokens=completion,
                total_tokens=prompt + completion,
            ),
            first_text="ok",
            tool_calls=[],
            provider_model_name=_MODEL,
        )


def _run_session(session_id, usages):
    """Drive the real assistant step once per usage; return the audit rows."""
    graph = NativeAgentGraph(
        llm=_StubLLM(usages),
        native_tools=[],
        tools=[],
        system_prompt_fn=lambda state: "",
        model_name=_MODEL,
        session_id=session_id,
        state_updater_fn=None,
        knowledge_graph_populator_fn=None,
        input_guardrail_tool_names=set(),
        output_guardrail_tool_names=set(),
        enable_cost_tracker=True,
        enable_episodic_memory=False,
        enable_audit=True,
        enable_knowledge_graph=False,
        enable_input_guardrail=False,
        enable_output_guardrail=False,
        enable_event_bus=False,
        enable_context_summarizer=False,
    )
    state = {}
    for _ in usages:
        asyncio.run(graph._aassistant_step(state))
    return graph.audit_logger.read_log()


class TestRuntimeAuditCost:
    @pytest.fixture(autouse=True)
    def _isolated(self, tmp_path, monkeypatch):
        monkeypatch.setattr(AuditLogger, "BASE_DIR", tmp_path)
        monkeypatch.setattr(CostTracker, "_instance", None)

    def test_each_llm_row_records_that_call(self):
        usages = [(1_000, 200), (2_000, 400), (3_000, 600)]
        expected = [CostTracker.estimate_cost(i, o, _MODEL) for i, o in usages]

        entries = _run_session("sess-a", usages)

        rows = [e.details["cost_usd"] for e in entries if e.event_type == "llm_call"]
        assert rows == pytest.approx(expected)
        metrics = SessionMetrics.from_audit_entries("sess-a", entries)
        assert metrics.total_llm_calls == 3
        assert metrics.total_input_tokens + metrics.total_output_tokens == 7_200
        assert metrics.total_cost_usd == pytest.approx(sum(expected))

    def test_second_session_in_same_process_is_not_charged_for_the_first(self):
        _run_session("sess-a", [(1_000, 200)] * 3)
        one_call = CostTracker.estimate_cost(1_000, 200, _MODEL)

        entries = _run_session("sess-b", [(1_000, 200)])

        metrics = SessionMetrics.from_audit_entries("sess-b", entries)
        assert metrics.total_cost_usd == pytest.approx(one_call)
        # The process-wide tracker still covers both sessions.
        assert CostTracker().total_cost_usd == pytest.approx(4 * one_call)


# --- Runtime -> audit approval decisions ---


class _ScriptedLLM:
    """Offline model client that replays prepared responses in order."""

    provider_name = "offline"

    def __init__(self, responses):
        self._responses = iter(responses)

    async def achat_stream(self, **kwargs):
        text, tool_calls = next(self._responses)
        return SimpleNamespace(
            usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15),
            first_text=text,
            texts=[text] if text else [],
            tool_calls=tool_calls,
            reasoning_content=None,
            provider_model_name=_MODEL,
        )


class TestRuntimeAuditApprovals:
    @pytest.fixture(autouse=True)
    def _isolated(self, tmp_path, monkeypatch):
        monkeypatch.setattr(AuditLogger, "BASE_DIR", tmp_path)
        monkeypatch.setattr(CostTracker, "_instance", None)

    def test_each_approval_decision_is_recorded_before_its_tool_call(self):
        @tool
        def gated_scan(target: str) -> str:
            """Scan a target after approval."""
            return "scan ok" if interrupt(f"Approve scan of {target}?") else "scan denied"

        @tool
        def gated_exploit(target: str) -> str:
            """Exploit a target after approval."""
            return "exploit ok" if interrupt(f"Approve exploit of {target}?") else "exploit denied"

        batch = [
            ToolCall("c1", "gated_scan", json.dumps({"target": "10.0.0.1"})),
            ToolCall("c2", "gated_exploit", json.dumps({"target": "10.0.0.1"})),
        ]
        graph = build_react_graph(
            llm_with_tools=_ScriptedLLM([("", batch), ("done", [])]),
            tools=[gated_scan, gated_exploit],
            system_prompt_fn=lambda state: "",
            model_name=_MODEL,
            session_id="sess-approvals",
            enable_audit=True,
            enable_knowledge_graph=False,
            enable_episodic_memory=False,
            enable_context_summarizer=False,
            enable_event_bus=False,
        )
        config = {"configurable": {"thread_id": "t"}}

        async def session():
            await graph.ainvoke({"messages": [{"role": "user", "content": "go"}]}, config)
            await graph.ainvoke(Command(resume=True), config)  # the scan
            await graph.ainvoke(Command(resume=False), config)  # the exploit

        asyncio.run(session())
        entries = graph.audit_logger.read_log()

        trail = [
            (e.event_type, e.tool_name, e.details.get("approved"))
            for e in entries
            if e.event_type in ("approval", "tool_call")
        ]
        assert trail == [
            ("approval", "gated_scan", True),
            ("tool_call", "gated_scan", None),
            ("approval", "gated_exploit", False),
            ("tool_call", "gated_exploit", None),
        ]
        scan_approval = next(e for e in entries if e.event_type == "approval")
        assert scan_approval.details["prompt"] == "Approve scan of 10.0.0.1?"
        assert scan_approval.tool_args == {"target": "10.0.0.1"}

        metrics = SessionMetrics.from_audit_entries("sess-approvals", entries)
        assert (metrics.total_approvals, metrics.approvals_granted, metrics.approvals_denied) == (
            2,
            1,
            1,
        )

    def test_a_tool_that_needs_no_approval_records_none(self):
        @tool
        def plain_lookup(target: str) -> str:
            """Look something up without asking."""
            return "looked up"

        graph = build_react_graph(
            llm_with_tools=_ScriptedLLM(
                [("", [ToolCall("c1", "plain_lookup", json.dumps({"target": "x"}))]), ("done", [])]
            ),
            tools=[plain_lookup],
            system_prompt_fn=lambda state: "",
            model_name=_MODEL,
            session_id="sess-plain",
            enable_audit=True,
            enable_knowledge_graph=False,
            enable_episodic_memory=False,
            enable_context_summarizer=False,
            enable_event_bus=False,
        )
        config = {"configurable": {"thread_id": "t"}}

        asyncio.run(graph.ainvoke({"messages": [{"role": "user", "content": "go"}]}, config))
        # A stray resume with nothing pending must not invent a decision.
        asyncio.run(graph.ainvoke(Command(resume=True), config))

        kinds = [e.event_type for e in graph.audit_logger.read_log()]
        assert "approval" not in kinds
        assert kinds.count("tool_call") == 1
