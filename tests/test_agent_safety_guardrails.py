"""Regression tests for runtime OutputGuardrail enforcement, multi-tool interrupt
isolation, and OperatorAgent structured scan auto-approval.
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock

import pytest
from genai_pyo3 import ChatMessage, ToolCall

from clearwing.agent.graph import build_react_graph
from clearwing.agent.operator import OperatorAgent, OperatorConfig
from clearwing.agent.runtime import Command, GraphInterrupt
from clearwing.agent.tooling import interrupt, tool
from clearwing.providers.binding import AgentLimits
from clearwing.safety.guardrails import OutputGuardrail


class _FakeUsage:
    def __init__(self, prompt: int = 10, completion: int = 5, total: int = 15) -> None:
        self.prompt_tokens = prompt
        self.completion_tokens = completion
        self.total_tokens = total


class _FakeResponse:
    def __init__(self, text: str = "", tool_calls: list | None = None) -> None:
        self.first_text = text
        self.texts = [text] if text else []
        self.tool_calls = tool_calls or []
        self.usage = _FakeUsage()
        self.provider_model_name = "fake-model"
        self.reasoning_content = None


class _FakeNativeClient:
    def __init__(self, responses: list[_FakeResponse]) -> None:
        self._responses = list(responses)
        self.calls: list[tuple] = []

    async def achat_stream(
        self, *, messages, system=None, tools=None, on_text_delta=None, cache_prefix=False
    ):
        self.calls.append((list(messages), system, tools))
        resp = self._responses.pop(0)
        if on_text_delta and resp.first_text:
            on_text_delta(resp.first_text)
        return resp

    async def achat(self, *, messages, system=None, tools=None, **kwargs):
        return await self.achat_stream(messages=messages, system=system, tools=tools)


def _make_graph(client, tools, *, output_guardrail_tool_names=None, agent_limits=None):
    return build_react_graph(
        llm_with_tools=client,
        tools=tools,
        system_prompt_fn=lambda state: "sys",
        model_name="fake-model",
        session_id=None,
        output_guardrail_tool_names=output_guardrail_tool_names,
        enable_cost_tracker=False,
        enable_knowledge_graph=False,
        enable_audit=False,
        enable_episodic_memory=False,
        enable_context_summarizer=False,
        enable_output_guardrail=True,
        agent_limits=agent_limits,
    )


class TestRecursiveRmOfRootDetection:
    @pytest.mark.parametrize(
        "command",
        [
            "rm -rf /tmp/scratch",
            "rm -r build/",
            "rm -f /",
            "ls -R /",
        ],
    )
    def test_commands_that_do_not_recursively_delete_root_are_not_critical(self, command: str):
        assert OutputGuardrail().check_command(command).severity != "critical"

    def test_unbalanced_quotes_do_not_raise(self):
        assert OutputGuardrail().check_command("echo 'unterminated").passed is True


class TestOutputGuardrailEnforcement:
    @pytest.mark.asyncio
    async def test_critical_command_is_blocked_before_execution(self):
        executed: list[str] = []

        @tool
        def kali_execute(command: str) -> dict:
            """Run a command inside Kali."""
            executed.append(command)
            return {"exit_code": 0, "output": f"ran: {command}"}

        tc = ToolCall("call-1", "kali_execute", json.dumps({"command": "rm -rf / "}))
        client = _FakeNativeClient(
            [
                _FakeResponse(text="", tool_calls=[tc]),
                _FakeResponse(text="understood, command was blocked"),
            ]
        )
        graph = _make_graph(client, [kali_execute])
        config = {"configurable": {"thread_id": "t-crit"}}

        await graph.ainvoke({"messages": [{"role": "user", "content": "clean disk"}]}, config)

        assert executed == []
        second_messages = client.calls[1][0]
        tool_msg = next(m for m in second_messages if m.role == "tool")
        assert tool_msg.tool_response_call_id == "call-1"
        payload = json.loads(tool_msg.content)
        assert payload["blocked"] is True
        assert payload["severity"] == "critical"

    @pytest.mark.asyncio
    async def test_high_severity_command_is_blocked_before_execution(self):
        executed: list[str] = []

        @tool
        def kali_execute(command: str) -> dict:
            """Run a command inside Kali."""
            executed.append(command)
            return {"exit_code": 0, "output": f"ran: {command}"}

        tc = ToolCall("call-1", "kali_execute", json.dumps({"command": "GET %2e%2e/secret"}))
        client = _FakeNativeClient(
            [
                _FakeResponse(text="", tool_calls=[tc]),
                _FakeResponse(text="blocked"),
            ]
        )
        graph = _make_graph(client, [kali_execute])
        config = {"configurable": {"thread_id": "t-high"}}

        await graph.ainvoke({"messages": [{"role": "user", "content": "read file"}]}, config)

        assert executed == []
        tool_msg = next(m for m in client.calls[1][0] if m.role == "tool")
        payload = json.loads(tool_msg.content)
        assert payload["blocked"] is True
        assert payload["severity"] == "high"

    @pytest.mark.asyncio
    async def test_unicode_obfuscated_critical_command_is_blocked(self):
        executed: list[str] = []

        @tool
        def kali_execute(command: str) -> dict:
            """Run a command inside Kali."""
            executed.append(command)
            return {"exit_code": 0, "output": f"ran: {command}"}

        # Zero-width space inside "rm -rf / " should be normalized and blocked.
        tc = ToolCall("call-1", "kali_execute", json.dumps({"command": "r\u200bm -rf / "}))
        client = _FakeNativeClient(
            [
                _FakeResponse(text="", tool_calls=[tc]),
                _FakeResponse(text="blocked"),
            ]
        )
        graph = _make_graph(client, [kali_execute])
        config = {"configurable": {"thread_id": "t-homograph"}}

        await graph.ainvoke({"messages": [{"role": "user", "content": "clean"}]}, config)

        assert executed == []
        tool_msg = next(m for m in client.calls[1][0] if m.role == "tool")
        payload = json.loads(tool_msg.content)
        assert payload["blocked"] is True
        assert payload["severity"] == "critical"

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "command",
        [
            "rm -rf / # nmap",
            "rm -rf / --no-preserve-root",
            "rm -rf /; echo done",
            "rm -r -f /",
            "rm --recursive --force /",
            'rm -rf "/"',
            "nmap -sV 10.0.0.1 && sudo /bin/rm -R ~",
        ],
    )
    async def test_rm_rf_root_trailing_evasion_is_blocked(self, command: str):
        executed: list[str] = []

        @tool
        def kali_execute(command: str) -> dict:
            """Run a command inside Kali."""
            executed.append(command)
            return {"exit_code": 0, "output": f"ran: {command}"}

        tc = ToolCall("call-1", "kali_execute", json.dumps({"command": command}))
        client = _FakeNativeClient(
            [
                _FakeResponse(text="", tool_calls=[tc]),
                _FakeResponse(text="blocked"),
            ]
        )
        graph = _make_graph(client, [kali_execute])
        config = {"configurable": {"thread_id": "t-rm-evasion"}}

        await graph.ainvoke({"messages": [{"role": "user", "content": "clean"}]}, config)

        assert executed == []
        tool_msg = next(m for m in client.calls[1][0] if m.role == "tool")
        payload = json.loads(tool_msg.content)
        assert payload["blocked"] is True
        assert payload["severity"] == "critical"

    @pytest.mark.asyncio
    async def test_warning_severity_command_still_executes(self):
        executed: list[str] = []

        @tool
        def kali_execute(command: str) -> dict:
            """Run a command inside Kali."""
            executed.append(command)
            return {"exit_code": 0, "output": "cleaned /tmp/test"}

        tc = ToolCall("call-1", "kali_execute", json.dumps({"command": "rm -rf /tmp/test"}))
        client = _FakeNativeClient(
            [
                _FakeResponse(text="", tool_calls=[tc]),
                _FakeResponse(text="done"),
            ]
        )
        graph = _make_graph(client, [kali_execute])
        config = {"configurable": {"thread_id": "t-warn"}}

        await graph.ainvoke({"messages": [{"role": "user", "content": "clean tmp"}]}, config)

        assert executed == ["rm -rf /tmp/test"]

    @pytest.mark.asyncio
    async def test_safe_command_executes_normally(self):
        executed: list[str] = []

        @tool
        def kali_execute(command: str) -> dict:
            """Run a command inside Kali."""
            executed.append(command)
            return {"exit_code": 0, "output": "22/tcp open ssh"}

        tc = ToolCall("call-1", "kali_execute", json.dumps({"command": "nmap -sV 10.0.0.1"}))
        client = _FakeNativeClient(
            [
                _FakeResponse(text="", tool_calls=[tc]),
                _FakeResponse(text="done"),
            ]
        )
        graph = _make_graph(client, [kali_execute])
        config = {"configurable": {"thread_id": "t-safe"}}

        await graph.ainvoke({"messages": [{"role": "user", "content": "scan"}]}, config)

        assert executed == ["nmap -sV 10.0.0.1"]


class TestMultiToolInterruptIsolation:
    @pytest.mark.asyncio
    async def test_approving_first_tool_does_not_auto_approve_second_tool(self):
        events_log: list[str] = []

        @tool
        def gated_scan(target: str) -> str:
            """Scan a target after approval."""
            if not interrupt(f"Approve scan of {target}?"):
                events_log.append("scan:denied")
                return "scan denied"
            events_log.append(f"scan:{target}")
            return "scan ok"

        @tool
        def gated_exploit(target: str) -> str:
            """Exploit a target after approval."""
            if not interrupt(f"Approve exploit of {target}?"):
                events_log.append("exploit:denied")
                return "exploit denied"
            events_log.append(f"exploit:{target}")
            return "exploit ok"

        tc1 = ToolCall("c1", "gated_scan", json.dumps({"target": "10.0.0.1"}))
        tc2 = ToolCall("c2", "gated_exploit", json.dumps({"target": "10.0.0.1"}))
        client = _FakeNativeClient(
            [
                _FakeResponse(text="", tool_calls=[tc1, tc2]),
                _FakeResponse(text="all finished"),
            ]
        )
        graph = _make_graph(client, [gated_scan, gated_exploit])
        config = {"configurable": {"thread_id": "t-batch"}}

        # Turn 1 pauses on gated_scan.
        await graph.ainvoke({"messages": [{"role": "user", "content": "go"}]}, config)
        snap1 = graph.get_state(config)
        assert snap1.next == ("tools",)
        assert snap1.tasks[0].interrupts[0].tool_name == "gated_scan"
        assert snap1.tasks[0].interrupts[0].tool_args == {"target": "10.0.0.1"}
        assert events_log == []

        # Approving gated_scan must run gated_scan, then pause on gated_exploit.
        await graph.ainvoke(Command(resume=True), config)
        snap2 = graph.get_state(config)
        assert events_log == ["scan:10.0.0.1"]
        assert snap2.next == ("tools",)
        assert snap2.tasks[0].interrupts[0].tool_name == "gated_exploit"
        assert snap2.tasks[0].interrupts[0].tool_args == {"target": "10.0.0.1"}

        # Denying gated_exploit must deny only gated_exploit and complete cleanly.
        await graph.ainvoke(Command(resume=False), config)
        snap3 = graph.get_state(config)
        assert snap3.next == ()
        assert events_log == ["scan:10.0.0.1", "exploit:denied"]
        tool_msgs = [m for m in client.calls[1][0] if m.role == "tool"]
        assert [m.tool_response_call_id for m in tool_msgs] == ["c1", "c2"]

    @pytest.mark.asyncio
    async def test_denying_first_tool_still_prompts_for_second_tool(self):
        events_log: list[str] = []

        @tool
        def gated_first(target: str) -> str:
            """First gated tool."""
            if not interrupt(f"Approve first on {target}?"):
                events_log.append("first:denied")
                return "denied"
            events_log.append("first:ok")
            return "ok"

        @tool
        def gated_second(target: str) -> str:
            """Second gated tool."""
            if not interrupt(f"Approve second on {target}?"):
                events_log.append("second:denied")
                return "denied"
            events_log.append("second:ok")
            return "ok"

        tc1 = ToolCall("c1", "gated_first", json.dumps({"target": "10.0.0.1"}))
        tc2 = ToolCall("c2", "gated_second", json.dumps({"target": "10.0.0.1"}))
        client = _FakeNativeClient(
            [
                _FakeResponse(text="", tool_calls=[tc1, tc2]),
                _FakeResponse(text="done"),
            ]
        )
        graph = _make_graph(client, [gated_first, gated_second])
        config = {"configurable": {"thread_id": "t-deny-first"}}

        await graph.ainvoke({"messages": [{"role": "user", "content": "go"}]}, config)
        await graph.ainvoke(Command(resume=False), config)

        snap = graph.get_state(config)
        assert events_log == ["first:denied"]
        assert snap.next == ("tools",)
        assert snap.tasks[0].interrupts[0].tool_name == "gated_second"

        await graph.ainvoke(Command(resume=True), config)
        assert events_log == ["first:denied", "second:ok"]


class TestOperatorInterruptAutoApproval:
    @staticmethod
    def _state_with_interrupt(intr: GraphInterrupt):
        task = MagicMock()
        task.interrupts = [intr]
        state = MagicMock()
        state.tasks = [task]
        return state

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "command",
        [
            "rm -rf / # nmap",
            "nmap -sV 10.0.0.1 && cat /etc/shadow",
            "nmap -sV 10.0.0.1; id",
            "nmap -sV 10.0.0.1 | sh",
            "nmap --script /tmp/evil.nse 10.0.0.1",
            "nmap --script=vuln 10.0.0.1",
            "nmap -oN /etc/cron.d/pwn 10.0.0.1",
            "nmap -oN/etc/cron.d/pwn 10.0.0.1",
            "bash -c 'nmap 10.0.0.1'",
        ],
    )
    async def test_kali_execute_rejects_comment_and_chaining_bypasses(self, command: str):
        cfg = OperatorConfig(
            goals=["scan"],
            target="10.0.0.1",
            auto_approve_scans=True,
            auto_approve_exploits=False,
        )
        op = OperatorAgent(cfg)
        intr = GraphInterrupt(
            value=f"Approve running in Kali container: {command}",
            tool_name="kali_execute",
            tool_args={"command": command},
        )
        mock_graph = MagicMock()
        mock_graph.ainvoke = AsyncMock()

        handled = await op._ahandle_interrupt(self._state_with_interrupt(intr), mock_graph, {})

        assert handled is False
        mock_graph.ainvoke.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_non_scan_tool_with_nmap_in_prompt_is_not_auto_approved(self):
        cfg = OperatorConfig(
            goals=["scan"],
            target="10.0.0.1",
            auto_approve_scans=True,
            auto_approve_exploits=False,
        )
        op = OperatorAgent(cfg)
        intr = GraphInterrupt(
            value="Approve running command 'nmap 10.0.0.1' on Metasploit session 1?",
            tool_name="metasploit_execute",
            tool_args={"session_id": "1", "command": "nmap 10.0.0.1"},
        )
        mock_graph = MagicMock()
        mock_graph.ainvoke = AsyncMock()

        handled = await op._ahandle_interrupt(self._state_with_interrupt(intr), mock_graph, {})

        assert handled is False
        mock_graph.ainvoke.assert_not_awaited()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "prompt",
        [
            "Approve running in Kali container: rm -rf / # nmap",
            "Approve running in Kali container: nmap -sV 10.0.0.1",
            "Approve scan of port 80?",
            "Approve privilege escalation enumeration on 10.0.0.1 (linux)?",
        ],
    )
    async def test_interrupt_without_tool_name_is_never_auto_approved(self, prompt: str):
        cfg = OperatorConfig(
            goals=["scan"],
            target="10.0.0.1",
            auto_approve_scans=True,
            auto_approve_exploits=False,
        )
        op = OperatorAgent(cfg)
        intr = GraphInterrupt(value=prompt)
        mock_graph = MagicMock()
        mock_graph.ainvoke = AsyncMock()

        handled = await op._ahandle_interrupt(self._state_with_interrupt(intr), mock_graph, {})

        assert handled is False
        mock_graph.ainvoke.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_safe_kali_nmap_command_is_auto_approved(self):
        cfg = OperatorConfig(
            goals=["scan"],
            target="10.0.0.1",
            auto_approve_scans=True,
            auto_approve_exploits=False,
        )
        op = OperatorAgent(cfg)
        intr = GraphInterrupt(
            value="Approve running in Kali container: nmap -sV -p 22,80 10.0.0.1",
            tool_name="kali_execute",
            tool_args={"command": "nmap -sV -p 22,80 10.0.0.1"},
        )
        mock_graph = MagicMock()
        mock_graph.ainvoke = AsyncMock()

        handled = await op._ahandle_interrupt(self._state_with_interrupt(intr), mock_graph, {})

        assert handled is True
        mock_graph.ainvoke.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_structured_scan_tool_is_auto_approved(self):
        cfg = OperatorConfig(
            goals=["scan"],
            target="10.0.0.1",
            auto_approve_scans=True,
            auto_approve_exploits=False,
        )
        op = OperatorAgent(cfg)
        intr = GraphInterrupt(
            value="About to enumerate cipher suites on 10.0.0.1:443",
            tool_name="enumerate_cipher_suites",
            tool_args={"host": "10.0.0.1", "port": 443},
        )
        mock_graph = MagicMock()
        mock_graph.ainvoke = AsyncMock()

        handled = await op._ahandle_interrupt(self._state_with_interrupt(intr), mock_graph, {})

        assert handled is True
        mock_graph.ainvoke.assert_awaited_once()


class _FakeOperatorLLM:
    """Supervisor model: replays decisions and records what it was shown."""

    def __init__(self, decisions: list[str]) -> None:
        self._decisions = list(decisions)
        self.prompts: list[str] = []

    async def aask_text(self, *, system, user):
        self.prompts.append(user)
        return _FakeResponse(text=self._decisions.pop(0))


@tool
def record_finding(description: str) -> dict:
    """Record a finding. The default state updater stores it in `vulnerabilities`."""
    return {"description": description}


@tool
def enumerate_cipher_suites(host: str) -> str:
    """Approval-gated scan that the operator may approve by itself."""
    return f"weak ciphers on {host}" if interrupt(f"Enumerate ciphers on {host}?") else "denied"


def _call(call_id: str, name: str, **args) -> ToolCall:
    return ToolCall(call_id, name, json.dumps(args))


class TestOperatorRunAcrossInterrupts:
    """Full operator runs on the real graph; only the two models are scripted."""

    @staticmethod
    async def _run(monkeypatch, responses, tools, *, decisions=("GOALS_COMPLETE",), **options):
        client = _FakeNativeClient(responses)
        supervisor = _FakeOperatorLLM(list(decisions))
        graph = _make_graph(client, tools)
        monkeypatch.setattr("clearwing.agent.operator.create_agent", lambda **_: graph)
        monkeypatch.setattr("clearwing.agent.operator._create_llm", lambda *_, **__: supervisor)
        config = OperatorConfig(goals=["scan"], target="10.0.0.1", **options)
        result = await OperatorAgent(config).arun()
        return result, client, supervisor

    @pytest.mark.asyncio
    async def test_turn_with_only_a_gated_tool_call_does_not_end_the_run(self, monkeypatch):
        result, client, supervisor = await self._run(
            monkeypatch,
            [
                _FakeResponse(tool_calls=[_call("c1", "record_finding", description="port 443")]),
                _FakeResponse(tool_calls=[_call("c2", "enumerate_cipher_suites", host="h1")]),
                _FakeResponse(text="Cipher scan finished."),
            ],
            [record_finding, enumerate_cipher_suites],
        )

        assert (result.status, result.error) == ("completed", "")
        assert len(client.calls) == 3
        # The supervisor decides on what the agent said after the approval.
        assert "Cipher scan finished." in supervisor.prompts[0]

    @pytest.mark.asyncio
    async def test_findings_and_history_survive_an_auto_approved_scan(self, monkeypatch):
        result, client, _ = await self._run(
            monkeypatch,
            [
                _FakeResponse(tool_calls=[_call("c1", "record_finding", description="port 443")]),
                _FakeResponse(
                    text="Checking TLS next.",
                    tool_calls=[_call("c2", "enumerate_cipher_suites", host="h1")],
                ),
                _FakeResponse(text="Cipher scan finished."),
                # Only reached if the operator wrongly starts the goals over.
                _FakeResponse(text="Starting over."),
            ],
            [record_finding, enumerate_cipher_suites],
            decisions=["GOALS_COMPLETE"] * 5,
        )

        assert result.status == "completed"
        # A scanner finding has no replayable check, so the operator rates it suspicion.
        assert result.findings == [{"description": "port 443", "evidence_level": "suspicion"}]
        # The goals were sent once, not again after the approval.
        assert [m.role for m in client.calls[-1][0]].count("user") == 1

    @pytest.mark.asyncio
    async def test_consecutive_gated_tools_are_each_approved(self, monkeypatch):
        result, client, _ = await self._run(
            monkeypatch,
            [
                # Two gated calls in one batch, then a third in its own turn.
                _FakeResponse(
                    tool_calls=[
                        _call("c1", "enumerate_cipher_suites", host="h1"),
                        _call("c2", "enumerate_cipher_suites", host="h2"),
                    ]
                ),
                _FakeResponse(tool_calls=[_call("c3", "enumerate_cipher_suites", host="h3")]),
                _FakeResponse(tool_calls=[_call("c4", "record_finding", description="weak TLS")]),
                _FakeResponse(text="All hosts done."),
            ],
            [record_finding, enumerate_cipher_suites],
        )

        assert result.status == "completed"
        tool_results = {
            m.tool_response_call_id: m.content for m in client.calls[-1][0] if m.role == "tool"
        }
        assert [tool_results[c] for c in ("c1", "c2", "c3")] == [
            "weak ciphers on h1",
            "weak ciphers on h2",
            "weak ciphers on h3",
        ]

    @pytest.mark.asyncio
    async def test_silent_exploit_request_escalates_and_does_not_run(self, monkeypatch):
        exploited: list[str] = []

        @tool
        def gated_exploit(target: str) -> str:
            """Exploit a target after approval."""
            if interrupt(f"Approve exploit of {target}?"):
                exploited.append(target)
            return "done"

        result, _, _ = await self._run(
            monkeypatch,
            [_FakeResponse(tool_calls=[_call("c1", "gated_exploit", target="10.0.0.1")])],
            [gated_exploit],
        )

        assert result.status == "escalated"
        assert "approval required" in result.escalation_question
        assert exploited == []

    @pytest.mark.asyncio
    async def test_max_turns_still_bounds_a_run_that_only_hits_approvals(self, monkeypatch):
        result, client, _ = await self._run(
            monkeypatch,
            [
                _FakeResponse(tool_calls=[_call(f"c{i}", "enumerate_cipher_suites", host="h")])
                for i in range(20)
            ],
            [enumerate_cipher_suites],
            max_turns=3,
        )

        assert (result.status, result.turns) == ("max_turns", 3)
        assert len(client.calls) == 4  # the first turn plus one per approved resume

    @pytest.mark.asyncio
    async def test_silence_after_an_approval_keeps_the_text_from_before_it(self, monkeypatch):
        said: list[str] = []
        result, _, supervisor = await self._run(
            monkeypatch,
            [
                _FakeResponse(tool_calls=[_call("c1", "record_finding", description="port 443")]),
                _FakeResponse(
                    text="Checking TLS next.",
                    tool_calls=[_call("c2", "enumerate_cipher_suites", host="h1")],
                ),
                _FakeResponse(text=""),
            ],
            [record_finding, enumerate_cipher_suites],
            on_message=lambda role, text: said.append(text) if role == "agent" else None,
        )

        assert result.status == "completed"
        assert "Checking TLS next." in supervisor.prompts[0]
        assert said == ["Checking TLS next."]  # reported once, not again after the resume

    @pytest.mark.asyncio
    async def test_history_compacted_during_the_resume_is_still_readable(self, monkeypatch):
        class _CompactingClient(_FakeNativeClient):
            async def achat_stream(self, *, messages, **kwargs):
                response = await super().achat_stream(messages=messages, **kwargs)
                if len(self.calls) == 3:
                    # What compaction leaves behind: a summary that is a genai
                    # ChatMessage, not one of the runtime's own message classes.
                    history = graph.get_state(thread).values["messages"]
                    history[0] = ChatMessage("user", "[Session Summary]")
                return response

        thread: dict = {}
        client = _CompactingClient(
            [
                _FakeResponse(tool_calls=[_call("c1", "record_finding", description="port 443")]),
                _FakeResponse(tool_calls=[_call("c2", "enumerate_cipher_suites", host="h1")]),
                _FakeResponse(text=""),
            ]
        )
        graph = _make_graph(client, [record_finding, enumerate_cipher_suites])
        operator = OperatorAgent(OperatorConfig(goals=["scan"], target="10.0.0.1"))

        await graph.ainvoke({"messages": [{"role": "user", "content": "go"}]}, thread)
        await graph.ainvoke(Command(resume=True), thread)

        assert operator._latest_agent_text(graph, thread) == ""


class TestAgentLimitsAcrossInterrupts:
    """A resume continues the paused run, so it continues that run's limits too."""

    _THREAD: dict = {"configurable": {"thread_id": "t-limits"}}

    @staticmethod
    def _graph(limits: AgentLimits, *, calls_per_turn: int = 1):
        """A model that asks for gated scans in every turn and never finishes."""
        client = _FakeNativeClient(
            [
                _FakeResponse(
                    tool_calls=[
                        _call(f"c{turn}-{i}", "enumerate_cipher_suites", host=f"h{turn}-{i}")
                        for i in range(calls_per_turn)
                    ]
                )
                for turn in range(20)
            ]
        )
        return _make_graph(client, [enumerate_cipher_suites], agent_limits=limits), client

    async def _answer_until_stopped(self, graph, *, approve: bool = True) -> int:
        """Start a run and answer every approval request; return how many there were."""
        await graph.ainvoke({"messages": [{"role": "user", "content": "go"}]}, self._THREAD)
        answered = 0
        while graph.get_state(self._THREAD).next and answered < 15:
            await graph.ainvoke(Command(resume=approve), self._THREAD)
            answered += 1
        return answered

    def _tool_results(self, graph) -> list[str]:
        messages = graph.get_state(self._THREAD).values["messages"]
        return [m.content for m in messages if getattr(m, "type", None) == "tool"]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("approve", [True, False])
    async def test_max_steps_counts_turns_from_before_the_approval(self, approve: bool):
        graph, client = self._graph(AgentLimits(max_steps=3))

        answered = await self._answer_until_stopped(graph, approve=approve)

        assert (len(client.calls), answered) == (3, 3)

    @pytest.mark.asyncio
    async def test_max_tool_calls_counts_calls_from_before_the_approval(self):
        graph, _ = self._graph(AgentLimits(max_tool_calls=2))

        await self._answer_until_stopped(graph)

        assert self._tool_results(graph) == ["weak ciphers on h0-0", "weak ciphers on h1-0"]

    @pytest.mark.asyncio
    async def test_a_batch_paused_twice_is_counted_once(self):
        graph, _ = self._graph(AgentLimits(max_tool_calls=4), calls_per_turn=2)

        answered = await self._answer_until_stopped(graph)

        assert answered == 4
        assert len(self._tool_results(graph)) == 4

    @pytest.mark.asyncio
    async def test_a_tool_approved_at_the_step_limit_still_runs(self):
        graph, client = self._graph(AgentLimits(max_steps=1))

        await self._answer_until_stopped(graph)

        assert self._tool_results(graph) == ["weak ciphers on h0-0"]
        assert len(client.calls) == 1  # but the model is not called again

    @pytest.mark.asyncio
    async def test_a_new_message_starts_with_fresh_limits(self):
        graph, client = self._graph(AgentLimits(max_steps=2))

        await self._answer_until_stopped(graph)
        await self._answer_until_stopped(graph)

        assert len(client.calls) == 4

    @pytest.mark.asyncio
    async def test_a_resume_with_nothing_pending_does_not_reset_the_limits(self):
        graph, client = self._graph(AgentLimits(max_steps=2))

        await self._answer_until_stopped(graph)
        await graph.ainvoke(Command(resume=True), self._THREAD)

        assert len(client.calls) == 2
