"""Regression tests for runtime OutputGuardrail enforcement, multi-tool interrupt
isolation, and OperatorAgent structured scan auto-approval.
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock

import pytest
from genai_pyo3 import ToolCall

from clearwing.agent.graph import build_react_graph
from clearwing.agent.operator import OperatorAgent, OperatorConfig
from clearwing.agent.runtime import Command, GraphInterrupt
from clearwing.agent.tooling import interrupt, tool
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


def _make_graph(client, tools, *, output_guardrail_tool_names=None):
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
