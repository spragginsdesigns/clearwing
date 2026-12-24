"""Prompt-cache stability and history compaction in the native agent runtime.

Everything here runs offline against scripted fakes. The "tokens" are the
runtime's own ``chars // 4`` estimate, and the cache figures model a provider
that reuses the leading part of a request that is byte-identical to the previous
one. They are a deterministic measurement of what the runtime sends, not a
reading from a live provider.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from genai_pyo3 import ChatMessage, ToolCall

import clearwing.agent.prompts as prompts
from clearwing.agent.graph import build_react_graph, create_agent
from clearwing.agent.tooling import tool
from clearwing.data.memory.summarizer import ContextSummarizer
from clearwing.llm.messages import AIMessage, HumanMessage, ToolMessage, _coerce_chat_messages
from clearwing.providers.roles import role_for_task

_TARGET = "10.0.0.5"
_THREAD = {"configurable": {"thread_id": "t1"}}


def _response(text="", tool_calls=None):
    """Minimal stand-in for a genai ChatResponse."""
    return SimpleNamespace(
        first_text=text,
        texts=[text] if text else [],
        tool_calls=tool_calls or [],
        usage=None,
        provider_model_name="fake-model",
    )


def _wire(message: ChatMessage) -> tuple:
    """The parts of a ChatMessage a provider sees, as a comparable value."""
    return (
        message.role,
        message.content,
        tuple(call.call_id for call in message.tool_calls or []),
        message.tool_response_call_id,
    )


def _wire_history(messages: list) -> list[tuple]:
    """Run runtime messages through the real coercion the LLM boundary uses."""
    return [_wire(message) for message in _coerce_chat_messages(messages)[1]]


def _assert_tool_calls_paired(wire: list[tuple]) -> None:
    """Every tool call is answered by the results right after it, and nothing else is.

    Providers reject a request with HTTP 400 when either side is missing.
    """
    unanswered: set[str] = set()
    for role, _content, call_ids, result_id in wire:
        if role == "tool":
            assert result_id in unanswered, f"tool result {result_id!r} has no tool call"
            unanswered.discard(result_id)
            continue
        assert not unanswered, f"tool calls {unanswered} have no tool result"
        unanswered = set(call_ids)
    assert not unanswered, f"tool calls {unanswered} have no tool result"


def _tool_turn(index: int, output: str) -> list:
    call = ToolCall(f"call-{index}", "scan", json.dumps({"n": index}))
    return [
        AIMessage(content="", tool_calls=[call]),
        ToolMessage(content=output, name="scan", tool_call_id=f"call-{index}"),
    ]


def _summary_llm() -> AsyncMock:
    llm = AsyncMock()
    llm.aask_text.return_value = _response("summary of earlier work")
    return llm


class TestSummarizerKeepsToolCallsPaired:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("turns", range(1, 11))
    async def test_no_orphaned_tool_call_or_result(self, turns):
        # Sweeping the turn count moves the 70% split across every position:
        # before a call, between a call and its result, and after a result.
        messages = [HumanMessage(content="scan the target")]
        for index in range(turns):
            messages += _tool_turn(index, f"result {index}")

        result = await ContextSummarizer().summarize(messages, _summary_llm())

        _assert_tool_calls_paired(_wire_history(result))

    @pytest.mark.asyncio
    async def test_parallel_tool_calls_keep_all_their_results(self):
        calls = [ToolCall(f"call-{n}", "scan", "{}") for n in range(3)]
        batch = [AIMessage(content="", tool_calls=calls)] + [
            ToolMessage(content=f"result {n}", name="scan", tool_call_id=f"call-{n}")
            for n in range(3)
        ]
        messages = [HumanMessage(content="scan the target"), *batch, *batch, *batch]

        result = await ContextSummarizer().summarize(messages, _summary_llm())

        _assert_tool_calls_paired(_wire_history(result))

    @pytest.mark.asyncio
    async def test_dict_messages_are_summarized_not_dropped(self):
        messages = [{"role": "user", "content": "scan the staging host"}]
        for index in range(4):
            messages += [
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {"call_id": f"call-{index}", "fn_name": "scan", "fn_arguments": {}}
                    ],
                },
                {
                    "role": "tool",
                    "content": f"result {index}",
                    "tool_response_call_id": f"call-{index}",
                },
            ]
        llm = _summary_llm()

        result = await ContextSummarizer().summarize(messages, llm)

        assert "scan the staging host" in llm.aask_text.call_args.kwargs["user"]
        _assert_tool_calls_paired(_wire_history(result))

    @pytest.mark.asyncio
    async def test_summary_stays_out_of_the_system_prompt(self):
        messages = [HumanMessage(content=f"note {index}") for index in range(10)]

        result = await ContextSummarizer().summarize(messages, _summary_llm())

        system, history = _coerce_chat_messages(result)
        assert system is None
        assert history[0].content == "[Session Summary]\nsummary of earlier work"

    @pytest.mark.asyncio
    async def test_no_llm_call_when_there_is_no_prose_to_summarize(self):
        messages = []
        for index in range(5):
            messages += _tool_turn(index, f"result {index}")
        llm = _summary_llm()

        result = await ContextSummarizer().summarize(messages, llm)

        assert result == messages
        llm.aask_text.assert_not_called()


class TestSummarizerFoldsOldToolOutputs:
    @pytest.mark.asyncio
    async def test_old_large_output_is_folded_and_its_text_summarized(self):
        big = "PORT 22 open " + "x" * 6000
        messages = [HumanMessage(content="scan the target"), *_tool_turn(0, big)]
        for index in range(1, 5):
            messages += _tool_turn(index, f"result {index}")
        llm = _summary_llm()

        result = await ContextSummarizer(fold_tool_outputs=True).summarize(messages, llm)

        folded = next(m for m in result if getattr(m, "tool_call_id", None) == "call-0")
        assert len(folded.content) < 700
        assert folded.content.startswith("PORT 22 open")
        assert "folded" in folded.content
        assert big in llm.aask_text.call_args.kwargs["user"]
        _assert_tool_calls_paired(_wire_history(result))

    @pytest.mark.asyncio
    async def test_recent_small_and_flag_outputs_are_left_alone(self):
        small = "x" * 2000
        flagged = "flag{keep_me} " + "x" * 6000
        recent = "y" * 6000
        messages = [HumanMessage(content="scan the target")]
        messages += _tool_turn(0, small) + _tool_turn(1, flagged)
        messages += _tool_turn(2, "result") + _tool_turn(3, "result") + _tool_turn(4, recent)

        result = await ContextSummarizer(fold_tool_outputs=True).summarize(messages, _summary_llm())

        outputs = {m.tool_call_id: m.content for m in result if isinstance(m, ToolMessage)}
        assert outputs["call-0"] == small
        assert outputs["call-1"] == flagged
        assert outputs["call-4"] == recent

    @pytest.mark.asyncio
    async def test_folding_is_off_by_default_and_works_on_chat_messages(self):
        # The sourcehunt hunter passes genai ChatMessages and relies on tool
        # results surviving verbatim, so folding has to be asked for.
        big = "x" * 6000
        messages = [ChatMessage("user", "read the file")]
        for index in range(5):
            call = ToolCall(f"call-{index}", "read", "{}")
            messages += [
                ChatMessage.from_python({"role": "assistant", "content": "", "tool_calls": [call]}),
                ChatMessage.from_python(
                    {"role": "tool", "content": big, "tool_response_call_id": f"call-{index}"}
                ),
            ]

        kept = await ContextSummarizer().summarize(messages, _summary_llm())
        folded = await ContextSummarizer(fold_tool_outputs=True).summarize(messages, _summary_llm())

        assert [m.content for m in kept if m.role == "tool"] == [big] * 5
        assert sum(len(m.content) for m in folded if m.role == "tool") < 5 * len(big)
        _assert_tool_calls_paired([_wire(m) for m in folded])


class _FakeClient:
    """Scripted LLM client that records every request the runtime sends."""

    provider_name = "offline"

    def __init__(self, responses, context_budget_tokens=None):
        self._responses = iter(responses)
        self.context_budget_tokens = context_budget_tokens
        self.requests: list[dict] = []
        self.summary_inputs: list[str] = []

    async def achat_stream(self, *, messages, system=None, **options):
        self.requests.append(
            {"system": system, "messages": [_wire(m) for m in messages], "options": options}
        )
        return next(self._responses)

    async def aask_text(self, *, system, user, **options):
        self.summary_inputs.append(user)
        return _response("summary of earlier work")


class _FakeEpisodicMemory:
    """In-memory episodic store shared by the runtime (writer) and the prompt (reader)."""

    episodes: list = []

    def record(self, target, event_type, content, **_):
        self.episodes.append(
            SimpleNamespace(timestamp=len(self.episodes), event_type=event_type, content=content)
        )

    def recall(self, target, limit=50):
        return self.episodes[::-1][:limit]


@pytest.fixture
def episodic_memory(monkeypatch):
    monkeypatch.setattr(_FakeEpisodicMemory, "episodes", [])
    monkeypatch.setattr("clearwing.agent.prompts.EpisodicMemory", _FakeEpisodicMemory)
    monkeypatch.setattr("clearwing.agent.runtime.EpisodicMemory", _FakeEpisodicMemory)


@tool
def scan_ports(port: int, size: int = 0) -> str:
    """Report one open port, padded with a banner of the given size."""
    return json.dumps([{"port": port, "protocol": "tcp", "service": "http", "banner": "x" * size}])


@tool
def ping() -> str:
    """Return a result that changes no agent state."""
    return "pong"


def _calls(*tool_calls: tuple[str, dict]) -> list:
    """One scripted response per tool call, then a final text answer."""
    responses = [
        _response(tool_calls=[ToolCall(f"call-{index}", name, json.dumps(arguments))])
        for index, (name, arguments) in enumerate(tool_calls)
    ]
    return [*responses, _response("done")]


def _graph(client, **options):
    defaults = {
        "system_prompt_fn": lambda state: "sys",
        "model_name": "fake-model",
        "session_id": None,
        "enable_cost_tracker": False,
        "enable_episodic_memory": False,
        "enable_audit": False,
        "enable_knowledge_graph": False,
        "enable_input_guardrail": False,
        "enable_output_guardrail": False,
        "enable_event_bus": False,
        "enable_context_summarizer": False,
    }
    return build_react_graph(
        llm_with_tools=client, tools=[scan_ports, ping], **{**defaults, **options}
    )


async def _run(graph) -> dict:
    user_turn = {"messages": [{"role": "user", "content": "scan the target"}], "target": _TARGET}
    snapshot = await graph.ainvoke(user_turn, _THREAD)
    return snapshot.values


# Two 5 KB outputs cross the 80% line of a 2500-token budget (8000 chars); the
# small turns that follow stay far below it once the history is compacted.
_COMPACT_ONCE_SCRIPT = (
    ("scan_ports", {"port": 8001, "size": 5000}),
    ("scan_ports", {"port": 8002, "size": 5000}),
    ("ping", {}),
    ("ping", {}),
    ("ping", {}),
)


class TestRuntimeCompaction:
    @pytest.mark.asyncio
    async def test_compacted_history_is_persisted_so_it_is_summarized_once(self):
        client = _FakeClient(_calls(*_COMPACT_ONCE_SCRIPT), context_budget_tokens=2500)
        graph = _graph(client, enable_context_summarizer=True)

        state = await _run(graph)

        assert len(client.summary_inputs) == 1
        assert state["messages"][0].content.startswith("[Session Summary]")
        for request in client.requests:
            _assert_tool_calls_paired(request["messages"])

    @pytest.mark.asyncio
    async def test_summary_goes_to_the_summary_llm_when_one_is_given(self):
        client = _FakeClient(_calls(*_COMPACT_ONCE_SCRIPT), context_budget_tokens=2500)
        summary_client = _FakeClient([])
        graph = _graph(client, enable_context_summarizer=True, summary_llm=summary_client)

        await _run(graph)

        assert len(summary_client.summary_inputs) == 1
        assert client.summary_inputs == []

    def test_create_agent_binds_the_context_summary_role(self):
        clients = {"default": MagicMock(), "context_summary": MagicMock()}
        provider_manager = MagicMock()
        provider_manager.get_native_client.side_effect = clients.__getitem__

        graph = create_agent(provider_manager=provider_manager)

        assert graph.llm is clients["default"]
        assert graph.summary_llm is clients["context_summary"]
        assert role_for_task("context_summary").name == "utility"


class TestPromptCachePrefix:
    def test_system_prompt_ignores_scan_state_and_new_episodes(self, episodic_memory):
        state = {"target": _TARGET, "open_ports": [], "flags_found": [], "loaded_skills": []}
        before = prompts.build_system_prompt(state)

        state["open_ports"] = [{"port": 80, "protocol": "tcp", "service": "http"}]
        state["flags_found"] = [{"flag": "flag{x}", "pattern": "flag"}]
        state["loaded_skills"] = ["xss"]
        _FakeEpisodicMemory().record(_TARGET, "tool:scan_ports", "80/tcp open")

        assert prompts.build_system_prompt(state) == before

    def test_system_prompt_recalls_earlier_sessions_once(self, episodic_memory):
        _FakeEpisodicMemory().record(_TARGET, "vuln_found", "CVE-2017-5638 on 8080")

        prompt = prompts.build_system_prompt({"target": _TARGET})

        assert "Previous Findings for This Target" in prompt
        assert "CVE-2017-5638 on 8080" in prompt

    def test_dynamic_context_reports_scan_state(self):
        state = {
            "target": _TARGET,
            "open_ports": [{"port": 80, "protocol": "tcp", "service": "http"}],
            "loaded_skills": ["xss"],
            "flags_found": [{"flag": "flag{x}", "pattern": "flag"}],
        }

        context = prompts.build_dynamic_context(state)

        assert context.startswith("[Context update]")
        for expected in (_TARGET, "80/tcp (http)", "xss", "flag{x}"):
            assert expected in context
        assert prompts.build_dynamic_context({}) == ""

    @pytest.mark.asyncio
    async def test_system_prompt_is_identical_on_every_turn_and_marked_cacheable(
        self, episodic_memory
    ):
        script = [("scan_ports", {"port": 8000 + n}) for n in range(4)]
        client = _FakeClient(_calls(*script))
        graph = _graph(
            client, system_prompt_fn=prompts.build_system_prompt, enable_episodic_memory=True
        )

        await _run(graph)

        assert len(client.requests) == 5
        assert len({request["system"] for request in client.requests}) == 1
        assert all(request["options"].get("cache_prefix") is True for request in client.requests)

    @pytest.mark.asyncio
    async def test_context_update_is_appended_only_when_state_changes(self):
        script = [
            ("scan_ports", {"port": 8001}),
            ("ping", {}),
            ("scan_ports", {"port": 8002}),
        ]
        client = _FakeClient(_calls(*script))
        graph = _graph(client, dynamic_context_fn=prompts.build_dynamic_context)

        await _run(graph)

        histories = [request["messages"] for request in client.requests]
        updates = [content for _, content, _, _ in histories[-1] if "[Context update]" in content]
        assert len(updates) == 3
        assert "8001" not in updates[0]
        assert "8001/tcp" in updates[1] and "8002" not in updates[1]
        assert "8001/tcp" in updates[2] and "8002/tcp" in updates[2]
        # The ping turn changed nothing, so its request ends on the tool result.
        assert histories[2][-1][0] == "tool"
        # History only grows at the end: each request starts with the previous one.
        for earlier, later in zip(histories, histories[1:], strict=False):
            assert later[: len(earlier)] == earlier


def _tokens(text: str) -> int:
    return len(text) // 4


def measure_requests(requests: list[dict]) -> dict:
    """Total input tokens, and how many a prefix cache could serve from the previous request."""
    total = cached = peak = 0
    previous: list[str] = []
    for request in requests:
        blocks = [request["system"], *(json.dumps(message) for message in request["messages"])]
        shared = 0
        for old, new in zip(previous, blocks, strict=False):
            if old != new:
                break
            shared += 1
        size = sum(_tokens(block) for block in blocks)
        total += size
        cached += sum(_tokens(block) for block in blocks[:shared])
        peak = max(peak, size)
        previous = blocks
    return {
        "requests": len(requests),
        "system_prompts": len({request["system"] for request in requests}),
        "input_tokens": total,
        "cacheable_tokens": cached,
        "peak_request_tokens": peak,
    }


async def run_tool_loop(turns: int = 20, **graph_options) -> _FakeClient:
    """Drive `turns` scans that each find a new port and return a 4 KB result."""
    script = [("scan_ports", {"port": 8000 + n, "size": 4000}) for n in range(turns)]
    client = _FakeClient(_calls(*script), context_budget_tokens=16000)
    graph = _graph(
        client,
        system_prompt_fn=prompts.build_system_prompt,
        enable_episodic_memory=True,
        **graph_options,
    )
    await _run(graph)
    return client


class TestTwentyTurnToolLoopMeasurement:
    @pytest.mark.asyncio
    async def test_prefix_stays_cacheable_across_the_loop(self, episodic_memory):
        client = await run_tool_loop(dynamic_context_fn=prompts.build_dynamic_context)

        measured = measure_requests(client.requests)

        assert measured["requests"] == 21
        assert measured["system_prompts"] == 1
        assert measured["cacheable_tokens"] > 0.85 * measured["input_tokens"]

    @pytest.mark.asyncio
    async def test_compaction_cuts_input_tokens_and_bounds_request_size(
        self, episodic_memory, monkeypatch
    ):
        uncompacted = await run_tool_loop(dynamic_context_fn=prompts.build_dynamic_context)
        monkeypatch.setattr(_FakeEpisodicMemory, "episodes", [])
        compacted = await run_tool_loop(
            dynamic_context_fn=prompts.build_dynamic_context, enable_context_summarizer=True
        )

        full = measure_requests(uncompacted.requests)
        compact = measure_requests(compacted.requests)

        assert compact["input_tokens"] < 0.8 * full["input_tokens"]
        assert compact["peak_request_tokens"] < 0.7 * full["peak_request_tokens"]
        assert compact["cacheable_tokens"] > 0.7 * compact["input_tokens"]
        assert 1 <= len(compacted.summary_inputs) <= 4
        for request in compacted.requests:
            _assert_tool_calls_paired(request["messages"])
