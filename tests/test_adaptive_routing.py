"""Adaptive role routing: the policy with plain values, then the real agent graph.

Offline throughout. The unit tests drive the policy with a fake clock. The
integration tests run the real ``NativeAgentGraph`` and a real ``ProviderManager``
whose clients are replaced by scripted fakes, one per model.
"""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import aiohttp
import pytest
import yaml
from genai_pyo3 import ToolCall

from clearwing.agent.graph import build_react_graph, create_agent
from clearwing.agent.runtime import Command
from clearwing.agent.tooling import interrupt, tool
from clearwing.core.events import EventBus, EventType
from clearwing.llm import native
from clearwing.llm.budget import BudgetConfigurationError, BudgetExceeded, SpendLedger
from clearwing.llm.native import AsyncLLMClient, _AcceptedStreamError
from clearwing.providers import ProviderManager
from clearwing.providers.binding import AgentLimits, BindingValidationError, lower_reasoning
from clearwing.providers.router import (
    FRONTIER_ROLE,
    AdaptiveRoutingConfig,
    AdaptiveRoutingPolicy,
    CircuitBreaker,
    is_provider_failure,
)

# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------


def _policy(**config) -> AdaptiveRoutingPolicy:
    return AdaptiveRoutingPolicy(AdaptiveRoutingConfig(**config))


def _repeat_call(policy, times, args=None):
    for _ in range(times):
        policy.observe_reply([("scan", args or {"port": 80})], "tool_calls")


class TestStallSignals:
    def test_no_signal_keeps_the_base_role(self):
        policy = _policy()
        policy.observe_reply([("scan", {"port": 1})], "tool_calls")
        policy.observe_tool_result(is_error=False)
        decision = policy.next_turn(remaining_usd=None)
        assert (decision.role, decision.max_effort) == ("default", None)

    def test_repeated_call_escalates_at_the_limit(self):
        policy = _policy(repeated_call_limit=3)
        _repeat_call(policy, 2)
        assert policy.stall_reason() is None
        _repeat_call(policy, 1)
        decision = policy.next_turn(remaining_usd=None)
        assert decision.role == FRONTIER_ROLE
        assert "same tool call" in decision.reason

    def test_argument_order_does_not_hide_a_repeat_but_a_new_argument_does(self):
        policy = _policy(repeated_call_limit=2)
        policy.observe_reply([("scan", {"a": 1, "b": 2})], None)
        policy.observe_reply([("scan", {"b": 2, "a": 1})], None)
        assert policy.stall_reason()
        policy.observe_reply([("scan", {"a": 1, "b": 3})], None)
        assert policy.stall_reason() is None

    def test_consecutive_tool_errors_escalate_and_a_success_resets(self):
        policy = _policy(tool_error_limit=2)
        policy.observe_tool_result(is_error=True)
        policy.observe_tool_result(is_error=False)
        policy.observe_tool_result(is_error=True)
        assert policy.stall_reason() is None
        policy.observe_tool_result(is_error=True)
        assert policy.next_turn(remaining_usd=None).role == FRONTIER_ROLE

    def test_length_counts_only_without_tool_calls(self):
        policy = _policy()
        policy.observe_reply([("scan", {})], "length")
        assert policy.stall_reason() is None
        policy.observe_reply([], "length")
        assert policy.next_turn(remaining_usd=None).role == FRONTIER_ROLE

    def test_new_user_input_clears_stall_signals(self):
        policy = _policy()
        _repeat_call(policy, 3)
        policy.observe_new_run()
        assert policy.next_turn(remaining_usd=None).role == "default"


class TestOneTurnAndCooldown:
    def test_a_permanent_stall_escalates_once_per_cooldown(self):
        policy = _policy(repeated_call_limit=1, cooldown_turns=3)
        roles = []
        for _ in range(9):
            _repeat_call(policy, 1)
            roles.append(policy.next_turn(remaining_usd=None).role)
        base = ["default"] * 3
        assert roles == [FRONTIER_ROLE, *base, FRONTIER_ROLE, *base, FRONTIER_ROLE]

    def test_the_blocked_stall_is_explained(self):
        policy = _policy(repeated_call_limit=1)
        _repeat_call(policy, 1)
        policy.next_turn(remaining_usd=None)
        _repeat_call(policy, 1)
        assert "cooling down" in policy.next_turn(remaining_usd=None).not_escalated

    def test_missing_frontier_is_a_no_op_with_a_reason(self):
        policy = _policy(repeated_call_limit=1)
        _repeat_call(policy, 1)
        decision = policy.next_turn(remaining_usd=None, frontier_blocker="no frontier role")
        assert decision.role == "default"
        assert "no frontier role" in decision.not_escalated


class TestBudget:
    @pytest.mark.parametrize(
        ("remaining", "effort"),
        [(1.01, None), (1.0, None), (0.99, "low"), (0.0, "low"), (None, None)],
    )
    def test_downshift_is_strictly_below_the_threshold(self, remaining, effort):
        decision = _policy(low_budget_usd=1.0).next_turn(remaining_usd=remaining)
        assert (decision.role, decision.max_effort) == ("default", effort)

    def test_no_threshold_never_downshifts(self):
        assert _policy().next_turn(remaining_usd=0.0).max_effort is None

    def test_low_budget_blocks_escalation(self):
        policy = _policy(low_budget_usd=1.0, repeated_call_limit=1)
        _repeat_call(policy, 1)
        decision = policy.next_turn(remaining_usd=0.5)
        assert (decision.role, decision.max_effort) == ("default", "low")
        assert "budget is low" in decision.not_escalated

    def test_a_limit_never_raises_the_effort(self):
        assert lower_reasoning("none", "low") == "none"
        assert lower_reasoning("max", "low") == "low"
        assert lower_reasoning(None, "low") == "low"


class _Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class TestCircuitBreaker:
    def _breaker(self, **config):
        clock = _Clock()
        settings = {
            "breaker_failures": 2,
            "breaker_window_seconds": 60,
            "breaker_open_seconds": 30,
            **config,
        }
        return CircuitBreaker(AdaptiveRoutingConfig(**settings), clock), clock

    def test_opens_after_enough_failures_in_the_window(self):
        breaker, _ = self._breaker()
        breaker.record_failure("a")
        assert breaker.allow("a")
        breaker.record_failure("a")
        assert not breaker.allow("a")
        assert breaker.allow("b")

    def test_old_failures_leave_the_window(self):
        breaker, clock = self._breaker()
        breaker.record_failure("a")
        clock.now += 61
        breaker.record_failure("a")
        assert breaker.allow("a")

    def test_half_open_lets_one_probe_through(self):
        breaker, clock = self._breaker(breaker_failures=1)
        breaker.record_failure("a")
        clock.now += 30
        assert breaker.allow("a")
        assert not breaker.allow("a")

    def test_probe_success_closes(self):
        breaker, clock = self._breaker(breaker_failures=2)
        breaker.record_failure("a")
        breaker.record_failure("a")
        clock.now += 30
        assert breaker.allow("a")
        breaker.record_success("a")
        breaker.record_failure("a")
        assert breaker.allow("a")  # counting starts over

    def test_probe_failure_reopens_at_once(self):
        breaker, clock = self._breaker(breaker_failures=2, breaker_window_seconds=5)
        breaker.record_failure("a")
        breaker.record_failure("a")
        clock.now += 30
        assert breaker.allow("a")
        breaker.record_failure("a")
        clock.now += 29
        assert not breaker.allow("a")

    def test_a_lost_probe_does_not_block_the_model_forever(self):
        breaker, clock = self._breaker(breaker_failures=1)
        breaker.record_failure("a")
        clock.now += 30
        assert breaker.allow("a")  # probe is cancelled and never reports back
        clock.now += 30
        assert breaker.allow("a")

    def test_flapping_model_still_opens(self):
        breaker, _ = self._breaker()
        breaker.record_failure("a")
        breaker.record_success("a")
        breaker.record_failure("a")
        assert not breaker.allow("a")


_TIMEOUT_BUG = TypeError("achat_stream() got an unexpected keyword argument 'timeout'")

# The native transport's text when a server closes the socket part way through.
_DROPPED = RuntimeError(
    "Web call failed for model 'm (adapter: OpenAI)'.\n"
    "Cause: Reqwest error: error decoding response body"
)


def _in_stream(cause: Exception) -> Exception:
    """The error as the client raises it once a stream was accepted."""
    error = _AcceptedStreamError(str(cause))
    error.__cause__ = cause
    return error


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (RuntimeError("Cause: Request failed with status code '429 Too Many Requests'"), True),
        (RuntimeError("Cause: HTTP error.\nStatus: 529 <unknown status code>"), True),
        (RuntimeError("OpenAI-compatible request failed with HTTP 500: oops"), True),
        (RuntimeError("Reqwest error: error sending request for url (http://x/)"), True),
        (ConnectionResetError(), True),
        (asyncio.TimeoutError(), True),
        (RuntimeError("Request failed with status code '400 Bad Request': timeout too big"), False),
        (RuntimeError("Status: 401 Unauthorized"), False),
        (ValueError("max_tokens 500 is too small"), False),
        (_TIMEOUT_BUG, False),
        (KeyError("timeout_seconds"), False),
        (ValueError("invalid timeout_seconds"), False),
        (AttributeError("no attribute 'timeout'"), False),
        (AssertionError("connection error"), False),
        (NotImplementedError("timeout"), False),
        (BudgetExceeded("rate limit of the budget"), False),
        (_in_stream(_TIMEOUT_BUG), False),
        (_in_stream(RuntimeError("Status: 503 Service Unavailable")), True),
        (aiohttp.ServerDisconnectedError(), True),
        (aiohttp.InvalidURL("http://timeout"), False),
        (_DROPPED, True),
        (_in_stream(_DROPPED), True),
        (aiohttp.ClientPayloadError("Response payload is not completed"), True),
    ],
)
def test_is_provider_failure(exc, expected):
    assert is_provider_failure(exc) is expected


# ---------------------------------------------------------------------------
# Configuration and routes
# ---------------------------------------------------------------------------

# Three model families on providers that need no API key here.
_CLAUDE = {"provider": "anthropic", "model": "claude-sonnet-4-6"}
_OPUS = {"provider": "anthropic", "model": "claude-opus-4-7"}
_QWEN = {"provider": "openrouter", "model": "qwen/qwen3-coder"}
_GLM = {"provider": "openrouter", "model": "z-ai/glm-4.6"}
_DEEPSEEK = {"provider": "deepseek", "model": "deepseek-chat"}


@pytest.fixture(autouse=True)
def _provider_keys(monkeypatch):
    for name in ("ANTHROPIC_API_KEY", "OPENROUTER_API_KEY", "DEEPSEEK_API_KEY"):
        monkeypatch.setenv(name, "test")


def _manager(fallback=(), adaptive=None, **roles) -> ProviderManager:
    block = {
        "providers": ["anthropic"],
        "models": {
            "claude": _CLAUDE,
            "opus": _OPUS,
            "qwen": _QWEN,
            "glm": _GLM,
            "deepseek": _DEEPSEEK,
        },
        "roles": {
            "researcher": {"model": "claude", "fallback": [{"model": m} for m in fallback]},
            "frontier": {"model": "opus"},
            "reviewer": {"model": "qwen"},
            **roles,
        },
        "adaptive_routing": {"enabled": True, **(adaptive or {})},
    }
    return ProviderManager.from_config({"model_roles": block})


class TestConfig:
    def test_absent_or_disabled_means_off(self):
        plain = ProviderManager.from_config({"model_roles": {"providers": ["anthropic"]}})
        assert plain.adaptive_routing is None
        assert _manager(adaptive={"enabled": False}).adaptive_routing is None

    def test_enabled(self):
        config = _manager(adaptive={"cooldown_turns": 0, "low_budget_usd": 2}).adaptive_routing
        assert (config.cooldown_turns, config.low_budget_usd) == (0, 2)

    @pytest.mark.parametrize(
        "bad",
        [
            {"cooldwn_turns": 1},
            {"repeated_call_limit": 0},
            {"tool_error_limit": True},
            {"breaker_failures": 1.5},
            {"breaker_open_seconds": 0},
            {"low_budget_usd": "1"},
            {"low_budget_effort": "tiny"},
            {"enabled": "yes"},
        ],
    )
    def test_bad_settings_fail_at_load(self, bad):
        with pytest.raises(BindingValidationError, match=next(iter(bad))):
            _manager(adaptive=bad)


class TestFallbackRoutes:
    def _models(self, manager, task="default"):
        return [route.model for route in manager.turn_routes(task)]

    @pytest.mark.parametrize(
        "fallback", [(), ("deepseek",), ("opus", "deepseek", "glm")], ids=["0", "1", "3"]
    )
    def test_chain_order(self, fallback):
        names = {"opus": _OPUS, "deepseek": _DEEPSEEK, "glm": _GLM}
        expected = [_CLAUDE["model"], *(names[f]["model"] for f in fallback)]
        assert self._models(_manager(fallback)) == expected

    def test_agent_never_moves_into_the_reviewers_family(self):
        assert self._models(_manager(["qwen", "deepseek"])) == [
            _CLAUDE["model"],
            _DEEPSEEK["model"],
        ]

    def test_agent_never_moves_where_the_reviewer_could_go(self):
        reviewer = {"model": "qwen", "fallback": [{"model": "glm"}]}
        assert self._models(_manager(["glm"], reviewer=reviewer)) == [_CLAUDE["model"]]

    def test_reviewer_never_moves_into_a_producing_family(self):
        reviewer = {"model": "qwen", "fallback": [{"model": "claude"}, {"model": "glm"}]}
        manager = _manager(reviewer=reviewer)
        assert self._models(manager, "reviewer") == [_QWEN["model"], _GLM["model"]]

    def test_rule_can_be_switched_off(self):
        reviewer = {"model": "qwen", "constraints": {"independent_model_family": False}}
        assert self._models(_manager(["qwen"], reviewer=reviewer)) == [
            _CLAUDE["model"],
            _QWEN["model"],
        ]

    def test_effort_limit_lowers_every_route(self):
        routes = _manager(["deepseek"]).turn_routes("default", max_effort="low")
        assert {route.effective_reasoning for route in routes} == {"low"}


# ---------------------------------------------------------------------------
# The real agent graph
# ---------------------------------------------------------------------------


@tool
def ping(host: str) -> str:
    """Ping a host."""
    return json.dumps({"host": host, "alive": True})


@tool
def broken(n: int) -> str:
    """A tool that always fails."""
    raise RuntimeError(f"boom {n}")


@tool
def approve_me(target: str) -> str:
    """A tool that asks for approval."""
    if not interrupt(f"Approve {target}?"):
        return json.dumps({"error": "declined"})
    return json.dumps({"ok": True})


def _reply(text="", call=None, finish=None):
    calls = [ToolCall("c", call[0], json.dumps(call[1]))] if call else []
    return SimpleNamespace(
        first_text=text,
        texts=[text] if text else [],
        tool_calls=calls,
        usage=None,
        provider_model_name=None,
        finish=finish,
    )


_PING = ("ping", {"host": "10.0.0.5"})
_DOWN = RuntimeError("Status: 503 Service Unavailable")


class _World:
    """One script shared by every model, so a test reads as "turn by turn".

    Each script entry answers one LLM call, whichever model receives it.
    ``down`` lists models that fail instead, without using up an entry.
    """

    def __init__(self, manager, script, monkeypatch, ledger=None):
        self.manager = manager
        self.script = list(script)
        self.served: list[str] = []
        self.requests: list[dict] = []
        self.down: dict[str, Exception] = {}
        self.stream_before_failing = False
        self.ledger = ledger
        self._clients: dict[tuple, _FakeModel] = {}
        monkeypatch.setattr(manager, "client_for_route", self.client)

    def client(self, route, task=None):
        key = (route.model, route.effective_reasoning)
        return self._clients.setdefault(key, _FakeModel(self, route))

    def graph(self, **options):
        defaults = {
            "system_prompt_fn": lambda state: "sys",
            "model_name": "base",
            "session_id": None,
            "enable_cost_tracker": False,
            "enable_episodic_memory": False,
            "enable_audit": False,
            "enable_knowledge_graph": False,
            "enable_input_guardrail": False,
            "enable_output_guardrail": False,
            "enable_event_bus": True,
            "enable_context_summarizer": False,
            "provider_manager": self.manager,
            "adaptive_routing": self.manager.adaptive_routing,
        }
        base = self.client(self.manager.turn_routes("default")[0])
        base.spend_ledger = self.ledger
        return build_react_graph(
            llm_with_tools=base,
            tools=[ping, broken, approve_me],
            **{**defaults, **options},
        )


class _FakeModel:
    context_budget_tokens = None
    spend_ledger = None

    def __init__(self, world, route):
        self.world = world
        self.model_name = route.model
        self.provider_name = route.provider
        self.effort = route.effective_reasoning

    def with_spend_ledger(self, ledger, *, stage):
        self.spend_ledger = ledger
        return self

    async def achat_stream(self, *, messages, system, on_text_delta=None, **options):
        world = self.world
        world.served.append(self.model_name)
        world.requests.append({"system": system, "effort": self.effort, "messages": messages})
        await asyncio.sleep(0)
        if self.model_name in world.down:
            if world.stream_before_failing and on_text_delta:
                on_text_delta("partial")
            raise world.down[self.model_name]
        reply = world.script.pop(0)
        native._LAST_FINISH_REASON.set(reply.finish)
        return reply


@pytest.fixture
def route_events():
    events: list = []
    EventBus().subscribe(EventType.ROUTE_CHANGED, events.append)
    yield events
    EventBus().unsubscribe(EventType.ROUTE_CHANGED, events.append)


def _thread(name="t1"):
    return {"configurable": {"thread_id": name}}


async def _run(graph, thread="t1"):
    turn = {"messages": [{"role": "user", "content": "go"}], "target": "10.0.0.5"}
    return (await graph.ainvoke(turn, _thread(thread))).values


CLAUDE, OPUS, DEEPSEEK, GLM = (m["model"] for m in (_CLAUDE, _OPUS, _DEEPSEEK, _GLM))


@pytest.mark.asyncio
class TestGraphEscalation:
    async def test_repeated_call_gets_one_frontier_turn(self, monkeypatch, route_events):
        world = _World(_manager(), [_reply(call=_PING)] * 5 + [_reply("done")], monkeypatch)
        await _run(world.graph())
        assert world.served == [CLAUDE, CLAUDE, CLAUDE, OPUS, CLAUDE, CLAUDE]
        assert [(e.role, e.model) for e in route_events] == [
            ("frontier", OPUS),
            ("default", CLAUDE),
        ]
        assert "same tool call" in route_events[0].reason
        assert {r["system"] for r in world.requests} == {"sys"}

    async def test_tool_errors_get_one_frontier_turn(self, monkeypatch):
        script = [_reply(call=("broken", {"n": n})) for n in range(5)] + [_reply("done")]
        world = _World(_manager(), script, monkeypatch)
        await _run(world.graph())
        assert world.served == [CLAUDE, CLAUDE, CLAUDE, OPUS, CLAUDE, CLAUDE]

    async def test_cut_off_reply_is_retried_by_frontier(self, monkeypatch):
        script = [_reply("thinking", finish="length"), _reply(call=_PING), _reply("done")]
        world = _World(_manager(), script, monkeypatch)
        await _run(world.graph())
        assert world.served == [CLAUDE, OPUS, CLAUDE]
        assert "cut off" in world.requests[1]["messages"][-1].content

    async def test_cut_off_frontier_reply_does_not_loop(self, monkeypatch):
        script = [_reply("a", finish="length"), _reply("b", finish="length")]
        world = _World(_manager(), script, monkeypatch)
        await _run(world.graph())
        assert world.served == [CLAUDE, OPUS]

    async def test_every_reply_cut_off_with_no_cooldown_still_ends(self, monkeypatch):
        world = _World(
            _manager(adaptive={"cooldown_turns": 0}),
            [_reply("x", finish="length")] * 50,
            monkeypatch,
        )
        graph = world.graph()
        await _run(graph)
        assert world.served == [CLAUDE, OPUS]
        await _run(graph)  # new user input allows one retry again
        assert world.served == [CLAUDE, OPUS] * 2

    async def test_cut_off_replies_are_retried_once_per_run(self, monkeypatch):
        # The second cut-off comes from the base role, after a useful turn.
        script = [
            _reply("x", finish="length"),
            _reply(call=_PING),
            _reply("y", finish="length"),
            _reply("not reached"),
        ]
        world = _World(_manager(adaptive={"cooldown_turns": 0}), script, monkeypatch)
        await _run(world.graph())
        assert world.served == [CLAUDE, OPUS, CLAUDE]

    async def test_frontier_reply_cut_off_after_another_stall_is_not_retried(self, monkeypatch):
        script = [_reply(call=_PING)] * 3 + [_reply("x", finish="length")] * 10
        world = _World(_manager(adaptive={"cooldown_turns": 0}), script, monkeypatch)
        await _run(world.graph())
        assert world.served == [CLAUDE, CLAUDE, CLAUDE, OPUS]

    async def test_off_by_default(self, monkeypatch, route_events):
        world = _World(_manager(), [_reply(call=_PING)] * 5 + [_reply("done")], monkeypatch)
        await _run(world.graph(provider_manager=None, adaptive_routing=None))
        assert world.served == [CLAUDE] * 6
        assert route_events == []

    async def test_frontier_same_as_base_never_escalates(self, monkeypatch, route_events, caplog):
        caplog.set_level("INFO", logger="clearwing.agent.turn_router")
        manager = _manager(frontier={"model": "claude"})
        effort = manager.turn_routes("frontier")[0].effective_reasoning
        manager = _manager(
            frontier={"model": "claude", "inference": {"reasoning": effort}},
            researcher={"model": "claude", "inference": {"reasoning": effort}},
        )
        world = _World(manager, [_reply(call=_PING)] * 5 + [_reply("done")], monkeypatch)
        await _run(world.graph())
        assert world.served == [CLAUDE] * 6
        assert route_events == []
        logged = [r.getMessage() for r in caplog.records]
        assert len(logged) == 1
        assert "frontier is the same model and effort" in logged[0]

    async def test_frontier_turn_is_priced_and_audited_as_the_frontier_model(self, monkeypatch):
        script = [_reply(call=_PING)] * 3 + [_reply(call=_PING), _reply("done")]
        for reply in script:
            reply.usage = SimpleNamespace(prompt_tokens=10, completion_tokens=1, total_tokens=11)
        world = _World(_manager(), script, monkeypatch)
        graph = world.graph(model_name=CLAUDE, enable_cost_tracker=True)
        graph.audit_logger = MagicMock()
        price = MagicMock(return_value=0.0)
        monkeypatch.setattr(graph.cost_tracker, "record_llm_call", price)
        await _run(graph)
        expected = [CLAUDE, CLAUDE, CLAUDE, OPUS, CLAUDE]
        assert world.served == expected
        assert [call.args[2] for call in price.call_args_list] == expected
        audited = graph.audit_logger.log_llm_call.call_args_list
        assert [call.kwargs["model"] for call in audited] == expected

    async def test_base_does_not_answer_after_the_frontier_showed_text(self, monkeypatch):
        world = _World(_manager(), [_reply(call=_PING)] * 3 + [_reply("done")], monkeypatch)
        world.down[OPUS] = _DOWN
        world.stream_before_failing = True
        graph = world.graph()
        shown: list[str] = []
        graph.on_text_delta = shown.append
        with pytest.raises(RuntimeError, match="503"):
            await _run(graph)
        assert world.served == [CLAUDE, CLAUDE, CLAUDE, OPUS]
        assert shown == ["partial"]

    async def test_frontier_failure_falls_back_to_the_base_role(self, monkeypatch):
        world = _World(_manager(), [_reply(call=_PING)] * 4 + [_reply("done")], monkeypatch)
        world.down[OPUS] = RuntimeError("Status: 401 Unauthorized")
        await _run(world.graph())
        assert world.served == [CLAUDE, CLAUDE, CLAUDE, OPUS, CLAUDE, CLAUDE]

    async def test_new_user_input_starts_with_clean_counters(self, monkeypatch):
        world = _World(_manager(), [_reply(call=_PING)] * 4, monkeypatch)
        graph = world.graph(agent_limits=AgentLimits(max_steps=2))
        await _run(graph)
        await _run(graph)
        # Four identical calls in a row, but only two for each request.
        assert world.served == [CLAUDE] * 4

    async def test_agent_limits_count_the_same(self, monkeypatch):
        script = [_reply(call=_PING)] * 20
        limits = AgentLimits(max_steps=5)
        on = _World(_manager(), script, monkeypatch)
        await _run(on.graph(agent_limits=limits))
        off = _World(_manager(), script, monkeypatch)
        await _run(off.graph(agent_limits=limits, adaptive_routing=None))
        assert len(on.served) == len(off.served) == 5

    async def test_escalation_survives_an_approval_pause(self, monkeypatch):
        # The frontier turn itself asks for approval. Resuming must not grant a
        # second frontier turn, and the base role finishes.
        script = [_reply(call=_PING)] * 3 + [
            _reply(call=("approve_me", {"target": "x"})),
            _reply(call=_PING),
            _reply("done"),
        ]
        world = _World(_manager(), script, monkeypatch)
        graph = world.graph()
        await _run(graph)
        assert world.served == [CLAUDE, CLAUDE, CLAUDE, OPUS]
        await graph.ainvoke(Command(resume=True), _thread())
        assert world.served == [CLAUDE, CLAUDE, CLAUDE, OPUS, CLAUDE, CLAUDE]

    async def test_threads_on_one_graph_do_not_share_stalls(self, monkeypatch, route_events):
        # Six identical calls in total, but only two per thread between them.
        world = _World(_manager(), [_reply(call=_PING)] * 4 + [_reply("done")] * 2, monkeypatch)
        graph = world.graph()
        await asyncio.gather(_run(graph, "a"), _run(graph, "b"))
        assert world.served == [CLAUDE] * 6
        assert route_events == []


@pytest.mark.asyncio
class TestGraphBudget:
    async def test_downshift_then_budget_restored(self, monkeypatch, route_events):
        ledger = SimpleNamespace(remaining_usd=5.0)
        manager = _manager(adaptive={"low_budget_usd": 1.0})
        world = _World(manager, [_reply(call=_PING), _reply("done")], monkeypatch, ledger)
        usual = manager.turn_routes("default")[0].effective_reasoning
        graph = world.graph()

        original = ping.func

        def spend(host):
            ledger.remaining_usd = 0.5
            return original(host)

        monkeypatch.setattr(ping, "func", spend)
        await _run(graph)
        assert [r["effort"] for r in world.requests] == [usual, "low"]
        assert usual != "low"
        assert [e.reasoning_effort for e in route_events] == ["low"]
        assert "budget below $1" in route_events[0].reason
        assert all(c.spend_ledger is ledger for c in world._clients.values())

    async def test_budget_runs_out_during_the_frontier_turn(self, monkeypatch):
        # The frontier call no longer fits. The cheaper base role takes the turn,
        # and with the ledger at zero no further escalation happens.
        ledger = SimpleNamespace(remaining_usd=5.0)
        manager = _manager(adaptive={"low_budget_usd": 1.0, "cooldown_turns": 0})
        world = _World(manager, [_reply(call=_PING)] * 7 + [_reply("done")], monkeypatch, ledger)
        world.down[OPUS] = BudgetExceeded("frontier call does not fit")
        graph = world.graph()
        original = world.client

        def client(route, task=None):
            if route.model == OPUS:
                ledger.remaining_usd = 0.0
            return original(route, task)

        monkeypatch.setattr(manager, "client_for_route", client)
        await _run(graph)
        assert world.served.count(OPUS) == 1
        assert world.served[-1] == CLAUDE
        assert world.requests[-1]["effort"] == "low"


@pytest.mark.asyncio
class TestGraphFailover:
    async def test_fails_over_and_stays_until_probe(self, monkeypatch, route_events):
        world = _World(_manager(["deepseek"]), [_reply(call=_PING), _reply("done")], monkeypatch)
        world.down[CLAUDE] = _DOWN
        await _run(world.graph())
        # Two failures open the circuit; the next turn does not try it again.
        assert world.served == [CLAUDE, CLAUDE, DEEPSEEK, DEEPSEEK]
        assert [e.model for e in route_events] == [DEEPSEEK]
        assert "503" in route_events[0].reason

    async def test_recovered_provider_is_probed_and_used_again(self, monkeypatch):
        world = _World(_manager(["deepseek"]), [_reply("one"), _reply("two")], monkeypatch)
        world.down[CLAUDE] = _DOWN
        graph = world.graph()
        clock = _Clock()
        graph.turn_router.breaker._clock = clock
        await _run(graph)
        world.down.clear()
        clock.now += 121
        await _run(graph)
        assert world.served == [CLAUDE, CLAUDE, DEEPSEEK, CLAUDE]

    async def test_no_fallback_surfaces_the_error_after_one_call(self, monkeypatch):
        world = _World(_manager(), [], monkeypatch)
        world.down[CLAUDE] = _DOWN
        with pytest.raises(RuntimeError) as caught:
            await _run(world.graph())
        assert caught.value is _DOWN
        assert world.served == [CLAUDE]

    async def test_only_dependent_fallback_surfaces_the_error(self, monkeypatch):
        world = _World(_manager(["qwen"]), [], monkeypatch)
        world.down[CLAUDE] = _DOWN
        with pytest.raises(RuntimeError) as caught:
            await _run(world.graph())
        assert caught.value is _DOWN
        assert world.served == [CLAUDE]

    async def test_everything_down_raises_the_first_error(self, monkeypatch):
        world = _World(_manager(["opus", "deepseek", "glm"]), [], monkeypatch)
        world.down = {
            CLAUDE: _DOWN,
            **{m: RuntimeError(f"Status: 500 {m}") for m in (OPUS, DEEPSEEK, GLM)},
        }
        with pytest.raises(RuntimeError) as caught:
            await _run(world.graph())
        assert caught.value is _DOWN
        assert GLM in str(caught.value.__cause__)
        assert world.served == [CLAUDE, CLAUDE, OPUS, OPUS, DEEPSEEK, DEEPSEEK, GLM, GLM]

    async def test_retries_are_bounded_when_no_circuit_opens(self, monkeypatch):
        # Each failure has left the window before the next one happens.
        adaptive = {"breaker_window_seconds": 1}
        world = _World(_manager(["deepseek"], adaptive=adaptive), [], monkeypatch)
        world.down[CLAUDE] = _DOWN
        graph = world.graph()
        clock = _Clock()

        def slow_clock():
            clock.now += 5
            return clock.now

        graph.turn_router.breaker._clock = slow_clock
        with pytest.raises(RuntimeError, match="503"):
            await _run(graph)
        assert world.served == [CLAUDE] * 4

    async def test_budget_error_is_not_hidden_behind_the_outage(self, monkeypatch):
        world = _World(_manager(["deepseek"]), [], monkeypatch)
        world.down = {CLAUDE: _DOWN, DEEPSEEK: BudgetExceeded("does not fit")}
        with pytest.raises(BudgetExceeded):
            await _run(world.graph())
        assert world.served == [CLAUDE, CLAUDE, DEEPSEEK]

    @pytest.mark.parametrize("text_shown", [False, True])
    async def test_dropped_response_fails_over_unless_text_was_shown(self, monkeypatch, text_shown):
        world = _World(_manager(["deepseek"]), [_reply("done")], monkeypatch)
        world.down[CLAUDE] = _in_stream(_DROPPED)
        world.stream_before_failing = text_shown
        graph = world.graph()
        graph.on_text_delta = lambda text: None
        if text_shown:
            with pytest.raises(RuntimeError, match="decoding"):
                await _run(graph)
            assert world.served == [CLAUDE]
        else:
            await _run(graph)
            assert world.served == [CLAUDE, CLAUDE, DEEPSEEK]

    async def test_a_bug_in_our_code_does_not_fail_over(self, monkeypatch):
        world = _World(_manager(["deepseek"]), [], monkeypatch)
        world.down[CLAUDE] = _TIMEOUT_BUG
        with pytest.raises(TypeError) as caught:
            await _run(world.graph())
        assert caught.value is _TIMEOUT_BUG
        assert world.served == [CLAUDE]

    async def test_rejected_request_does_not_fail_over(self, monkeypatch):
        world = _World(_manager(["deepseek"]), [], monkeypatch)
        world.down[CLAUDE] = RuntimeError("Status: 400 Bad Request")
        with pytest.raises(RuntimeError, match="400"):
            await _run(world.graph())
        assert world.served == [CLAUDE]

    async def test_no_retry_after_text_was_shown(self, monkeypatch):
        world = _World(_manager(["deepseek"]), [], monkeypatch)
        world.down[CLAUDE] = _DOWN
        world.stream_before_failing = True
        graph = world.graph()
        shown: list[str] = []
        graph.on_text_delta = shown.append
        with pytest.raises(RuntimeError):
            await _run(graph)
        assert world.served == [CLAUDE]
        assert shown == ["partial"]

    async def test_flapping_provider_loses_no_turn(self, monkeypatch):
        script = [_reply(call=("ping", {"host": str(n)})) for n in range(6)] + [_reply("done")]
        world = _World(_manager(["deepseek"]), script, monkeypatch)
        base = world.client(world.manager.turn_routes("default")[0])
        real, calls = base.achat_stream, []

        async def flapping(**request):
            calls.append(1)
            if len(calls) % 2 == 0:
                world.served.append(CLAUDE)
                raise _DOWN
            return await real(**request)

        base.achat_stream = flapping
        await _run(world.graph())
        assert world.script == []
        # ok, fail+ok, fail opens the circuit, then the fallback takes over.
        assert world.served == [
            CLAUDE,
            CLAUDE,
            CLAUDE,
            CLAUDE,
            DEEPSEEK,
            DEEPSEEK,
            DEEPSEEK,
            DEEPSEEK,
            DEEPSEEK,
        ]


# ---------------------------------------------------------------------------
# create_agent with real clients and, where given, a real SpendLedger (their network call is faked)
# ---------------------------------------------------------------------------


def _ledger(tmp_path) -> SpendLedger:
    return SpendLedger(limit_usd=5, session_id="s", repo_url="r", output_dir=tmp_path)


def _documented_manager() -> ProviderManager:
    """The manager built from the YAML example in docs/model-roles.md."""
    docs = Path(__file__).parents[1] / "docs" / "model-roles.md"
    section = docs.read_text(encoding="utf-8").split("### Adaptive routing", 1)[1]
    example = re.search(r"```yaml\n(.*?)```", section, re.S).group(1)
    return ProviderManager.from_config(yaml.safe_load(example))


@pytest.mark.asyncio
class TestCreateAgent:
    @pytest.fixture(autouse=True)
    def _isolated(self, monkeypatch, tmp_path):
        monkeypatch.setenv("CLEARWING_HOME", str(tmp_path / "home"))
        monkeypatch.setenv("OPENAI_API_KEY", "test")

    @pytest.mark.parametrize(
        "roles",
        [
            {"fallback": ["deepseek"]},
            {"frontier": {"model": "deepseek"}},
            {"frontier": {"model": "opus", "fallback": [{"model": "deepseek"}]}},
        ],
        ids=["fallback", "frontier", "frontier-fallback"],
    )
    async def test_unpriced_model_fails_at_creation(self, tmp_path, roles):
        with pytest.raises(BudgetConfigurationError, match="deepseek/deepseek-chat"):
            create_agent(provider_manager=_manager(**roles), spend_ledger=_ledger(tmp_path))

    async def test_documented_example_fails_over_under_a_budget(self, tmp_path, monkeypatch):
        served = []

        async def achat_stream(client, **request):
            served.append((client.model_name, client.spend_ledger))
            if client.provider_name == "anthropic":
                raise _DOWN
            return _reply("done")

        monkeypatch.setattr(AsyncLLMClient, "achat_stream", achat_stream)
        ledger = _ledger(tmp_path)
        graph = create_agent(provider_manager=_documented_manager(), spend_ledger=ledger)
        await _run(graph)
        models = [model for model, _ in served]
        assert models == [models[0], models[0], "gpt-5.4"]
        assert all(used is ledger for _, used in served)

    async def test_routing_is_on_only_with_an_adaptive_routing_block(self):
        assert create_agent(provider_manager=_manager()).turn_router is not None
        off = _manager(adaptive={"enabled": False})
        assert create_agent(provider_manager=off).turn_router is None

    async def test_ledger_caps_the_agent_and_its_summaries_without_routing(self, tmp_path):
        ledger = _ledger(tmp_path)
        off = _manager(adaptive={"enabled": False})
        graph = create_agent(provider_manager=off, spend_ledger=ledger)
        assert graph.llm.spend_ledger is ledger
        assert graph.summary_llm.spend_ledger is ledger
