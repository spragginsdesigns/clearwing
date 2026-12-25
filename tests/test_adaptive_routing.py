"""Adaptive role routing: the policy and its configuration, with a fake clock."""

from __future__ import annotations

import asyncio

import pytest

from clearwing.providers import ProviderManager
from clearwing.providers.binding import BindingValidationError, lower_reasoning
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
