"""Adaptive role routing: which role and which provider take the next LLM turn.

The static layers (see docs/model-roles.md) bind each role to a model once, at
load time. This module decides, turn by turn, when an agent should leave its
usual ("base") role:

* **Escalate**: the agent looks stuck, so the ``frontier`` role takes exactly
  one turn, followed by a cooldown.
* **Downshift**: the spend ledger is nearly empty, so the base role runs at a
  lower reasoning effort.
* **Fail over**: a model keeps failing, so a circuit breaker skips it for a
  while and the next ``fallback:`` binding is used.

Nothing here calls a model, sleeps, or keeps global state. The agent runtime
reports what happened and does what it is told, so every rule can be tested with
plain values and a fake clock.
"""

from __future__ import annotations

import asyncio
import json
import re
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, fields
from typing import TYPE_CHECKING, Any

import aiohttp

from clearwing.llm.native import _AcceptedStreamError
from clearwing.providers.binding import REASONING_ORDER, normalize_reasoning

if TYPE_CHECKING:
    from clearwing.providers.manager import ModelRoute

#: The task string the agent loop runs as (it resolves to the researcher role).
BASE_ROLE = "default"
#: The role that takes an escalated turn.
FRONTIER_ROLE = "frontier"


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AdaptiveRoutingConfig:
    """Thresholds for adaptive routing (``model_roles.adaptive_routing``)."""

    #: Escalate after the same tool call (name and arguments) this many times in a row.
    repeated_call_limit: int = 3
    #: Escalate after this many tool errors in a row.
    tool_error_limit: int = 3
    #: Turns after an escalation during which another one is not allowed.
    cooldown_turns: int = 5
    #: Downshift while the remaining budget is strictly below this. None = never.
    low_budget_usd: float | None = None
    #: Highest reasoning effort allowed while the budget is low.
    low_budget_effort: str = "low"
    #: Open a model's circuit after this many failures inside the window.
    breaker_failures: int = 2
    breaker_window_seconds: float = 600.0
    #: How long an open circuit skips the model before one call may probe it.
    breaker_open_seconds: float = 120.0

    @classmethod
    def from_dict(cls, block: Mapping[str, Any] | None) -> AdaptiveRoutingConfig | None:
        """Parse the config block. None unless it says ``enabled: true``.

        Raises:
            ValueError: naming every unknown key and unusable value.
        """
        if block is None:
            return None
        if not isinstance(block, Mapping):
            raise ValueError("adaptive_routing must be a mapping")
        values = {key: value for key, value in block.items() if key != "enabled"}
        enabled = block.get("enabled", False)
        problems = _config_problems(values)
        if not isinstance(enabled, bool):
            problems.append(f"adaptive_routing enabled={enabled!r} must be true or false")
        if problems:
            raise ValueError("; ".join(problems))
        if "low_budget_effort" in values:
            values["low_budget_effort"] = normalize_reasoning(values["low_budget_effort"])
        return cls(**values) if enabled else None


def _config_problems(values: Mapping[str, Any]) -> list[str]:
    known = {f.name for f in fields(AdaptiveRoutingConfig)}
    problems = []
    for key, value in values.items():
        is_number = isinstance(value, (int, float)) and not isinstance(value, bool)
        if key not in known:
            problems.append(f"adaptive_routing has no setting {key!r}")
        elif key == "low_budget_effort":
            if normalize_reasoning(value) not in REASONING_ORDER:
                allowed = ", ".join(REASONING_ORDER)
                problems.append(f"adaptive_routing {key}={value!r} must be one of: {allowed}")
        elif key == "low_budget_usd":
            if value is not None and not (is_number and value > 0):
                problems.append(f"adaptive_routing {key}={value!r} must be a positive number")
        elif key.endswith("_seconds"):
            if not (is_number and value > 0):
                problems.append(f"adaptive_routing {key}={value!r} must be a positive number")
        else:
            minimum = 0 if key == "cooldown_turns" else 1
            if not (is_number and isinstance(value, int) and value >= minimum):
                problems.append(f"adaptive_routing {key}={value!r} must be an integer >= {minimum}")
    return problems


# ---------------------------------------------------------------------------
# Role and effort: one policy object per conversation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TurnDecision:
    """Who takes the next turn, and why."""

    role: str
    #: Upper limit on reasoning effort for this turn. None = the role's own effort.
    max_effort: str | None = None
    reason: str = ""
    #: Set when the agent looks stuck but may not escalate: what happened and why not.
    not_escalated: str = ""


class AdaptiveRoutingPolicy:
    """Decides the role and effort of one conversation's next turn.

    Feed it with the ``observe_*`` methods, then call :meth:`next_turn` once
    before each LLM call.
    """

    def __init__(self, config: AdaptiveRoutingConfig) -> None:
        self.config = config
        self._cooldown = 0
        self._frontier_had_last_turn = False
        self.observe_new_run()

    # --- What happened ----------------------------------------------------

    def observe_new_run(self) -> None:
        """New user input: old stall signals no longer apply. The cooldown stays."""
        self._truncation_retried = False
        self._clear_stall_signals()

    def _clear_stall_signals(self) -> None:
        self._last_call: tuple[str, str] | None = None
        self._same_calls = 0
        self._tool_errors = 0
        self._truncated = False

    def observe_reply(
        self, tool_calls: Sequence[tuple[str, dict[str, Any]]], finish_reason: str | None
    ) -> None:
        """Record the model's reply: its tool calls and why it stopped."""
        self._truncated = finish_reason == "length" and not tool_calls
        for name, arguments in tool_calls:
            call = (name, json.dumps(arguments, sort_keys=True, default=str))
            self._same_calls = self._same_calls + 1 if call == self._last_call else 1
            self._last_call = call

    def observe_tool_result(self, *, is_error: bool) -> None:
        self._tool_errors = self._tool_errors + 1 if is_error else 0

    # --- What to do next --------------------------------------------------

    @property
    def truncated(self) -> bool:
        """The last reply hit the output limit before it called a tool."""
        return self._truncated

    def stall_reason(self) -> str | None:
        """Why the agent looks stuck, or None when it does not."""
        if self._truncated:
            return "reply hit the output limit without a tool call"
        if self._same_calls >= self.config.repeated_call_limit:
            return f"same tool call {self.config.repeated_call_limit}+ times in a row"
        if self._tool_errors >= self.config.tool_error_limit:
            return f"{self.config.tool_error_limit}+ tool errors in a row"
        return None

    def budget_is_low(self, remaining_usd: float | None) -> bool:
        """True strictly below the threshold. No ledger or no threshold is never low."""
        threshold = self.config.low_budget_usd
        return threshold is not None and remaining_usd is not None and remaining_usd < threshold

    def escalation_blocker(
        self, *, remaining_usd: float | None, frontier_blocker: str | None
    ) -> str | None:
        """Why a stall must not escalate right now, or None when it may.

        A cut-off reply would have ended the run, so retrying it is the one case
        where escalation adds a call that would not happen otherwise. It is
        therefore bounded without looking at any setting: at most one retry per
        run (until new user input), and never for the frontier's own reply.
        """
        if self._truncated and self._frontier_had_last_turn:
            return "the cut-off reply came from the frontier turn"
        if self._truncated and self._truncation_retried:
            return "a cut-off reply was already retried in this run"
        if self.budget_is_low(remaining_usd):
            return "budget is low"
        if self._cooldown > 0:
            return "cooling down after the last escalation"
        return frontier_blocker

    def next_turn(
        self, *, remaining_usd: float | None, frontier_blocker: str | None = None
    ) -> TurnDecision:
        """Decide the next turn. Call exactly once per turn: it advances the cooldown.

        Args:
            remaining_usd: What the spend ledger has left, or None without a cap.
            frontier_blocker: Why the frontier role cannot help, from
                :func:`frontier_blocker`. None means it can.
        """
        stall = self.stall_reason()
        blocker = self.escalation_blocker(
            remaining_usd=remaining_usd, frontier_blocker=frontier_blocker
        )
        self._cooldown = max(0, self._cooldown - 1)
        self._frontier_had_last_turn = stall is not None and blocker is None

        if stall and blocker is None:
            self._truncation_retried = self._truncation_retried or self._truncated
            # Start counting afresh, so the turns that led here cannot trigger
            # a second escalation once the cooldown ends.
            self._clear_stall_signals()
            self._cooldown = self.config.cooldown_turns
            return TurnDecision(FRONTIER_ROLE, reason=f"escalating one turn: {stall}")

        not_escalated = f"{stall}, but {blocker}" if stall else ""
        if self.budget_is_low(remaining_usd):
            return TurnDecision(
                BASE_ROLE,
                max_effort=self.config.low_budget_effort,
                reason=f"budget below ${self.config.low_budget_usd:g}",
                not_escalated=not_escalated,
            )
        return TurnDecision(BASE_ROLE, reason="base role", not_escalated=not_escalated)


def frontier_blocker(
    base_routes: Sequence[ModelRoute], frontier_routes: Sequence[ModelRoute]
) -> str | None:
    """Why escalating would change nothing, or None when it would."""
    if not base_routes or not frontier_routes:
        return "no frontier role is configured"
    base, frontier = base_routes[0], frontier_routes[0]
    if (base.provider, base.model, base.effective_reasoning) == (
        frontier.provider,
        frontier.model,
        frontier.effective_reasoning,
    ):
        return "frontier is the same model and effort as the base role"
    return None


# ---------------------------------------------------------------------------
# Provider: one breaker per graph, shared by its conversations
# ---------------------------------------------------------------------------


class CircuitBreaker:
    """Skips a model that failed repeatedly within a rolling time window.

    Closed: calls pass and failures are counted. Open: the model is skipped for
    ``breaker_open_seconds``. Half-open: after that, one call may probe it. A
    success closes the circuit, a failure opens it again.
    """

    def __init__(
        self, config: AdaptiveRoutingConfig, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._config = config
        self._clock = clock
        self._failures: dict[str, list[float]] = {}
        self._opened_at: dict[str, float] = {}
        # One graph can serve conversations on several threads.
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        """Whether *key* may be called now. A True answer after the open period is the probe."""
        with self._lock:
            opened_at = self._opened_at.get(key)
            if opened_at is None:
                return True
            now = self._clock()
            if now - opened_at < self._config.breaker_open_seconds:
                return False
            # Restart the open period, so other callers keep waiting while this
            # one probes, and a probe that never reports back cannot block the
            # model for good.
            self._opened_at[key] = now
            return True

    def record_failure(self, key: str) -> None:
        with self._lock:
            now = self._clock()
            window_start = now - self._config.breaker_window_seconds
            recent = [t for t in self._failures.get(key, []) if t >= window_start]
            recent.append(now)
            self._failures[key] = recent
            if key in self._opened_at or len(recent) >= self._config.breaker_failures:
                self._opened_at[key] = now

    def record_success(self, key: str) -> None:
        """Close an open circuit. While closed, a success does not erase failures,
        so a model that fails every other call still opens it."""
        with self._lock:
            if self._opened_at.pop(key, None) is not None:
                self._failures.pop(key, None)

    def first_allowed(self, routes: Sequence[ModelRoute]) -> ModelRoute | None:
        """The first route whose circuit lets a call through, in preference order."""
        for route in routes:
            if self.allow(route.label):
                return route
        return None


# ---------------------------------------------------------------------------
# Failure classification
# ---------------------------------------------------------------------------

_HTTP_STATUS = re.compile(
    r"\b(?:status(?: code)?|http(?: error)?)[:= ]+'?(\d{3})\b|^(\d{3})\b", re.I
)
_OUTAGE_PHRASES = (
    "too many requests",
    "rate limit",
    "ratelimit",
    "overloaded",
    "service unavailable",
    "bad gateway",
    "connection refused",
    "connection reset",
    "connection error",
    "cannot connect",
    "dns error",
    "error sending request",
    "error decoding response body",  # the connection closed part way through a reply
    "timed out",
    "timeout",
)


def is_provider_failure(exc: BaseException) -> bool:
    """True for 429, 5xx, timeout and connection failures.

    A rejected request (400, 401, 403 ...) is our fault or the configuration's,
    so it is not a sign that the provider is down. Neither is a bug in our own
    code, whatever its message says.

    What clearwing/llm/native.py raises when a call fails:

    * ``RuntimeError`` itself, never a subclass, from the native genai transport
      and for an HTTP error status in the aiohttp fallback. The status or cause
      is only in the text, so this is the one type matched by text.
    * ``_AcceptedStreamError`` around any error inside a started stream, which
      can include our own bugs. The original error decides.
    * ``aiohttp.ClientConnectionError`` and, for a reply that breaks off,
      ``aiohttp.ClientPayloadError`` from the aiohttp fallback.
    * ``asyncio.TimeoutError`` from the per-attempt time limit.
    """
    if isinstance(exc, _AcceptedStreamError) and exc.__cause__ is not None:
        exc = exc.__cause__
    outage_types = (
        ConnectionError,
        TimeoutError,
        asyncio.TimeoutError,
        aiohttp.ClientConnectionError,
        aiohttp.ClientPayloadError,
    )
    if isinstance(exc, outage_types):
        return True
    if type(exc) is not RuntimeError:
        return False
    text = str(exc)
    status = _HTTP_STATUS.search(text)
    if status:
        code = int(status.group(1) or status.group(2))
        return code == 429 or 500 <= code <= 599
    lowered = text.lower()
    return any(phrase in lowered for phrase in _OUTAGE_PHRASES)


__all__ = [
    "BASE_ROLE",
    "FRONTIER_ROLE",
    "AdaptiveRoutingConfig",
    "AdaptiveRoutingPolicy",
    "CircuitBreaker",
    "TurnDecision",
    "frontier_blocker",
    "is_provider_failure",
]
