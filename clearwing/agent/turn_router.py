"""Carries out adaptive routing for the agent loop.

:mod:`clearwing.providers.router` decides; this module acts on the decision:
it looks up the routes, makes the LLM call, moves to a fallback when a provider
keeps failing, and reports every change of route. ``NativeAgentGraph`` only has
one when ``model_roles.adaptive_routing`` is enabled.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from clearwing.core.event_payloads import RouteChangedPayload
from clearwing.core.events import EventBus
from clearwing.llm.budget import BudgetConfigurationError, BudgetExceeded
from clearwing.providers.manager import ModelRoute, ProviderManager
from clearwing.providers.router import (
    BASE_ROLE,
    FRONTIER_ROLE,
    AdaptiveRoutingConfig,
    AdaptiveRoutingPolicy,
    CircuitBreaker,
    TurnDecision,
    frontier_blocker,
    is_provider_failure,
)

logger = logging.getLogger(__name__)


class _DeltaRelay:
    """Passes streamed text on and remembers whether any was shown.

    Once the user has seen part of a reply, another model must not start over.
    """

    def __init__(self, on_text_delta: Callable[[str], None] | None) -> None:
        self._on_text_delta = on_text_delta
        # Without a listener the client is told so, and makes a plain call.
        self.callback = self._relay if on_text_delta else None
        self.started = False

    def _relay(self, text: str) -> None:
        self.started = True
        if self._on_text_delta:
            self._on_text_delta(text)


class TurnRouter:
    """Routes each LLM turn of one agent graph."""

    def __init__(
        self,
        llm: Any,
        manager: ProviderManager,
        config: AdaptiveRoutingConfig,
        event_bus: EventBus | None = None,
    ) -> None:
        self.llm = llm
        self.manager = manager
        self.config = config
        self.event_bus = event_bus
        # Provider health is shared by all conversations on the graph. Stall
        # counters belong to one conversation, so each thread has its own policy.
        self.breaker = CircuitBreaker(config)
        self._policies: dict[str, AdaptiveRoutingPolicy] = {}
        self._last_route: dict[str, tuple[str, str, str | None]] = {}
        self._last_blocked: dict[str, str] = {}
        self._check_routes_fit_ledger()

    def _check_routes_fit_ledger(self) -> None:
        """Fail now if a model routing could switch to cannot run under the budget.

        A ledger refuses a model whose price it does not know. Found out during
        an outage, that would make the configured fallback useless.
        """
        for role in (BASE_ROLE, FRONTIER_ROLE):
            for route in self.manager.turn_routes(role):
                try:
                    self._client_for(route)
                except BudgetConfigurationError as exc:
                    raise BudgetConfigurationError(
                        f"adaptive routing could switch to {route.label}, "
                        f"which cannot run under a spend budget: {exc}"
                    ) from exc

    def policy(self, thread_id: str) -> AdaptiveRoutingPolicy:
        """The policy that watches this conversation."""
        return self._policies.setdefault(thread_id, AdaptiveRoutingPolicy(self.config))

    def decide(self, thread_id: str) -> TurnDecision:
        """Who takes the next turn. Call once per turn."""
        decision = self.policy(thread_id).next_turn(
            remaining_usd=self._remaining_usd(), frontier_blocker=self._frontier_blocker()
        )
        # A stall can last many turns. Log it when it starts or its reason changes.
        if decision.not_escalated and decision.not_escalated != self._last_blocked.get(thread_id):
            logger.info(
                "adaptive routing [%s]: no escalation: %s", thread_id, decision.not_escalated
            )
        self._last_blocked[thread_id] = decision.not_escalated
        return decision

    def should_retry_truncated(self, thread_id: str) -> bool:
        """After a cut-off reply without a tool call: may the frontier role take over?

        If not, the run ends there, as it does without adaptive routing.
        """
        policy = self.policy(thread_id)
        if not policy.truncated:
            return False
        blocker = policy.escalation_blocker(
            remaining_usd=self._remaining_usd(), frontier_blocker=self._frontier_blocker()
        )
        if blocker:
            logger.info("adaptive routing [%s]: cut-off reply not retried: %s", thread_id, blocker)
        return blocker is None

    async def call(
        self,
        thread_id: str,
        decision: TurnDecision,
        request: dict[str, Any],
        on_text_delta: Callable[[str], None] | None,
    ) -> tuple[Any, Any]:
        """Make the LLM call *decision* asks for. Returns (response, client that answered)."""
        relay = _DeltaRelay(on_text_delta)
        if decision.role == FRONTIER_ROLE:
            try:
                return await self._call_role(thread_id, decision, request, relay)
            except Exception as exc:
                # Without adaptive routing the base role would have taken this
                # turn, so a frontier problem must not end the run.
                if relay.started:
                    raise
                decision = TurnDecision(
                    BASE_ROLE, reason=f"frontier call failed, base role takes over: {_short(exc)}"
                )
        return await self._call_role(thread_id, decision, request, relay)

    async def _call_role(
        self, thread_id: str, decision: TurnDecision, request: dict[str, Any], relay: _DeltaRelay
    ) -> tuple[Any, Any]:
        """Call the role's model, moving to its fallbacks once its circuit opens.

        With no usable fallback this makes one call and lets its error through.
        """
        routes = self.manager.turn_routes(decision.role, max_effort=decision.max_effort)
        if not routes:  # single-endpoint mode: nothing to choose between
            return await self.llm.achat_stream(**request, on_text_delta=relay.callback), self.llm

        # With every circuit open, trying the usual model beats not trying.
        route = self.breaker.first_allowed(routes) or routes[0]
        reason = decision.reason
        if route is not routes[0]:
            reason += f"; {routes[0].label} is skipped after repeated failures"
        first_error: Exception | None = None
        # Enough for every route to fail until its circuit opens, and a hard stop
        # when settings (say, a window shorter than one call) keep it closed.
        attempts_left = len(routes) * self.config.breaker_failures
        while True:
            self._announce(thread_id, decision.role, route, reason)
            try:
                client = self._client_for(route)
                response = await client.achat_stream(**request, on_text_delta=relay.callback)
            except (BudgetExceeded, BudgetConfigurationError):
                # About our money, not the provider: never hide it behind an outage.
                raise
            except Exception as exc:
                # The first error is about the model the operator chose, so it
                # says more than what its fallbacks ran into afterwards.
                first_error = first_error or exc
                attempts_left -= 1
                next_route = None
                if len(routes) > 1 and is_provider_failure(exc):
                    self.breaker.record_failure(route.label)
                    if attempts_left > 0 and not relay.started:
                        next_route = self.breaker.first_allowed(routes)
                if next_route is None:
                    if first_error is exc:
                        raise
                    raise first_error from exc
                if next_route is not route:
                    reason = f"failing over: {route.label} failed: {_short(exc)}"
                route = next_route
            else:
                self.breaker.record_success(route.label)
                return response, client

    def _client_for(self, route: ModelRoute) -> Any:
        """The client for *route*, bound to the same spend ledger as the agent's own."""
        if route == self.manager.turn_routes(BASE_ROLE)[0]:
            return self.llm
        client = self.manager.client_for_route(route)
        ledger = getattr(self.llm, "spend_ledger", None)
        return client.with_spend_ledger(ledger, stage="agent") if ledger is not None else client

    def _remaining_usd(self) -> float | None:
        ledger = getattr(self.llm, "spend_ledger", None)
        return ledger.remaining_usd if ledger is not None else None

    def _frontier_blocker(self) -> str | None:
        return frontier_blocker(
            self.manager.turn_routes(BASE_ROLE), self.manager.turn_routes(FRONTIER_ROLE)
        )

    def _announce(self, thread_id: str, role: str, route: ModelRoute, reason: str) -> None:
        """Log and publish a change of role, model or effort. Silent while nothing changes."""
        current = (role, route.label, route.effective_reasoning)
        base = self.manager.turn_routes(BASE_ROLE)[0]
        previous = self._last_route.get(
            thread_id, (BASE_ROLE, base.label, base.effective_reasoning)
        )
        self._last_route[thread_id] = current
        if current == previous:
            return
        logger.info(
            "adaptive routing [%s]: role=%s model=%s effort=%s: %s", thread_id, *current, reason
        )
        if self.event_bus:
            self.event_bus.emit_route_changed(
                RouteChangedPayload(
                    thread_id=thread_id,
                    role=role,
                    provider=route.provider,
                    model=route.model,
                    reasoning_effort=route.effective_reasoning,
                    reason=reason,
                )
            )


def _short(exc: Exception) -> str:
    """An error on one line. Transport errors quote the whole response body."""
    text = " ".join(str(exc).split()) or type(exc).__name__
    return text if len(text) <= 200 else text[:197] + "..."
