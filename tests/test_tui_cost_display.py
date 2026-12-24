"""The terminal status bar shows what the session has spent."""

import asyncio
from unittest.mock import patch

import pytest

pytest.importorskip("textual")

from clearwing.observability.telemetry import CostTracker
from clearwing.ui.tui.app import ClearwingApp
from clearwing.ui.tui.components.status_bar import StatusBar

_MODEL = "claude-sonnet-4-6"  # $3 in and $15 out per million tokens


async def _idle_agent_loop(self) -> None:
    await asyncio.Event().wait()


def _status_after_calls(record) -> list[str]:
    """Run the real app headless and return the status bar text after each call."""

    async def scenario() -> list[str]:
        app = ClearwingApp(target="10.0.0.1", session_id="t")
        seen: list[str] = []
        with (
            patch("clearwing.agent.graph.create_agent", return_value=object()),
            patch.object(ClearwingApp, "_agent_loop", _idle_agent_loop),
        ):
            async with app.run_test() as pilot:
                await pilot.pause()
                bar = app.query_one(StatusBar)
                for usage in ((1000, 200), (2000, 400)):
                    await record(*usage, _MODEL)
                    await pilot.pause()
                    seen.append(bar.render().plain)
        return seen

    return asyncio.run(scenario())


@pytest.fixture(autouse=True)
def _fresh_tracker(monkeypatch):
    monkeypatch.setattr(CostTracker, "_instance", None)


def test_status_bar_follows_calls_made_on_the_app_thread():
    """The agent loop awaits the model on the app's own thread."""

    async def on_app_thread(*call):
        CostTracker().record_llm_call(*call)

    first, second = _status_after_calls(on_app_thread)

    assert "Tokens: 1,200 | Cost: $0.0060" in first
    assert "Tokens: 3,600 | Cost: $0.0180" in second


def test_status_bar_follows_calls_made_on_a_worker_thread():
    """Sourcehunt and other long jobs record their calls from worker threads."""

    async def on_worker_thread(*call):
        await asyncio.to_thread(CostTracker().record_llm_call, *call)

    first, second = _status_after_calls(on_worker_thread)

    assert "Tokens: 1,200 | Cost: $0.0060" in first
    assert "Tokens: 3,600 | Cost: $0.0180" in second
