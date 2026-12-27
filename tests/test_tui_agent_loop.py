"""The TUI agent loop: which replies it shows and how it asks for approvals."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from clearwing.agent.runtime import Command
from clearwing.ui.tui.app import ClearwingApp


def _ai(text):
    return SimpleNamespace(type="ai", content=text)


def _waiting_for(prompt):
    task = SimpleNamespace(interrupts=[SimpleNamespace(value=prompt)])
    return SimpleNamespace(next=("tools",), tasks=[task])


_DONE = SimpleNamespace(next=(), tasks=[])


class ScriptedGraph:
    """Plays back one list of events per astream() call and one state per get_state()."""

    def __init__(self, turns, states):
        self.turns = iter(turns)
        self.states = iter(states)
        self.calls = []

    async def astream(self, graph_input, config, **kwargs):
        self.calls.append((graph_input, kwargs))
        for event in next(self.turns):
            if isinstance(event, Exception):
                raise event
            yield event

    def get_state(self, config):
        return next(self.states)


def _run_loop(graph, inputs):
    """Run the loop until it has used every input; return the feed's messages."""
    feed = MagicMock()

    async def drive():
        app = ClearwingApp(target="10.0.0.1")
        app._agent_graph = graph
        app._agent_config = {}
        for text in inputs:
            app.submit_input(text)
        with patch.object(app, "query_one", return_value=feed):
            loop = asyncio.create_task(app._agent_loop())
            await asyncio.sleep(0.05)
            assert not loop.done()
            loop.cancel()

    asyncio.run(drive())
    return [call.args for call in feed.add_message.call_args_list]


def test_chained_approvals_are_each_asked_and_resumed():
    first = _ai("scanning")
    graph = ScriptedGraph(
        turns=[
            [{"messages": [first]}, {"messages": [first]}],  # same message twice, shown once
            [{"messages": [_ai("exploiting")]}],
            [{"messages": [_ai("stopped")]}],
        ],
        states=[_waiting_for("run exploit?"), _waiting_for("dump creds?"), _DONE],
    )

    shown = _run_loop(graph, ["go", "yes", "no"])

    assert shown == [
        ("You: go", "info"),
        ("Thinking...", "warning"),
        ("scanning", "success"),
        ("APPROVAL NEEDED: run exploit?  (type 'yes' or 'no')", "warning"),
        ("exploiting", "success"),
        ("APPROVAL NEEDED: dump creds?  (type 'yes' or 'no')", "warning"),
        ("stopped", "success"),
    ]
    user_turn = {"messages": [{"role": "user", "content": "go"}], "target": "10.0.0.1"}
    assert graph.calls == [
        (user_turn, {"stream_mode": "values"}),
        (Command(resume=True), {}),
        (Command(resume=False), {}),
    ]


def test_loop_reports_silence_and_survives_an_error():
    graph = ScriptedGraph(
        turns=[[{"messages": []}], [RuntimeError("model is down")], [{"messages": [_ai("back")]}]],
        states=[_DONE, _DONE],
    )

    shown = _run_loop(graph, ["one", "two", "three"])

    assert [text for text, _ in shown if text != "Thinking..."] == [
        "You: one",
        "(no response from agent)",
        "You: two",
        "Error: model is down",
        "You: three",
        "back",
    ]
