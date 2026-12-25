"""The terminal UI shows the events the agent and its tools really emit.

Each test runs the real app headless through Textual's ``App.run_test``. Only
the model behind the agent is a stub.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

pytest.importorskip("textual")

from genai_pyo3 import ToolCall

from clearwing.agent.graph import build_react_graph
from clearwing.agent.tooling import interrupt, tool
from clearwing.agent.tools.hunt.reporting import build_reporting_tools
from clearwing.agent.tools.hunt.sandbox import HunterContext
from clearwing.core.event_payloads import (
    BenchmarkProgressPayload,
    EvalProgressPayload,
    HuntProgressPayload,
    ValidationResultPayload,
)
from clearwing.core.events import EventBus, EventType
from clearwing.observability.telemetry import CostTracker
from clearwing.sourcehunt.campaign import CampaignRunner
from clearwing.sourcehunt.preprocessor import _emit_preprocess_progress
from clearwing.ui.commands.disclose import _handle_send
from clearwing.ui.tui.app import ClearwingApp
from clearwing.ui.tui.components.activity_feed import ActivityFeed
from clearwing.ui.tui.components.progress_panel import ProgressPanel
from clearwing.ui.tui.components.status_bar import StatusBar


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("CLEARWING_HOME", str(tmp_path))
    monkeypatch.setattr(EventBus, "_instance", None)
    monkeypatch.setattr(CostTracker, "_instance", None)


@asynccontextmanager
async def _running_app(graph=None):
    """Mount the real app around *graph*; with none, the agent loop just waits for input."""
    app = ClearwingApp(target="10.0.0.1", session_id="t")
    with patch("clearwing.agent.graph.create_agent", return_value=graph):
        async with app.run_test(size=(160, 50)) as pilot:
            await pilot.pause()
            yield app, pilot


def _shown(app) -> str:
    """Everything the feed, the progress panel and the status bar have on screen."""
    panel = app.query_one(ProgressPanel)
    lines = [strip.text for strip in app.query_one(ActivityFeed).lines]
    lines += [panel.render_line(y).text for y in range(panel.size.height)]
    lines.append(app.query_one(StatusBar).render().plain)
    return "\n".join(lines)


async def _wait_until(pilot, condition) -> None:
    for _ in range(200):
        await pilot.pause(0.01)
        if condition():
            return
    raise AssertionError("condition was not met within the time limit")


# ----------------------------------------------------------------------
# One entry per subscribed event type. Where the real emitter can be called
# without a sandbox or a network, it is, so a renamed key fails the test.
# ----------------------------------------------------------------------


def _emit_finding():
    tools = build_reporting_tools(
        HunterContext(repo_path=".", file_path="src/a.c", session_id="s", agent_mode="deep")
    )
    record = next(t for t in tools if t.name == "record_finding")
    record.handler(
        file="src/a.c",
        line_number=42,
        finding_type="overflow",
        severity="high",
        description="length is not checked",
        trace=[{"file": "src/a.c", "line": 40, "note": "ENTRY and SINK"}],
    )


def _emit_campaign():
    runner = SimpleNamespace(
        _project_states={
            "r": SimpleNamespace(findings_count=3, verified_count=1, status="completed")
        },
        config=SimpleNamespace(name="spring", targets=["r", "s"]),
        _budget_spent=1.5,
    )
    CampaignRunner._emit_progress(runner)


def _emit_disclosure():
    db = MagicMock()
    db.get_finding.return_value = {"state": "validated"}
    workflow = MagicMock()
    workflow.send_disclosure.return_value = {}
    _handle_send(MagicMock(), MagicMock(finding_id="F-7"), db, workflow)


def _emit(event_type, payload):
    return lambda: EventBus().emit(event_type, payload)


_EMITTERS = {
    "message": (
        lambda: EventBus().emit_message("Guardrail blocked: rm", "warning"),
        ["Guardrail blocked: rm"],
    ),
    # clearwing/agent/runtime.py and clearwing/sourcehunt/hunter.py name the
    # tool under different keys.
    "tool_start_agent": (
        _emit(EventType.TOOL_START, {"tool": "scan_ports", "args": {"target": "10.0.0.1"}}),
        [">>> Running: scan_ports"],
    ),
    "tool_start_hunter": (
        _emit(EventType.TOOL_START, {"tool_name": "execute", "command": "make"}),
        [">>> Running: execute"],
    ),
    "tool_result_agent": (
        _emit(
            EventType.TOOL_RESULT,
            {"tool": "kali_execute", "content_length": 5120, "flags_found": 1},
        ),
        ["<<< kali_execute: 5,120 characters, 1 flag(s)"],
    ),
    "tool_result_hunter": (
        _emit(
            EventType.TOOL_RESULT,
            {"tool": "execute", "tool_name": "execute", "summary": "execute → exit 1"},
        ),
        ["<<< execute → exit 1"],
    ),
    "flag_in_reply": (
        lambda: EventBus().emit_flag("flag{one}", "LLM response"),
        ["flag{one}", "LLM response"],
    ),
    "flags_in_tool_output": (
        _emit(EventType.FLAG_FOUND, {"flags": [{"flag": "flag{two}"}, {"flag": "flag{three}"}]}),
        ["│ flag{two} ", "│ flag{three} "],
    ),
    "cost_update": (
        lambda: CostTracker().record_llm_call(1000, 200, "claude-sonnet-4-6"),
        ["Tokens: 1,200 | Cost: $0.0060"],
    ),
    # Nothing emits these two yet; the payload is the one the app documents.
    "error": (_emit(EventType.ERROR, {"content": "provider is down"}), ["provider is down"]),
    "approval_needed": (
        _emit(EventType.APPROVAL_NEEDED, {"prompt": "run exploit?"}),
        ["APPROVAL NEEDED: run exploit?"],
    ),
    "campaign_progress": (_emit_campaign, ['Campaign "spring"', "1/2 projects", "3 findings"]),
    "sourcehunt_stage": (
        lambda: _emit_preprocess_progress("repo", 0.5, "building callgraph"),
        ["sourcehunt [preprocess:progress]", "building callgraph"],
    ),
    "hunt_progress": (
        lambda: EventBus().emit_hunt_progress(HuntProgressPayload("s", "A", "deep", 2, 9, 1, 1, 4)),
        ["hunt tier-A band-deep", "2/9 files", "$4.00 remaining"],
    ),
    "validation_result": (
        lambda: EventBus().emit_validation_result(
            ValidationResultPayload("F-1", {"REAL": True}, True, "high", "crash")
        ),
        ["[VALIDATOR] F-1: REAL:pass", "severity=high"],
    ),
    "disclosure_update": (_emit_disclosure, ["[DISCLOSURE] F-7: sent", "timeline started"]),
    "benchmark_progress": (
        lambda: EventBus().emit_benchmark_progress(
            BenchmarkProgressPayload("quick", 1, 4, "zlib", {"3": 1}, 0.25)
        ),
        ['Benchmark "quick"', "1/4 targets", "T3:1"],
    ),
    "eval_progress": (
        lambda: EventBus().emit_eval_progress(
            EvalProgressPayload("zlib", "baseline", 0, 3, 0, 2, "running", 0.0)
        ),
        ['Eval "baseline"', "run 1/3", "[running]"],
    ),
    "finding_recorded": (
        _emit_finding,
        ["FINDING [HIGH]", "src/a.c:42", "length is not checked"],
    ),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("thread", ["app", "background"])
@pytest.mark.parametrize("name", _EMITTERS)
async def test_event_is_shown(name, thread):
    emit, expected = _EMITTERS[name]
    async with _running_app() as (app, pilot):
        if thread == "app":
            emit()
        else:
            await asyncio.to_thread(emit)
        await pilot.pause()
        shown = _shown(app)
    for text in expected:
        assert text in shown


def test_every_subscribed_event_type_is_covered():
    """A new subscription in the app needs an entry in _EMITTERS."""

    async def subscribed() -> set[str]:
        async with _running_app() as (app, _):
            return {
                event_type.value
                for event_type, handlers in EventBus()._handlers.items()
                if any(getattr(h, "__self__", None) is app for h in handlers)
            }

    def seen(emit) -> str:
        types: list[str] = []
        with patch.object(
            EventBus, "emit", lambda self, event_type, data=None: types.append(event_type.value)
        ):
            emit()
        return types[-1]

    assert asyncio.run(subscribed()) == {seen(emit) for emit, _ in _EMITTERS.values()}


@pytest.mark.asyncio
async def test_progress_panel_shows_a_second_operation():
    async with _running_app() as (app, pilot):
        for name in ("campaign_progress", "sourcehunt_stage"):
            await asyncio.to_thread(_EMITTERS[name][0])
            await pilot.pause()
        shown = _shown(app)
    assert 'Campaign "spring"' in shown
    assert "sourcehunt [preprocess:progress]" in shown


@pytest.mark.asyncio
async def test_message_colour_follows_its_type():
    async with _running_app() as (app, pilot):
        await asyncio.to_thread(EventBus().emit_message, "low disk", "warning")
        await pilot.pause()
        line = app.query_one(ActivityFeed).lines[-1]
    style = next(s.style for s in line if "low disk" in s.text)
    assert style.color.name == "yellow"


# ----------------------------------------------------------------------
# The real agent graph, driven through the input bar's queue
# ----------------------------------------------------------------------


class _StubModel:
    def __init__(self, *turns):
        self._turns = list(turns)

    async def achat_stream(self, **_kwargs):
        await asyncio.sleep(0.05)  # a real reply takes a network round trip
        text, tool_calls = self._turns.pop(0)
        return SimpleNamespace(
            first_text=text,
            texts=[text],
            tool_calls=tool_calls,
            usage=SimpleNamespace(prompt_tokens=1000, completion_tokens=200, total_tokens=1200),
            provider_model_name="stub",
            reasoning_content=None,
        )


@tool
def read_banner(host: str) -> str:
    """Read a banner."""
    EventBus().emit_message(f"connecting to {host}", "info")
    return "welcome flag{from_tool}"


@tool
def reboot() -> str:
    """Reboot the target."""
    return "rebooted" if interrupt("Reboot the target?") else "refused"


def _agent(*turns):
    return build_react_graph(
        llm_with_tools=_StubModel(*turns),
        tools=[read_banner, reboot],
        system_prompt_fn=lambda state: "sys",
        enable_audit=False,
        enable_knowledge_graph=False,
        enable_episodic_memory=False,
    )


@pytest.mark.asyncio
async def test_agent_turn_is_shown_once_and_in_order():
    call = ToolCall("c1", "read_banner", '{"host": "10.0.0.1"}')
    graph = _agent(("Checking the banner first.", [call]), ("All done here.", []))
    async with _running_app(graph) as (app, pilot):
        app.submit_input("go")
        await _wait_until(pilot, lambda: "All done here." in _shown(app))
        await pilot.pause()
        shown = _shown(app)

    in_order = [
        "Checking the banner first.",
        ">>> Running: read_banner",
        "connecting to 10.0.0.1",
        "<<< read_banner: 23 characters, 1 flag(s)",
        "flag{from_tool}",
        "All done here.",
    ]
    positions = [shown.find(text) for text in in_order]
    assert -1 not in positions
    assert positions == sorted(positions)
    assert [shown.count(text) for text in in_order] == [1] * len(in_order)
    assert "Tokens: 2,400" in shown


@pytest.mark.asyncio
async def test_text_around_an_approval_is_shown_once():
    graph = _agent(
        ("I want to reboot it.", [ToolCall("c1", "reboot", "{}")]),
        ("Next, the banner.", [ToolCall("c2", "read_banner", '{"host": "h"}')]),
        ("All done here.", []),
    )
    async with _running_app(graph) as (app, pilot):
        app.submit_input("go")
        await _wait_until(pilot, lambda: "APPROVAL NEEDED: Reboot the target?" in _shown(app))
        app.submit_input("yes")
        await _wait_until(pilot, lambda: "All done here." in _shown(app))
        shown = _shown(app)
    for text in ("I want to reboot it.", "APPROVAL NEEDED", "Next, the banner.", "All done here."):
        assert shown.count(text) == 1


# ----------------------------------------------------------------------
# Lifecycle and hostile input
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_app_quits_from_the_dialog_and_leaves_the_bus():
    before = {et: list(h) for et, h in EventBus()._handlers.items()}
    async with _running_app() as (app, pilot):
        await pilot.press("ctrl+q")
        await pilot.click("#quit-yes")
        await _wait_until(pilot, lambda: not app.is_running)
    assert app.return_code == 0
    assert EventBus()._handlers == before


@pytest.mark.asyncio
async def test_event_before_mount_is_not_replayed():
    """The bus has no replay, so the app must simply start normally."""
    EventBus().emit_message("too early", "info")
    async with _running_app() as (app, _):
        shown = _shown(app)
    assert "too early" not in shown
    assert "Agent ready." in shown


@pytest.mark.asyncio
async def test_event_after_exit_is_dropped_without_an_error(caplog):
    async with _running_app() as (app, _):
        # An emitter copies the handler list before calling it, so a handler
        # can still run after the app has unsubscribed.
        late = [
            h
            for h in EventBus()._handlers[EventType.MESSAGE]
            if getattr(h, "__self__", None) is app
        ]
    assert late
    with caplog.at_level(logging.WARNING):
        for handler in late:
            handler({"content": "too late", "type": "info"})
            await asyncio.wait_for(asyncio.to_thread(handler, {"content": "too late"}), 5)
    assert not caplog.records


@pytest.mark.asyncio
async def test_events_behind_a_dialog_are_shown():
    async with _running_app() as (app, pilot):
        await pilot.press("f1")
        EventBus().emit_message("behind the dialog", "info")
        await pilot.press("escape")
        await pilot.pause()
        assert "behind the dialog" in _shown(app)


@pytest.mark.asyncio
async def test_burst_from_many_threads_loses_nothing():
    def burst(worker: int) -> None:
        for i in range(125):
            EventBus().emit_message(f"w{worker}-{i:03d}", "info")

    async with _running_app() as (app, pilot):
        threads = [threading.Thread(target=burst, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        await asyncio.to_thread(lambda: [t.join() for t in threads])
        await pilot.pause()
        lines = [strip.text.strip() for strip in app.query_one(ActivityFeed).lines]

    for n in range(8):
        assert [x for x in lines if x.startswith(f"w{n}-")] == [f"w{n}-{i:03d}" for i in range(125)]


_HOSTILE = "[red]x[/] [/] [/nope] [link=http://e.example]y"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("event_type", "payload"),
    [
        (EventType.MESSAGE, {"content": _HOSTILE, "type": _HOSTILE}),
        (EventType.TOOL_START, {"tool": _HOSTILE}),
        (EventType.TOOL_RESULT, {"tool": "execute", "summary": _HOSTILE}),
        (EventType.TOOL_RESULT, {"tool": "kali_execute", "command": _HOSTILE, "result": "ok"}),
        (EventType.TOOL_RESULT, {"tool": "scan_ports", "result": [{"service": _HOSTILE}]}),
        (EventType.FLAG_FOUND, {"flag": "flag{x}", "context": _HOSTILE}),
        (EventType.FINDING_RECORDED, {"severity": _HOSTILE, "file": "a.c"}),
        (EventType.DISCLOSURE_UPDATE, {"finding_id": "F", "detail": _HOSTILE}),
        (EventType.SOURCEHUNT_STAGE, {"stage": "hunt", "detail": _HOSTILE}),
    ],
)
async def test_markup_in_a_payload_is_shown_as_text(event_type, payload):
    async with _running_app() as (app, pilot):
        await asyncio.to_thread(EventBus().emit, event_type, payload)
        await pilot.pause()
        shown = _shown(app)
    assert "[red]x[/] [/]" in shown.replace("[RED]X", "[red]x")


@pytest.mark.asyncio
async def test_terminal_escape_sequences_do_not_reach_the_terminal():
    """Build output from an untrusted repository arrives as MESSAGE events."""
    hostile = "sandbox | \x1b[31mred\x1b[0m \x1b]0;owned\x07 \x9b2J"
    async with _running_app() as (app, pilot):
        await asyncio.to_thread(EventBus().emit_message, hostile, "debug")
        EventBus().emit(EventType.SOURCEHUNT_STAGE, {"stage": "hunt", "detail": hostile})
        await pilot.pause()
        shown = _shown(app)
    assert shown.count("sandbox | red") == 2
    assert not {"\x1b", "\x07", "\x9b"} & set(shown)


@pytest.mark.asyncio
@pytest.mark.parametrize("payload", [None, "text", {}, "all-none", "huge"])
async def test_odd_payloads_neither_crash_the_app_nor_fail_in_the_handler(payload, caplog):
    keys = (
        "content type tool tool_name summary content_length flags_found flag flags context tokens "
        "cost_usd prompt campaign_name projects_completed projects_total findings_total "
        "verified_total status stage detail findings_so_far tier band files_completed files_total "
        "findings_this_tier budget_remaining finding_id axes advance severity action mode "
        "targets_completed targets_total tier_distribution config_name run_index runs_total "
        "configs_completed configs_total file line_number description"
    ).split()
    if payload == "all-none":
        payload = dict.fromkeys(keys)
    elif payload == "huge":
        payload = {k: "A" * 1_000_000 for k in ("content", "tool", "summary", "detail", "file")}

    async with _running_app() as (app, pilot):
        for event_type in EventType:
            EventBus().emit(event_type, payload)
        EventBus().emit_message("still alive", "info")
        await pilot.pause()
        assert "still alive" in _shown(app)
    # The bus has a logging handler of its own, which expects a dict.
    assert not [r for r in caplog.records if r.name == "clearwing.ui.tui.app"]


@pytest.mark.asyncio
async def test_a_failing_handler_is_logged_and_the_app_survives(caplog):
    async with _running_app() as (app, pilot):
        await asyncio.to_thread(EventBus().emit, EventType.VALIDATION_RESULT, {"axes": 7})
        EventBus().emit_message("still alive", "info")
        await pilot.pause()
        assert "still alive" in _shown(app)
    assert "_handle_validation_result" in caplog.text
