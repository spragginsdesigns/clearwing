"""Each CICDRunner run is charged and limited by its own LLM spend only.

``CostTracker`` is one process-wide object. ``ParallelExecutor`` runs several
``CICDRunner``s in threads of one process, so a run that reads or resets the
shared totals changes what the other runs report and when they stop. These
tests drive the real agent loop with an offline model; events and barriers fix
the order of the threads, so nothing depends on timing.
"""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest
from genai_pyo3 import ToolCall

from clearwing.agent.graph import build_react_graph
from clearwing.agent.tooling import tool
from clearwing.observability.telemetry import CostTracker
from clearwing.runners.cicd import runner as cicd_module
from clearwing.runners.cicd.runner import CICDRunner
from clearwing.runners.parallel import ParallelExecutor, ParallelScanConfig

_MODEL = "claude-sonnet-4-6"
_WAIT = 30  # seconds; only reached when a test is already broken


def _cost(*calls: int) -> float:
    """Expected spend for LLM calls with these prompt sizes."""
    return sum(CostTracker.estimate_cost(tokens, 0, _MODEL) for tokens in calls)


class _ScriptedLLM:
    """Offline model: one reply per prompt size, calling ``tool_name`` until the last."""

    provider_name = "offline"

    def __init__(self, calls, before_call=None, tool_name="noop"):
        self._calls = calls
        self._before_call = before_call or (lambda index: None)
        self._tool_name = tool_name
        self.made = 0

    async def achat_stream(self, **kwargs):
        index = self.made
        self._before_call(index)
        self.made += 1
        tokens = self._calls[index]
        last = index == len(self._calls) - 1
        return SimpleNamespace(
            usage=SimpleNamespace(prompt_tokens=tokens, completion_tokens=0, total_tokens=tokens),
            first_text="",
            texts=[],
            tool_calls=[] if last else [ToolCall(f"c{index}", self._tool_name, "{}")],
            reasoning_content=None,
            provider_model_name=_MODEL,
        )


@tool
def noop() -> str:
    """Do nothing."""
    return "ok"


@tool
def nested_hunt() -> str:
    """Spend like hunt_source_code, whose hunters record on the shared tracker."""
    CostTracker().record_llm_call(5_000, 0, _MODEL)
    return "ok"


@pytest.fixture(autouse=True)
def _fresh_tracker(monkeypatch):
    monkeypatch.setattr(CostTracker, "_instance", None)
    CostTracker()  # build the singleton before any worker thread needs it


@pytest.fixture
def use_llms(monkeypatch):
    """Make CICDRunner build a real graph around the scripted model for its api_key."""

    def install(llms):
        def create_agent(*, model_name, session_id, base_url, api_key):
            return build_react_graph(
                llm_with_tools=llms[api_key],
                tools=[noop, nested_hunt],
                system_prompt_fn=lambda state: "",
                model_name=model_name,
                session_id=session_id,
                enable_audit=False,
                enable_knowledge_graph=False,
                enable_episodic_memory=False,
                enable_context_summarizer=False,
                enable_event_bus=False,
            )

        monkeypatch.setattr(cicd_module, "create_agent", create_agent)

    return install


def _runner(name, **kwargs):
    return CICDRunner(target="127.0.0.1", model=_MODEL, api_key=name, **kwargs)


def test_parallel_runs_are_not_charged_for_each_other(use_llms):
    # Neither model answers until both runs are past their set-up.
    both_started = threading.Barrier(2)
    llm = {
        "127.0.0.1": _ScriptedLLM([1_000], lambda i: both_started.wait(_WAIT)),
        "127.0.0.2": _ScriptedLLM([2_000], lambda i: both_started.wait(_WAIT)),
    }
    use_llms(llm)
    executor = ParallelExecutor(
        ParallelScanConfig(
            targets=list(llm),
            max_parallel=2,
            runner_factory=lambda target, config: _runner(target),
        )
    )

    results = {r.target: r for r in executor.run()}

    assert results["127.0.0.1"].cost_usd == pytest.approx(_cost(1_000))
    assert results["127.0.0.2"].cost_usd == pytest.approx(_cost(2_000))
    assert results["127.0.0.1"].tokens_used == 1_000
    assert results["127.0.0.2"].tokens_used == 2_000
    assert executor.total_cost == pytest.approx(_cost(1_000, 2_000))


def _run_b_in_the_middle_of_a(use_llms, *, a_calls, b_calls, a_limit=None, b_limit=None):
    """Run all of B between A's first and second LLM call; return (A, B, A's model)."""
    a_spent, b_done = threading.Event(), threading.Event()

    def before_a(index):
        if index == 1:
            a_spent.set()
            assert b_done.wait(_WAIT)

    llm_a = _ScriptedLLM(a_calls, before_a)
    use_llms({"a": llm_a, "b": _ScriptedLLM(b_calls)})
    with ThreadPoolExecutor(max_workers=1) as pool:
        future_a = pool.submit(_runner("a", cost_limit=a_limit).run)
        try:
            assert a_spent.wait(_WAIT)
            result_b = _runner("b", cost_limit=b_limit).run()
        finally:
            b_done.set()
        return future_a.result(_WAIT), result_b, llm_a


def test_a_run_starting_does_not_erase_the_cost_of_one_in_progress(use_llms):
    a, b, _ = _run_b_in_the_middle_of_a(use_llms, a_calls=[1_000, 4_000], b_calls=[2_000])

    assert a.cost_usd == pytest.approx(_cost(1_000, 4_000))
    assert b.cost_usd == pytest.approx(_cost(2_000))
    # The process-wide total behind the web UI still covers both runs.
    assert CostTracker().total_cost_usd == pytest.approx(_cost(1_000, 2_000, 4_000))


def test_a_run_keeps_its_own_limit_when_another_starts(use_llms):
    a, _, llm_a = _run_b_in_the_middle_of_a(
        use_llms,
        a_calls=[1_000, 1_000, 1_000, 1_000],
        b_calls=[1_000],
        a_limit=_cost(1_500),
        b_limit=100.0,
    )

    assert llm_a.made == 2  # the second call crosses A's limit
    assert a.cost_usd == pytest.approx(_cost(1_000, 1_000))


def test_limit_does_not_carry_over_to_the_next_run(use_llms):
    unlimited = _ScriptedLLM([1_000, 1_000, 1_000])
    use_llms({"limited": _ScriptedLLM([1_000, 1_000]), "unlimited": unlimited})

    _runner("limited", cost_limit=_cost(500)).run()
    result = _runner("unlimited").run()

    assert unlimited.made == 3
    assert result.cost_usd == pytest.approx(_cost(1_000, 1_000, 1_000))


def test_spend_inside_a_tool_counts_toward_the_run(use_llms):
    llm = _ScriptedLLM([1_000, 1_000, 1_000], tool_name="nested_hunt")
    use_llms({"a": llm})

    result = _runner("a", cost_limit=_cost(4_000)).run()

    assert llm.made == 1  # 1k + 5k nested tokens are over the limit after one step
    assert result.cost_usd == pytest.approx(_cost(1_000, 5_000))


@pytest.mark.parametrize("stop", ["error", "timeout", "cost_limit", None])
def test_ci_completion(use_llms, stop, tmp_path, capsys):
    import argparse
    import json

    from rich.console import Console

    from clearwing.ui.commands import ci

    def before_call(index):
        if stop == "error":
            raise RuntimeError("synthetic failure")

    use_llms({None: _ScriptedLLM([1000, 1000], before_call)})
    parser = argparse.ArgumentParser()
    ci.add_parser(parser.add_subparsers())
    path = tmp_path / "ci.json"
    args = parser.parse_args(["ci", "--target", "127.0.0.1", "--output-path", str(path)])
    if stop == "timeout":
        args.timeout = 0
    if stop == "cost_limit":
        args.cost_limit = _cost(500)
    with pytest.raises(SystemExit) as exc:
        ci.handle(SimpleNamespace(console=Console()), args)
    assert exc.value.code == (3 if stop else 0)
    assert json.loads(path.read_text()).get("incomplete_reason") == stop
    assert ("Scan complete" in capsys.readouterr().out) == (stop is None)


def test_incomplete_run_in_sarif_and_parallel(use_llms, tmp_path):
    import json

    use_llms({"limited": _ScriptedLLM([1000])})
    path = tmp_path / "run.sarif"
    config = ParallelScanConfig(
        targets=["127.0.0.1"],
        runner_factory=lambda target, config: _runner(
            "limited", timeout_minutes=0, output_path=str(path), output_format="sarif"
        ),
    )
    (result,) = ParallelExecutor(config).run()
    assert result.status == "error"
    assert result.error == "timeout"
    invocation = json.loads(path.read_text())["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is False
    assert invocation["exitCode"] == 3


@pytest.mark.parametrize("status", ["timeout", "cancelled", "interrupt", "completed"])
def test_parallel_exit(monkeypatch, status):
    import argparse

    from rich.console import Console

    from clearwing.ui.commands import parallel

    def finish(self):
        if status == "interrupt":
            raise KeyboardInterrupt
        return [SimpleNamespace(status=status)]

    monkeypatch.setattr(ParallelExecutor, "run", finish)
    parser = argparse.ArgumentParser()
    parallel.add_parser(parser.add_subparsers())
    args = parser.parse_args(["parallel", "--targets", "127.0.0.1"])
    with pytest.raises(SystemExit) as exc:
        parallel.handle(SimpleNamespace(console=Console()), args)
    assert exc.value.code == (0 if status == "completed" else 1)


def test_last_reply_crosses_deadline(use_llms, monkeypatch):
    # Advance only the runner clock. A synchronous reply can block the loop timer.
    clock = SimpleNamespace(now=0)
    monkeypatch.setattr(cicd_module, "time", SimpleNamespace(monotonic=lambda: clock.now))
    use_llms({"slow": _ScriptedLLM([1000], lambda index: setattr(clock, "now", 60))})
    assert _runner("slow", timeout_minutes=1).run().incomplete_reason == "timeout"
