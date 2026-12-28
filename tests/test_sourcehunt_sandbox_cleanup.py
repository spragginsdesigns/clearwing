"""Every sourcehunt flow stops its containers and deletes its clone. No Docker."""

from __future__ import annotations

import asyncio
import json
import signal
import subprocess
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from clearwing.sourcehunt.proof.engine import ProofFlowRunner, ProofRunConfig
from clearwing.sourcehunt.recursive_orchestrator import RecursiveConfig
from clearwing.sourcehunt.runner import SourceHuntRunner


class FakeSandboxManager:
    """Stands in for HunterSandbox and records what happens, in order."""

    default_cpu_limit = 1.0
    available_cpus = 8.0

    def __init__(self) -> None:
        self.events: list[str] = []

    def prepare_environment(self) -> str:
        return "fake-environment"

    def spawn(self, **_options):
        self.events.append("spawn")
        return SimpleNamespace(stop=lambda: None)

    def cleanup(self, remove_image: bool = False) -> None:
        assert remove_image is False  # the image is a cache for the next run
        self.events.append("cleanup")


@pytest.fixture
def manager(monkeypatch) -> FakeSandboxManager:
    fake = FakeSandboxManager()
    monkeypatch.setattr("clearwing.sourcehunt.runner.HunterSandbox", lambda **_options: fake)
    return fake


@pytest.fixture
def repository(tmp_path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    for name in ("a.c", "b.c", "c.c"):
        (repo / name).write_text("int main(void) { return 0; }\n")
    return repo


def _recursive_runner(repository, tmp_path, monkeypatch, hunt) -> SourceHuntRunner:
    """A recursive runner whose per-file hunt is the async function ``hunt``."""
    runner = SourceHuntRunner(
        repo_url=str(repository),
        local_path=str(repository),
        output_dir=str(tmp_path / "results"),
        flow="recursive",
        enable_calibration=False,
        enable_knowledge_graph=False,
        enable_mechanism_memory=False,
    )

    def build_pool(*, files, **_options):
        async def arun():
            runner.sandbox_factory()
            return await hunt(files[0]["path"])

        return SimpleNamespace(arun=arun, hunt_failed=False)

    monkeypatch.setattr(runner, "_build_hunter_pool", build_pool)
    monkeypatch.setattr(runner, "_get_native_client", lambda *_args, **_options: None)
    return runner


class TestRecursiveFlow:
    def test_cleans_up_after_a_finished_run(self, repository, tmp_path, monkeypatch, manager):
        async def hunt(_path):
            return []

        runner = _recursive_runner(repository, tmp_path, monkeypatch, hunt)
        result = runner.run()

        assert result.files_hunted == 3
        assert manager.events == ["spawn", "spawn", "spawn", "cleanup"]

        runner.release_sandbox()  # a second release is harmless

    def test_cleans_up_when_the_run_fails(self, repository, tmp_path, monkeypatch, manager):
        def fail(*_args, **_options):
            raise RuntimeError("no client")

        runner = _recursive_runner(repository, tmp_path, monkeypatch, None)
        # The hunter's client is requested after the sandbox was prepared.
        monkeypatch.setattr(runner, "_get_native_client", fail)
        monkeypatch.setattr(runner, "_rank", _keep_order)

        with pytest.raises(RuntimeError, match="no client"):
            runner.run()

        assert manager.events == ["cleanup"]

    def test_a_failing_cleanup_does_not_hide_the_result(
        self, repository, tmp_path, monkeypatch, manager
    ):
        async def hunt(_path):
            return []

        def cleanup(remove_image=False):
            manager.events.append("cleanup")
            raise OSError("daemon went away")

        monkeypatch.setattr(manager, "cleanup", cleanup)

        result = _recursive_runner(repository, tmp_path, monkeypatch, hunt).run()

        assert result.files_hunted == 3
        assert manager.events[-1] == "cleanup"

    def test_ctrl_c_starts_no_hunt_after_the_cleanup(
        self, repository, tmp_path, monkeypatch, manager
    ):
        hunted = []

        async def hunt(path):
            hunted.append(path)
            if len(hunted) == 1:
                signal.raise_signal(signal.SIGINT)
                # Still busy when Ctrl-C arrives; the shutdown cancels it.
                await asyncio.sleep(60)
            return []

        runner = _recursive_runner(repository, tmp_path, monkeypatch, hunt)
        with pytest.raises(KeyboardInterrupt):
            runner.run()

        assert manager.events == ["spawn", "cleanup"]
        assert len(hunted) == 1

        # The next run resumes: the interrupted file and the two after it.
        resumed = []

        async def finish(path):
            resumed.append(path)
            return []

        _recursive_runner(repository, tmp_path, monkeypatch, finish).run()
        assert sorted(resumed) == ["a.c", "b.c", "c.c"]


class TestRecursiveHuntCancellation:
    def test_the_watchdog_cancels_a_hunt_before_it_retries_the_file(
        self, repository, tmp_path, monkeypatch, manager
    ):
        events = []

        async def hunt(path):
            events.append(f"start {path}")
            if len(events) == 1:
                try:
                    await asyncio.sleep(60)
                except asyncio.CancelledError:
                    events.append(f"cancelled {path}")
                    raise
            return []

        monkeypatch.setattr(
            "clearwing.sourcehunt.recursive_orchestrator.RecursiveConfig",
            lambda: RecursiveConfig(unit_hard_timeout=0.5),
        )
        result = _recursive_runner(repository, tmp_path, monkeypatch, hunt).run()

        first = events[0].removeprefix("start ")
        assert events[1] == f"cancelled {first}"
        assert events.count(f"start {first}") == 2
        assert result.files_hunted == 3

    @pytest.mark.asyncio
    async def test_cancelling_the_run_cancels_its_hunt(
        self, repository, tmp_path, monkeypatch, manager
    ):
        """A campaign cancels one run while its own event loop keeps going."""
        started, cancelled = asyncio.Event(), asyncio.Event()

        async def hunt(_path):
            started.set()
            try:
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                cancelled.set()
                raise

        runner = _recursive_runner(repository, tmp_path, monkeypatch, hunt)
        run = asyncio.create_task(runner.arun())
        await asyncio.wait_for(started.wait(), timeout=30)
        run.cancel()
        with pytest.raises(asyncio.CancelledError):
            await run

        await asyncio.wait_for(cancelled.wait(), timeout=5)

    @pytest.mark.asyncio
    async def test_cancel_reaches_a_hunt_that_has_only_just_started(
        self, repository, tmp_path, monkeypatch, manager
    ):
        """The hunt can start on the event loop before the worker thread has
        stored its handle. A cancel that lands in that gap must still stop it."""
        started, cancelled = asyncio.Event(), asyncio.Event()
        handle_stored = threading.Event()
        schedule = asyncio.run_coroutine_threadsafe

        def schedule_then_pause(coroutine, loop):
            future = schedule(coroutine, loop)
            handle_stored.wait(timeout=30)  # hold the worker thread in the gap
            return future

        async def hunt(_path):
            started.set()
            try:
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                cancelled.set()
                raise

        runner = _recursive_runner(repository, tmp_path, monkeypatch, hunt)
        monkeypatch.setattr(asyncio, "run_coroutine_threadsafe", schedule_then_pause)
        run = asyncio.create_task(runner.arun())
        await asyncio.wait_for(started.wait(), timeout=30)
        run.cancel()
        with pytest.raises(asyncio.CancelledError):
            await run
        handle_stored.set()

        await asyncio.wait_for(cancelled.wait(), timeout=5)


class TestRecursiveRunStatus:
    """The status that a recursive run leaves in its session folder."""

    @staticmethod
    def _statuses(runner) -> tuple[str, str]:
        session = Path(runner.output_dir) / runner.session_id
        manifest = json.loads((session / "manifest.json").read_text())
        summary = json.loads((session / "instrumentation" / "summary.json").read_text())
        return manifest["status"], summary["stages"]["run"]["status"]

    def test_a_finished_run_is_completed(self, repository, tmp_path, monkeypatch, manager):
        async def hunt(_path):
            return []

        runner = _recursive_runner(repository, tmp_path, monkeypatch, hunt)
        runner.run()

        assert self._statuses(runner) == ("completed", "completed")

    def test_a_crashed_run_is_failed(self, repository, tmp_path, monkeypatch, manager):
        def fail(*_args, **_options):
            raise RuntimeError("no client")

        runner = _recursive_runner(repository, tmp_path, monkeypatch, None)
        monkeypatch.setattr(runner, "_get_native_client", fail)
        monkeypatch.setattr(runner, "_rank", _keep_order)

        with pytest.raises(RuntimeError, match="no client"):
            runner.run()

        assert self._statuses(runner) == ("failed", "failed")

    def test_an_interrupted_run_is_failed(self, repository, tmp_path, monkeypatch, manager):
        async def hunt(_path):
            signal.raise_signal(signal.SIGINT)
            await asyncio.sleep(60)

        runner = _recursive_runner(repository, tmp_path, monkeypatch, hunt)
        with pytest.raises(KeyboardInterrupt):
            runner.run()

        assert self._statuses(runner) == ("failed", "failed")


async def _keep_order(files, *_args):
    return files


class TestProofFlow:
    @pytest.mark.asyncio
    async def test_clone_lasts_for_the_run_and_is_then_deleted(self, tmp_path):
        origin = tmp_path / "origin.git"  # the suffix makes the flow clone it
        origin.mkdir()
        (origin / "app.py").write_text("def add(a, b):\n    return a + b\n")
        git = ["git", "-C", str(origin), "-c", "user.name=t", "-c", "user.email=t@localhost"]
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "add", "app.py"], check=True)
        subprocess.run([*git, "commit", "-q", "-m", "initial"], check=True)

        result = await ProofFlowRunner(
            repo_url=str(origin),
            config=ProofRunConfig(output_dir=str(tmp_path / "results"), falsify=False),
        ).arun()

        assert result.repo_path != str(origin)
        assert result.files_analyzed == 1
        assert not Path(result.repo_path).exists()
