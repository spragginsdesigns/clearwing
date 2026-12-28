"""The recursive flow stops its containers and deletes its clone. No Docker."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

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

        return SimpleNamespace(arun=arun)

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


async def _keep_order(files, *_args):
    return files
