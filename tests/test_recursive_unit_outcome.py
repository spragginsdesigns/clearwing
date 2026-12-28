"""What the recursive flow records for a file, with the real HunterPool."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from clearwing.findings.types import Finding
from clearwing.sourcehunt.runner import SourceHuntRunner


@pytest.fixture
def repository(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    for name in ("a.c", "b.c", "c.c"):
        (repo / name).write_text("int main(void) { return 0; }\n")
    return repo


@pytest.fixture
def recursive_run(repository, tmp_path, monkeypatch):
    """Run the recursive flow with ``hunt(path)`` in place of the model's hunter.

    ``hunt`` returns ``(findings, stop_reason)`` or raises. Every call shares one
    output folder, so a second call sees the ledger that the first one left.
    """

    def run(hunt, starting_band="standard"):
        def build_hunter(*, file_target, **_options):
            async def arun():
                findings, stop_reason = hunt(file_target["path"])
                return SimpleNamespace(
                    findings=findings, cost_usd=0.0, tokens_used=0, stop_reason=stop_reason
                )

            context = SimpleNamespace(cleanup_variants=lambda: None)
            return SimpleNamespace(arun=arun), context

        async def keep_order(files, *_args):
            return files

        async def verify(findings, **_options):
            return SimpleNamespace(verified=findings)

        monkeypatch.setattr("clearwing.sourcehunt.pool._DEFAULT_HUNTER_FACTORY", build_hunter)
        runner = SourceHuntRunner(
            repo_url=str(repository),
            local_path=str(repository),
            output_dir=str(tmp_path / "results"),
            flow="recursive",
            starting_band=starting_band,  # "standard" is the last band: one hunt a file
            redundancy_override=1,
            enable_calibration=False,
            enable_knowledge_graph=False,
            enable_mechanism_memory=False,
        )
        monkeypatch.setattr(runner, "_ensure_sandbox_factory", lambda *_args: None)
        monkeypatch.setattr(runner, "_get_native_client", lambda *_args, **_options: object())
        monkeypatch.setattr(runner, "_rank", keep_order)
        monkeypatch.setattr(runner, "_verify", verify)
        return runner.run()

    return run


def _finding(path: str) -> Finding:
    return Finding(id=f"finding-{path}", file=path, line_number=1, cwe="CWE-787", severity="high")


def _ledger_states(tmp_path) -> dict[str, str]:
    from clearwing.sourcehunt.hunt_ledger import HuntState, SqliteHuntLedgerStore

    (path,) = (tmp_path / "results").rglob("hunt_ledger.db")
    store = SqliteHuntLedgerStore(str(path))
    return {
        record.unit.file_path: state.value
        for state in HuntState
        for record in store.list_by_state(state)
    }


def test_a_clean_file_is_not_credited_with_an_earlier_files_finding(recursive_run, tmp_path):
    hunted = []

    def hunt(path):
        hunted.append(path)
        return ([_finding(path)] if len(hunted) == 1 else []), "completed"

    recursive_run(hunt)

    first, second, third = hunted
    assert _ledger_states(tmp_path) == {first: "finding", second: "benign", third: "benign"}
