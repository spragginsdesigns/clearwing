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
            starting_band=starting_band,  # a fixed band means one hunt per file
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


def _crash_on_first_file(times: int, hunted: list[str]):
    """A hunter that finds nothing, and crashes ``times`` times on the first file."""

    def hunt(path):
        hunted.append(path)
        if path == hunted[0] and hunted.count(path) <= times:
            raise ConnectionError("model went away")
        return [], "completed"

    return hunt


def test_a_crashed_hunt_is_retried_in_the_same_run(recursive_run, tmp_path):
    hunted = []

    result = recursive_run(_crash_on_first_file(1, hunted))

    assert hunted.count(hunted[0]) == 2
    assert len(hunted) == 4
    assert set(_ledger_states(tmp_path).values()) == {"benign"}
    assert not result.pipeline_status.any_degraded


def test_a_file_that_keeps_crashing_is_reported_and_never_called_clean(recursive_run, tmp_path):
    hunted = []

    result = recursive_run(_crash_on_first_file(3, hunted))

    assert hunted.count(hunted[0]) == 3
    assert _ledger_states(tmp_path)[hunted[0]] == "error"
    assert result.files_hunted == 2
    assert result.pipeline_status.any_degraded

    # The next run skips the quarantined file, and says so again.
    later = []
    result = recursive_run(_crash_on_first_file(0, later))
    assert later == []
    assert result.pipeline_status.any_degraded


def test_a_crash_after_an_earlier_finding_is_still_an_error(recursive_run, tmp_path):
    hunted = []

    def hunt(path):
        hunted.append(path)
        if len(hunted) == 1:
            return [_finding(path)], "completed"
        raise ConnectionError("model went away")

    recursive_run(hunt)

    states = _ledger_states(tmp_path)
    assert states.pop(hunted[0]) == "finding"
    assert set(states.values()) == {"error"}


def test_a_crash_in_the_deeper_band_is_an_error(recursive_run, tmp_path):
    hunted = []

    def hunt(path):
        hunted.append(path)
        if hunted.count(path) % 2:
            return [], "budget_exhausted"  # moves the file from "fast" to "standard"
        raise ConnectionError("model went away")

    recursive_run(hunt, starting_band=None)

    assert set(_ledger_states(tmp_path).values()) == {"error"}


@pytest.mark.parametrize(
    ("stop_reason", "state"),
    [
        ("empty_response", "error"),
        ("budget_exhausted", "benign"),
        ("max_steps", "benign"),
        ("stalled", "benign"),
    ],
)
def test_only_a_hunter_that_got_no_answer_failed(recursive_run, tmp_path, stop_reason, state):
    recursive_run(lambda _path: ([], stop_reason))

    assert set(_ledger_states(tmp_path).values()) == {state}
