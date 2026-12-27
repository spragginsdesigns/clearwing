"""Check the offline guide against Git, independently of working tree contents."""

import subprocess
from pathlib import Path

import pytest

from scripts.docs.guide_metrics import Counts, Snapshot, command_names, measure

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def snapshot() -> Snapshot:
    return measure(ROOT, "HEAD")


def test_physical_counts_include_empty_files(snapshot: Snapshot) -> None:
    for folder, counts in (("clearwing", snapshot.source), ("tests", snapshot.tests)):
        pattern = folder + "/*.py"
        paths = subprocess.check_output(
            ["git", "ls-tree", "-r", "--name-only", snapshot.commit, "--", folder], cwd=ROOT
        ).splitlines()
        matches = subprocess.check_output(
            ["git", "grep", "-c", "", snapshot.commit, "--", pattern], cwd=ROOT
        ).splitlines()
        assert counts.files == sum(path.endswith(b".py") for path in paths)
        assert counts.lines == sum(int(row.rsplit(b":", 1)[1]) for row in matches)


def test_unknown_command_registry_fails_closed() -> None:
    with pytest.raises(ValueError, match="ALL_COMMANDS"):
        command_names(b"ALL_COMMANDS = load_commands()")


def test_final_newline_is_optional() -> None:
    counts = Counts()
    for data in (b"", b"one", b"two\nthree\n"):
        counts.add(data)
    assert counts == Counts(3, 3)
