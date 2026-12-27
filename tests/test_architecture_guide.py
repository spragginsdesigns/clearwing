"""Check the offline guide against Git, independently of working tree contents."""

import re
import subprocess
from pathlib import Path

import pytest

from scripts.docs.build_architecture_html import build_html, build_vitals
from scripts.docs.guide_metrics import Counts, Snapshot, command_names, measure

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def snapshot() -> Snapshot:
    return measure(ROOT, "HEAD")


def test_guide_embeds_an_icon_for_each_repository_metric(snapshot: Snapshot) -> None:
    html = build_html(snapshot)
    cards = re.findall(r'<div class="vital-item">(.*?)</div>', html, re.DOTALL)
    assert len(cards) == 7
    for card in cards:
        icon = re.search(r'<use href="#([^"]+)"', card)
        assert icon, card
        assert html.count(f'<symbol id="{icon[1]}"') == 1


def test_snapshot_and_latest_commit_are_distinct_links(snapshot: Snapshot) -> None:
    metrics = build_vitals(snapshot)
    url = "https://github.com/spragginsdesigns/clearwing/commit/"
    assert "Main snapshot" in metrics
    assert f'href="{url}{snapshot.commit}"' in metrics
    assert f">{snapshot.commit[:7]}</a>" in metrics
    assert f'href="{url}main"' in metrics
    assert ">Latest on main</a>" in metrics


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


def test_metrics_follow_changed_inventory(snapshot: Snapshot) -> None:
    from copy import deepcopy

    changed = deepcopy(snapshot)
    changed.commit = "a" * 40
    changed.packages["new_pkg"] = Counts(1, 8)
    changed.source.files += 1
    changed.source.lines += 8
    changed.tests.files += 1
    changed.tests.lines += 42
    changed.categories["hunt"].tools += 1
    changed.commands.append("example")
    html = build_html(changed)
    cards = build_vitals(changed)
    for number in (
        changed.source.files,
        changed.source.lines,
        len(changed.packages),
        changed.tools,
        len(changed.commands),
        changed.tests.files,
    ):
        assert f"<dd>{number:,}</dd>" in cards
    assert f"{changed.tests.lines:,} lines" in cards
    assert changed.commit in cards
    assert "<th>example</th>" in html and 'data-pkg="new_pkg"' in html
    assert f"All {len(changed.commands)} CLI" in html
    assert f"{changed.tools}-Tool" in html


def test_unknown_command_registry_fails_closed() -> None:
    with pytest.raises(ValueError, match="ALL_COMMANDS"):
        command_names(b"ALL_COMMANDS = load_commands()")


def test_final_newline_is_optional() -> None:
    counts = Counts()
    for data in (b"", b"one", b"two\nthree\n"):
        counts.add(data)
    assert counts == Counts(3, 3)
