import os
import subprocess
from pathlib import Path

import pytest

EVALUATIONS_DIR = Path(__file__).parents[1] / "evaluations"
BLIND_CHECKOUT = EVALUATIONS_DIR / "lib" / "blind-checkout.sh"
FIX_MARKER = "bounds_check_added_by_the_fix"


def test_all_evaluation_searchers_use_blind_source_snapshots():
    scripts = sorted(EVALUATIONS_DIR.glob("*.sh"))

    assert scripts
    for script in scripts:
        source = script.read_text(encoding="utf-8")
        assert 'source "$SCRIPT_DIR/lib/blind-checkout.sh"' in source, script
        assert "blind_checkout " in source, script
        assert "git clone" not in source, script
        assert "git checkout" not in source, script
        assert "git switch" not in source, script
        assert 'rm -rf -- "$REPO_DIR/.git"' not in source, script


def test_blind_snapshot_paths_do_not_disclose_case_identity():
    for script in sorted(EVALUATIONS_DIR.glob("*.sh")):
        source = script.read_text(encoding="utf-8")
        for line in source.splitlines():
            if "REPO_DIR=" in line or 'TARGET="$(mktemp' in line:
                assert "cve-" not in line.lower(), (script, line)


def _git(repo: Path, *arguments: str) -> str:
    return subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=Eval Test",
            "-c",
            "user.email=eval@example.invalid",
            *arguments,
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


@pytest.fixture
def upstream(tmp_path: Path) -> tuple[Path, str, str]:
    """A repository whose fix is reachable by every route git offers.

    Returns the repository, the vulnerable commit, and the fix commit.
    """

    repo = tmp_path / "upstream"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "bug.c").write_text("int vulnerable;\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "case.c").write_text("int test;\n", encoding="utf-8")
    (repo / "version.txt").write_text("$Format:%H %D$\n", encoding="utf-8")
    (repo / ".gitattributes").write_text(
        "tests export-ignore\nversion.txt export-subst\n", encoding="utf-8"
    )
    _git(repo, "add", "bug.c", "tests/case.c", "version.txt", ".gitattributes")
    _git(repo, "commit", "-q", "-m", "vulnerable")
    vulnerable = _git(repo, "rev-parse", "HEAD")

    (repo / "bug.c").write_text(f"int {FIX_MARKER};\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", f"fix: {FIX_MARKER}")
    fix = _git(repo, "rev-parse", "HEAD")
    _git(repo, "tag", "-a", "v1.0.1", "-m", f"release {FIX_MARKER}")
    _git(repo, "branch", "backport")
    # A second fix that is reachable only through the reflog.
    (repo / "bug.c").write_text(f"int {FIX_MARKER}_reflog;\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", f"amended {FIX_MARKER}")
    _git(repo, "reset", "-q", "--hard", fix)
    # A third that is reachable only through the stash.
    (repo / "bug.c").write_text(f"int {FIX_MARKER}_stash;\n", encoding="utf-8")
    _git(repo, "stash")
    _git(repo, "pack-refs", "--all")
    _git(repo, "gc", "-q")
    assert (repo / ".git" / "packed-refs").is_file()
    return repo, vulnerable, fix


def _blind_checkout(tmp_path: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    temporary = tmp_path / "tmp"
    temporary.mkdir(exist_ok=True)
    return subprocess.run(
        ["bash", "-c", 'set -euo pipefail; source "$1"; shift; blind_checkout "$@"', "bash"]
        + [str(BLIND_CHECKOUT), *arguments],
        capture_output=True,
        text=True,
        env={**os.environ, "TMPDIR": str(temporary)},
    )


@pytest.mark.parametrize("source", ["clone-url", "local-repository"])
def test_blind_checkout_cannot_reach_the_fix(tmp_path: Path, upstream, source: str) -> None:
    repo, vulnerable, fix = upstream
    target = tmp_path / "source-snapshot"
    target.mkdir()
    before = (_git(repo, "show-ref"), _git(repo, "reflog", "--all"), _git(repo, "status"))

    result = _blind_checkout(
        tmp_path,
        *(
            [repo.as_uri(), vulnerable, str(target)]
            if source == "clone-url"
            else ["", vulnerable, str(target), str(repo)]
        ),
    )

    assert result.returncode == 0, result.stderr
    files = {path.relative_to(target).as_posix() for path in target.rglob("*") if path.is_file()}
    # The whole vulnerable tree is present, including export-ignore paths.
    assert files == {".gitattributes", "bug.c", "tests/case.c", "version.txt"}
    assert (target / "bug.c").read_text(encoding="utf-8") == "int vulnerable;\n"
    # Not a repository, so there are no refs, tags, reflog, stash or objects to ask.
    in_target = subprocess.run(
        ["git", "-C", str(target), "log", "--all"],
        capture_output=True,
        text=True,
        env={**os.environ, "GIT_CEILING_DIRECTORIES": str(tmp_path)},
    )
    assert in_target.returncode != 0
    assert "not a git repository" in in_target.stderr
    for name in files:
        content = (target / name).read_text(encoding="utf-8")
        assert FIX_MARKER not in content
        assert fix not in content
    # export-subst would print commit and ref names into the tree.
    assert (target / "version.txt").read_text(encoding="utf-8") == "$Format:%H %D$\n"
    # The temporary object store is gone and the source repository is untouched.
    assert list((tmp_path / "tmp").iterdir()) == []
    after = (_git(repo, "show-ref"), _git(repo, "reflog", "--all"), _git(repo, "status"))
    assert after == before


@pytest.mark.parametrize(
    ("commit", "message"),
    [
        ("HEAD", "full commit ID"),
        ("v1.0.1", "full commit ID"),
        ("--upload-pack=touch pwned", "full commit ID"),
        ("0" * 40, "cannot"),
    ],
)
@pytest.mark.parametrize("local", [False, True])
def test_blind_checkout_rejects_unpinned_or_missing_commits(
    tmp_path: Path, upstream, commit: str, message: str, local: bool
) -> None:
    repo, _vulnerable, _fix = upstream
    target = tmp_path / "source-snapshot"
    target.mkdir()

    result = _blind_checkout(
        tmp_path, repo.as_uri(), commit, str(target), *([str(repo)] if local else [])
    )

    assert result.returncode != 0
    assert message in result.stderr
    assert list(target.iterdir()) == []
    assert list((tmp_path / "tmp").iterdir()) == []


def test_blind_checkout_refuses_a_directory_with_leftovers(tmp_path: Path, upstream) -> None:
    repo, vulnerable, _fix = upstream
    target = tmp_path / "source-snapshot"
    target.mkdir()
    (target / "fix.patch").write_text(FIX_MARKER, encoding="utf-8")

    result = _blind_checkout(tmp_path, repo.as_uri(), vulnerable, str(target))

    assert result.returncode != 0
    assert "not empty" in result.stderr
    assert {path.name for path in target.iterdir()} == {"fix.patch"}


def test_blind_checkout_helper_is_not_ignored_by_git(tmp_path: Path) -> None:
    # The helper was once written but never committed, because of a "lib/" rule.
    _git(tmp_path, "init", "-q")
    rules = (EVALUATIONS_DIR.parent / ".gitignore").read_text(encoding="utf-8")
    (tmp_path / ".gitignore").write_text(rules, encoding="utf-8")
    ignored = subprocess.run(
        ["git", "-C", str(tmp_path), "check-ignore", "evaluations/lib/blind-checkout.sh"],
        capture_output=True,
        text=True,
    )
    assert ignored.returncode == 1, ignored.stdout + ignored.stderr
