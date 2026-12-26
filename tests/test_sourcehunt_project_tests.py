"""Tests for the project test gate that guards auto-patches.

The unit tests script a fake sandbox. The integration test at the bottom runs
a real make project in a real container, with no model call.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from clearwing.sandbox.builders import BuildRecipe
from clearwing.sandbox.container import ExecResult
from clearwing.sourcehunt.project_tests import (
    ProjectTestResult,
    project_test_command,
    run_project_tests,
)

MAKE = BuildRecipe(
    system="make",
    primary_language="c",
    profile="c-cpp",
    build_cmd="make",
    test_cmd="make test || true",
)
UNIFIED_DIFF = "--- a/codec.c\n+++ b/codec.c\n@@ -1 +1 @@\n-bug\n+fix\n"


class _FakeSandbox:
    """Returns scripted exec results in order and records what was run."""

    def __init__(self, results: list[ExecResult]):
        self._results = list(results)
        self.scripts: list[str] = []
        self.writes: dict[str, bytes] = {}

    def exec(self, command, timeout=None, env=None, workdir=None) -> ExecResult:
        self.scripts.append(command[-1])
        return self._results.pop(0)

    def write_file(self, path: str, content: bytes) -> None:
        self.writes[path] = content


_PASS = ExecResult(0, "all tests passed", "", 1.0)
_FAIL = ExecResult(2, "FAIL: decode keeps the first 8 bytes", "", 1.0)
_HANG = ExecResult(-1, "", "", 900.0, timed_out=True)


class TestProjectTestCommand:
    def test_failure_is_no_longer_ignored(self):
        """The recipe hides a failing suite with `|| true`; the gate must see it."""
        assert project_test_command(MAKE) == "( make ) && ( make test )"

    def test_no_test_command(self):
        recipe = BuildRecipe(system="unknown", primary_language="unknown", profile="generic")
        assert project_test_command(recipe) == ""

    def test_test_command_without_a_build_step(self):
        recipe = BuildRecipe(
            system="python", primary_language="python", profile="python", test_cmd="pytest -q"
        )
        assert project_test_command(recipe) == "pytest -q"


class TestRunProjectTests:
    def test_passes_before_and_after(self):
        sandbox = _FakeSandbox([_PASS, _PASS])
        result = run_project_tests(sandbox, MAKE, UNIFIED_DIFF)
        assert result == ProjectTestResult("passed")
        # The first run is the unpatched tree; only the second applies the diff.
        assert "patch -p1" not in sandbox.scripts[0]
        assert "patch -p1" in sandbox.scripts[1]
        assert sandbox.writes["/scratch/project_tests.diff"] == UNIFIED_DIFF.encode()

    def test_patch_that_breaks_the_tests_is_a_regression(self):
        sandbox = _FakeSandbox([_PASS, _FAIL])
        result = run_project_tests(sandbox, MAKE, UNIFIED_DIFF)
        assert result.outcome == "regressed"
        assert "decode keeps the first 8 bytes" in result.notes

    def test_suite_already_failing_cannot_blame_the_patch(self):
        sandbox = _FakeSandbox([_FAIL])
        result = run_project_tests(sandbox, MAKE, UNIFIED_DIFF)
        assert result.outcome == "not_checked"
        assert "do not pass without the patch" in result.notes
        assert len(sandbox.scripts) == 1  # the patched run is skipped

    def test_patch_that_makes_the_tests_hang_is_a_regression(self):
        sandbox = _FakeSandbox([_PASS, _HANG])
        assert run_project_tests(sandbox, MAKE, UNIFIED_DIFF).outcome == "regressed"

    def test_suite_that_hangs_without_the_patch_is_not_checked(self):
        sandbox = _FakeSandbox([_HANG])
        assert run_project_tests(sandbox, MAKE, UNIFIED_DIFF).outcome == "not_checked"

    def test_no_test_command_runs_nothing(self):
        recipe = BuildRecipe(system="unknown", primary_language="unknown", profile="generic")
        sandbox = _FakeSandbox([])
        result = run_project_tests(sandbox, recipe, UNIFIED_DIFF)
        assert result.outcome == "not_checked"
        assert sandbox.scripts == []

    def test_whole_file_replacement_overwrites_the_finding_file(self):
        sandbox = _FakeSandbox([_PASS, _PASS])
        run_project_tests(sandbox, MAKE, "int fixed(void) { return 0; }\n", "src/codec.c")
        assert "cp -- /scratch/project_tests.diff src/codec.c" in sandbox.scripts[1]

    def test_whole_file_replacement_outside_the_repo_is_refused(self):
        sandbox = _FakeSandbox([])
        result = run_project_tests(sandbox, MAKE, "int fixed(void);\n", "../../etc/passwd")
        assert result.outcome == "not_checked"
        assert sandbox.scripts == []  # refused before the unpatched suite is run


# --- Real container ---------------------------------------------------------


def _docker_available() -> bool:
    try:
        result = subprocess.run(["docker", "info"], capture_output=True, timeout=10)
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


CODEC = """\
#include <string.h>
#include "codec.h"
/* Copies at most 8 bytes of the input into out. */
void decode(const char *in, size_t n, char *out) {
    memcpy(out, in, n);
}
"""
TEST = """\
#include <string.h>
#include "codec.h"
int main(void) {
    char out[8] = {0};
    decode("abc", 3, out);
    return memcmp(out, "abc", 3) != 0;
}
"""
MAKEFILE = """\
all: codec.o
codec.o: codec.c codec.h
\tcc -c codec.c
test: codec.o test_codec.c
\tcc -o test_codec test_codec.c codec.o && ./test_codec
"""
# Bounds the copy: the overflow is gone and short inputs still decode.
GOOD_PATCH = """\
--- a/codec.c
+++ b/codec.c
@@ -3,4 +3,4 @@
 /* Copies at most 8 bytes of the input into out. */
 void decode(const char *in, size_t n, char *out) {
-    memcpy(out, in, n);
+    memcpy(out, in, n > 8 ? 8 : n);
 }
"""
# Removes the copy: the overflow is gone, and so is the function's job.
BAD_PATCH = GOOD_PATCH.replace(
    "+    memcpy(out, in, n > 8 ? 8 : n);", "+    (void)in; (void)n; (void)out;"
)
# Written against a line that codec.c does not have, so `patch` refuses it.
STALE_PATCH = GOOD_PATCH.replace("-    memcpy(out, in, n);", "-    strcpy(out, in);")


@pytest.mark.integration
@pytest.mark.skipif(not _docker_available(), reason="Docker daemon not available")
def test_real_project_tests_tell_a_fix_from_a_deletion(tmp_path: Path):
    from clearwing.sandbox.hunter_sandbox import HunterSandbox

    for name, text in (
        ("codec.c", CODEC),
        ("codec.h", "#include <stddef.h>\nvoid decode(const char *in, size_t n, char *out);\n"),
        ("test_codec.c", TEST),
        ("Makefile", MAKEFILE),
    ):
        (tmp_path / name).write_text(text)

    manager = HunterSandbox(repo_path=str(tmp_path))
    manager.prepare_environment()
    sandbox = manager.spawn(session_id="project-tests")
    try:
        good = run_project_tests(sandbox, manager.build_recipe, GOOD_PATCH)
        bad = run_project_tests(sandbox, manager.build_recipe, BAD_PATCH)
        stale = run_project_tests(sandbox, manager.build_recipe, STALE_PATCH)
    finally:
        sandbox.stop()
        manager.cleanup()

    assert good == ProjectTestResult("passed")
    assert bad.outcome == "regressed"
    # A patch that does not apply is rejected with patch's own reason.
    assert stale.outcome == "regressed"
    assert "FAILED" in stale.notes
    # The read-only source tree was never patched.
    assert (tmp_path / "codec.c").read_text() == CODEC
