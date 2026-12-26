"""Run the project's own tests before and after a candidate patch.

A patch that stops the PoC from crashing can still be wrong: deleting the
vulnerable code path, or returning early for every input, also "fixes" the
crash. The project's test suite is the cheapest independent check that the
patch kept the behaviour the maintainers care about.

The tests are run twice in a writable copy of the source tree, once without
the patch and once with it. Only a suite that passes without the patch can
say anything about the patch, so the three outcomes are:

    "passed"       the suite passed before and after the patch
    "regressed"    the suite passed before the patch and fails with it
    "not_checked"  there is no test command, or the suite does not pass (or
                   does not finish) even without the patch
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass

from clearwing.sandbox.backend import SandboxInstance
from clearwing.sandbox.builders import BuildRecipe
from clearwing.sandbox.container import ExecResult

from .paths import safe_repo_relative_path

# Build plus test of a real project; the single-file PoC rebuild uses 120s.
PROJECT_TEST_TIMEOUT_SECONDS = 900

_TREE = "/scratch/project_tests"
_DIFF = "/scratch/project_tests.diff"
_LOG = "/scratch/project_tests.log"

# Recipes end their test command with this so a failing suite does not stop a
# hunt. Here the exit status is the whole point.
_IGNORE_FAILURE_SUFFIX = "|| true"


@dataclass
class ProjectTestResult:
    """What the project's tests say about one candidate patch."""

    outcome: str  # "passed" | "regressed" | "not_checked"
    notes: str = ""


def project_test_command(recipe: BuildRecipe) -> str:
    """Return the shell command that builds the project and runs its tests.

    Empty when the build system has no test command.
    """
    test_cmd = recipe.test_cmd.strip()
    if test_cmd.endswith(_IGNORE_FAILURE_SUFFIX):
        test_cmd = test_cmd[: -len(_IGNORE_FAILURE_SUFFIX)].strip()
    if not test_cmd:
        return ""
    if recipe.build_cmd.strip():
        return f"( {recipe.build_cmd.strip()} ) && ( {test_cmd} )"
    return test_cmd


def run_project_tests(
    sandbox: SandboxInstance,
    recipe: BuildRecipe,
    diff: str,
    file_rel: str = "",
    timeout: int = PROJECT_TEST_TIMEOUT_SECONDS,
) -> ProjectTestResult:
    """Run the project's tests without and with `diff` applied.

    `file_rel` is the finding's file. It is only needed when `diff` is a whole
    replacement file rather than a unified diff, to know which file to replace.
    """
    command = project_test_command(recipe)
    if not command:
        return ProjectTestResult("not_checked", f"no test command for a {recipe.system} project")

    # Checked first: a patch that cannot be applied is not worth a full run of
    # the unpatched suite.
    apply_step = _apply_step(diff, file_rel)
    if apply_step is None:
        return ProjectTestResult("not_checked", "the patch names no file inside the repository")

    before = _run_suite(sandbox, command, timeout, apply_step="")
    if before.timed_out:
        return ProjectTestResult(
            "not_checked", f"the tests did not finish in {timeout}s without the patch"
        )
    if before.exit_code != 0:
        return ProjectTestResult(
            "not_checked",
            f"the tests do not pass without the patch: {_tail(before.stdout)}",
        )

    sandbox.write_file(_DIFF, diff.encode("utf-8"))
    after = _run_suite(sandbox, command, timeout, apply_step=apply_step)
    if after.timed_out:
        return ProjectTestResult("regressed", f"the tests did not finish in {timeout}s")
    if after.exit_code != 0:
        return ProjectTestResult("regressed", _tail(after.stdout))
    return ProjectTestResult("passed")


def _run_suite(sandbox: SandboxInstance, command: str, timeout: int, apply_step: str) -> ExecResult:
    """Copy the source tree, optionally patch it, then build and test it.

    /workspace is mounted read-only, and a build writes into its tree, so the
    work happens in a fresh copy under /scratch each time.

    stderr is sent to stdout so that when the copy or the patch fails, the
    reason is in the output the caller reports.
    """
    script = (
        "exec 2>&1; "
        f"rm -rf {_TREE} && cp -a /workspace/. {_TREE} && cd {_TREE} || exit 1; "
        f"{apply_step}"
        f"( {command}\n) > {_LOG} 2>&1; rc=$?; tail -c 1500 {_LOG}; exit $rc"
    )
    return sandbox.exec(["sh", "-c", script], timeout=timeout)


def _apply_step(diff: str, file_rel: str) -> str | None:
    """Shell that applies `diff` inside the copied tree, or None if it cannot."""
    if "---" in diff or "+++" in diff or "@@" in diff:
        return f"patch -p1 --forward < {_DIFF} || exit 1; "
    # The patcher may return the whole fixed file instead of a diff.
    target = safe_repo_relative_path(file_rel)
    if target is None:
        return None
    return f"cp -- {_DIFF} {shlex.quote(target)} || exit 1; "


def _tail(output: str, limit: int = 400) -> str:
    return output.strip()[-limit:]
