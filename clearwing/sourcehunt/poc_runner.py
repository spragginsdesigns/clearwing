"""PoC replay — the sandbox leg of the verify-by-recompile gate.

Given a finding, a candidate diff, and a running SandboxInstance, this
module applies the diff, rebuilds the target, re-runs the PoC input, and
returns True/False for "crash still happens."

A finding that carries a saved reproducer (see reproducer.py) is replayed from
it: its harness is rebuilt against the target file and run on the saved input.
Other findings are built from their file alone and fed the PoC text on stdin.

This is the load-bearing primitive for:
    - Verifier.run_patch_oracle (v0.3 truth test)
    - AutoPatcher.attempt        (v0.3 mandatory verify-by-recompile gate)

Design constraints:
    - NEVER modify the host repo. The diff is applied inside /scratch, and
      the sandbox is already configured with a read-only /workspace mount.
    - Fail closed: any error during apply/build/run counts as "crash still
      happens" (conservative — don't falsely validate a broken patch).
    - Bounded: every step has a timeout.
    - "still_crashes" is the fail-closed answer for the patch gate. It is not
      evidence of a crash: a target that never built also reports it. Callers
      that need to know the crash was observed read "reproduced" instead.
"""

from __future__ import annotations

import logging
import os
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from clearwing.sandbox.backend import SandboxInstance

from .fuzz_build import fuzz_compile_command, fuzz_object_flags, harness_suffix
from .paths import safe_repo_relative_path
from .project_link import link_with_project
from .reproducer import crash_input_of, reproducer_for
from .state import Finding

logger = logging.getLogger(__name__)

# LeakSanitizer is left out on purpose: leaks are only reported when the program
# runs to its end, so a good fix can reveal leaks the original crash was hiding.
_SANITIZER_CRASH = re.compile(r"ERROR: (?:Address|UndefinedBehavior|Memory)Sanitizer")


class ReplayUnavailable(RuntimeError):
    """The PoC could not be replayed, so a patch cannot be judged against it."""


# --- Config -----------------------------------------------------------------


@dataclass
class PocRunnerConfig:
    """Timeouts and sanitizer choices for patch replay."""

    apply_timeout_seconds: int = 30
    compile_timeout_seconds: int = 120
    run_timeout_seconds: int = 30
    sanitizers: tuple[str, ...] = ("address", "undefined")
    extra_cflags: str = "-g -O0 -fno-omit-frame-pointer"


# --- PoC runner -------------------------------------------------------------


class PocRunner:
    """Apply a patch, rebuild, and replay a PoC input inside a sandbox.

    Usage:
        runner = PocRunner(sandbox, repo_path_in_sandbox="/workspace")
        still_crashes = runner.replay(finding, candidate_diff)

    Each call is independent — the sandbox is left in an indeterminate state
    after replay, so the caller should spawn a fresh container per finding
    if multiple patches need validating. HunterSandbox.spawn() returns fresh
    containers cheaply.
    """

    def __init__(
        self,
        sandbox: SandboxInstance,
        repo_path_in_sandbox: str = "/workspace",
        config: PocRunnerConfig | None = None,
    ):
        self.sandbox = sandbox
        self.repo_root = repo_path_in_sandbox
        self.config = config or PocRunnerConfig()

    # --- Public API ---------------------------------------------------------

    def replay(
        self,
        finding: Finding,
        candidate_diff: str = "",
    ) -> dict:
        """Apply the candidate diff, rebuild, run the PoC, return a report.

        Returns a dict with keys:
            applied (bool): diff apply succeeded
            compiled (bool): rebuild succeeded
            ran (bool): the PoC replay actually executed
            still_crashes (bool): the original crash still reproduced, or
                the patch replaced it with a different crash. Also True when
                any step failed (fail closed), so it never proves a crash.
            reproduced (bool): the PoC ran and the original crash was seen.
                False when the build failed or the PoC never executed.
            replayed_from (str): "reproducer" when the finding's saved
                harness and input were rebuilt and run, "poc" when the
                finding's file was built alone and fed the PoC text.
            exit_code (int): of the final PoC run
            stderr (str): captured stderr (capped)
            notes (str): short explanation of what happened
        """
        report = {
            "applied": False,
            "compiled": False,
            "ran": False,
            "still_crashes": True,  # conservative default
            "reproduced": False,
            "replayed_from": "poc",
            "exit_code": -1,
            "stderr": "",
            "notes": "",
        }

        file_rel = safe_repo_relative_path(finding.get("file", ""))
        if file_rel is None:
            report["notes"] = "no file path in finding (unsafe or missing)"
            return report

        # 1. If there's no diff, just replay the PoC against the unmodified
        #    source — useful for confirming the finding is currently reachable.
        if candidate_diff.strip():
            applied, apply_note = self._apply_diff(file_rel, candidate_diff)
            report["applied"] = applied
            if not applied:
                report["notes"] = f"apply failed: {apply_note}"
                return report

        # 2. Rebuild. A saved reproducer is the crash that was really seen, so
        #    it wins over building the file alone and piping the PoC text in.
        reproducer = reproducer_for(finding)
        patched = bool(candidate_diff.strip())
        if reproducer is not None:
            report["replayed_from"] = "reproducer"
            compiled, binary_path, compile_err = self._build_reproducer(
                reproducer, file_rel, patched
            )
        else:
            compiled, binary_path, compile_err = self._recompile(file_rel, patched)
        report["compiled"] = compiled
        if not compiled:
            report["notes"] = f"compile failed: {compile_err[:400]}"
            return report

        # 3. Run the saved input, or the PoC text, against the rebuilt binary
        if reproducer is not None:
            ran, exit_code, stderr = self._run_reproducer(binary_path, reproducer)
        else:
            ran, exit_code, stderr = self._run_poc(binary_path, finding)
        report["ran"] = ran
        report["exit_code"] = exit_code
        report["stderr"] = stderr[:4000]
        if not ran:
            report["notes"] = "PoC replay did not execute"
            return report

        if self._still_crashed(finding, exit_code, stderr):
            report["reproduced"] = True
            report["notes"] = "crash reproduced after patch"
        elif candidate_diff.strip() and self._new_crash(finding, exit_code, stderr):
            report["notes"] = "patch replaced the original crash with a different crash"
        else:
            report["still_crashes"] = False
            report["notes"] = "PoC no longer crashes after patch"
        return report

    # --- Step 1: diff apply -------------------------------------------------

    def _apply_diff(self, file_rel: str, diff: str) -> tuple[bool, str]:
        """Apply a diff to the target file in a writable copy in /scratch.

        We can't modify /workspace (it's read-only). Instead we copy the
        target file into /scratch/patched/<file_rel>, `patch -p0` the diff,
        and then return the scratch path as the new source location.

        Returns (success, error_message).
        """
        # Write the diff to a scratch file
        diff_bytes = diff.encode("utf-8")
        try:
            self.sandbox.write_file("/scratch/candidate.diff", diff_bytes)
        except Exception as e:
            return False, f"could not write diff: {e}"

        # Copy the workspace file tree under /scratch/patched/ (file-level)
        scratch_dir = f"/scratch/patched/{os.path.dirname(file_rel)}"
        src = f"{self.repo_root}/{file_rel}"
        dst = f"/scratch/patched/{file_rel}"
        mkdir_cmd = [
            "sh",
            "-c",
            f"mkdir -p {shlex.quote(scratch_dir)} && cp -- {shlex.quote(src)} {shlex.quote(dst)}",
        ]
        result = self.sandbox.exec(mkdir_cmd, timeout=self.config.apply_timeout_seconds)
        if result.exit_code != 0:
            return False, f"could not copy source to scratch: {result.stderr}"

        # Try `patch` first — standard unified-diff apply
        patch_cmd = [
            "sh",
            "-c",
            "cd /scratch/patched && patch -p1 --forward < /scratch/candidate.diff 2>&1",
        ]
        result = self.sandbox.exec(patch_cmd, timeout=self.config.apply_timeout_seconds)
        if result.exit_code == 0:
            return True, ""

        # Fall back to overwriting the file with the full diff contents if the
        # LLM returned a full-function replacement instead of a diff
        if "---" not in diff and "+++" not in diff and "@@" not in diff:
            # Doesn't look like a unified diff — treat as full file replacement
            try:
                self.sandbox.write_file(dst, diff_bytes)
                return True, "applied as full-file replacement"
            except Exception as e:
                return False, f"full-file replacement failed: {e}"

        return False, f"patch -p1 failed: {result.stdout[:400]}"

    # --- Step 2: recompile --------------------------------------------------

    def _recompile(
        self,
        file_rel: str,
        patched: bool,
    ) -> tuple[bool, str, str]:
        """Rebuild the target file with sanitizers.

        Returns (success, binary_path, stderr_on_failure).
        """
        san_flags = ",".join(self.config.sanitizers)
        source_path = f"/scratch/patched/{file_rel}" if patched else f"{self.repo_root}/{file_rel}"
        binary_path = f"/scratch/poc_{os.path.basename(file_rel)}.bin"
        # Build with ASan/UBSan, -g for stack traces, -O0 for accurate line
        # numbers. Include -I /workspace to pick up headers.
        compile_cmd = [
            "cc",
            f"-fsanitize={san_flags}",
            *shlex.split(self.config.extra_cflags),
            "-I",
            self.repo_root,
            "-I",
            f"{self.repo_root}/include",
            "-o",
            binary_path,
            source_path,
        ]
        # The file alone first; the rest of the project only if the link asks.
        result = link_with_project(
            self.sandbox,
            compile_cmd,
            target_file=file_rel,
            c_compiler="cc",
            object_flags=[f"-fsanitize={san_flags}", *shlex.split(self.config.extra_cflags)],
            timeout=self.config.compile_timeout_seconds,
        )
        if result.exit_code != 0:
            # The compiler writes its errors to stderr.
            return False, "", (result.stdout + result.stderr).strip()
        return True, binary_path, ""

    def _build_reproducer(
        self,
        reproducer: dict,
        file_rel: str,
        patched: bool,
    ) -> tuple[bool, str, str]:
        """Build the saved harness against the target file, patched or not.

        Returns (success, binary_path, compiler_output_on_failure).
        """
        harness_path = f"/scratch/repro_harness{harness_suffix(file_rel)}"
        binary_path = "/scratch/repro.bin"
        try:
            self.sandbox.write_file(harness_path, reproducer["harness_source"].encode("utf-8"))
        except Exception as e:
            return False, "", f"could not write the harness: {e}"

        original = f"{self.repo_root}/{file_rel}"
        target = f"/scratch/patched/{file_rel}" if patched else original
        command = fuzz_compile_command(
            harness_path,
            [target],
            binary_path,
            # The patched copy sits alone in /scratch; headers next to the
            # original file are still found there.
            extra_include_dirs=[os.path.dirname(original)],
        )
        result = link_with_project(
            self.sandbox,
            command,
            target_file=file_rel,
            c_compiler="clang",
            object_flags=fuzz_object_flags(),
            timeout=self.config.compile_timeout_seconds,
        )
        if result.exit_code != 0:
            return False, "", (result.stdout + result.stderr).strip()
        return True, binary_path, ""

    # --- Step 3: run the PoC ------------------------------------------------

    def _run_reproducer(self, binary_path: str, reproducer: dict) -> tuple[bool, int, str]:
        """Run the harness binary once on the saved input.

        A libFuzzer binary given a file runs that one input and exits.
        Returns (ran_ok, exit_code, output).
        """
        input_path = "/scratch/repro_input"
        try:
            self.sandbox.write_file(input_path, crash_input_of(reproducer))
        except Exception as e:
            return False, -1, f"could not write the input: {e}"
        return self._run_and_read_exit_code(f"{shlex.quote(binary_path)} {input_path}")

    def _run_poc(
        self,
        binary_path: str,
        finding: Finding,
    ) -> tuple[bool, int, str]:
        """Run the binary with the PoC input as stdin.

        Returns (ran_ok, exit_code, stderr_output).
        """
        poc = finding.get("poc") or ""
        stdin_block = poc if poc else ""

        command = shlex.quote(binary_path)
        if stdin_block:
            # Pipe the PoC in, quoted to survive shell escaping
            command = f"printf %s {shlex.quote(stdin_block)} | {command}"
        return self._run_and_read_exit_code(command)

    def _run_and_read_exit_code(self, command: str) -> tuple[bool, int, str]:
        """Run a shell command; return (True, its exit code, its output)."""
        cmd = ["sh", "-c", f"{command} 2>&1; echo __EXITCODE__$?"]
        result = self.sandbox.exec(cmd, timeout=self.config.run_timeout_seconds)
        # Extract the tail exit code from the wrapped output
        output = result.stdout
        rc = result.exit_code
        m = re.search(r"__EXITCODE__(\d+)\s*$", output)
        if m:
            try:
                rc = int(m.group(1))
                output = output[: m.start()].rstrip()
            except ValueError:
                pass
        return True, rc, output

    # --- Step 4: decide --------------------------------------------------

    def _still_crashed(
        self,
        finding: Finding,
        exit_code: int,
        stderr: str,
    ) -> bool:
        """True if the PoC run still exhibits the original crash.

        Heuristic:
        - If the original crash evidence contained a specific sanitizer
          error kind (heap-buffer-overflow, use-after-free, etc.), the new
          run still crashes iff the same error kind appears.
        - Otherwise, any non-zero exit is treated as "still crashed."
        """
        original = (finding.get("crash_evidence") or "").lower()
        # Common sanitizer error kinds to compare
        kinds = [
            "heap-buffer-overflow",
            "stack-buffer-overflow",
            "use-after-free",
            "global-buffer-overflow",
            "stack-overflow",
            "double-free",
            "invalid-free",
            "alloc-dealloc-mismatch",
            "signed-integer-overflow",
            "runtime error",
            "null deref",
        ]
        original_kind = None
        for k in kinds:
            if k in original:
                original_kind = k
                break

        new_text = stderr.lower()
        if original_kind:
            # Same kind → still crashes. Different kind → the original crash
            # is gone; replay() checks separately for a crash swap.
            return original_kind in new_text

        # No specific kind in the original — fall back to exit code
        return exit_code != 0

    def _new_crash(self, finding: Finding, exit_code: int, stderr: str) -> bool:
        """True if a patched run crashed in a way the original evidence lacks.

        A plain non-zero exit is not a crash: rejecting the PoC input with an
        error is what a good fix often does.
        """
        # The shell reports death by signal N as 128+N; Linux has 64 signals.
        if 128 < exit_code <= 192 or _SANITIZER_CRASH.search(stderr):
            return True
        # UBSan prints "runtime error" and carries on, so the exit code can be 0.
        original = (finding.get("crash_evidence") or "").lower()
        return "runtime error:" in stderr.lower() and "runtime error" not in original


# --- Baseline check ---------------------------------------------------------


def require_reproducing_baseline(runner: PocRunner, finding: Finding) -> None:
    """Raise ReplayUnavailable unless the PoC crashes the unpatched source."""
    baseline = runner.replay(finding, "")
    if baseline["reproduced"]:
        return
    # A run that finished without the crash has the note "no longer crashes
    # after patch", which would be wrong here: no patch was applied.
    reason = "it ran without the crash" if baseline["ran"] else baseline["notes"]
    raise ReplayUnavailable(f"the PoC did not reproduce on the unpatched source: {reason}")


# --- Convenience factory ----------------------------------------------------


def build_rerun_poc_callback(
    sandbox: SandboxInstance,
    repo_path_in_sandbox: str = "/workspace",
    config: PocRunnerConfig | None = None,
) -> Callable[[Any, Finding, str], bool]:
    """Return a callable `(sandbox, finding, diff) -> still_crashes: bool` suitable
    for passing to Verifier.run_patch_oracle / AutoPatcher.attempt.

    The closure captures the PocRunner — each call is a fresh replay.
    """
    # Before the first patch is judged, the PoC is replayed against the
    # unpatched source. If that does not show the crash, the callback raises
    # ReplayUnavailable: "the crash is gone" would be true of any patch, and
    # "the crash is still there" would only mean the target did not build.
    #
    # The sandbox argument is ignored because construction captured one;
    # candidate_diff is the exact proposed patch to replay.
    runner = PocRunner(sandbox, repo_path_in_sandbox, config)

    # One baseline replay per finding, not per callback: a callback that is
    # reused for a second finding must not trust the first finding's baseline.
    baselines_checked: set[tuple[str, str, str]] = set()

    def rerun(_sandbox: Any, finding: Finding, candidate_diff: str = "") -> bool:
        key = (
            str(finding.get("id") or ""),
            str(finding.get("file") or ""),
            str(finding.get("poc") or ""),
        )
        if key not in baselines_checked:
            require_reproducing_baseline(runner, finding)
            baselines_checked.add(key)
        report = runner.replay(finding, candidate_diff)
        return bool(report.get("still_crashes", True))

    return rerun
