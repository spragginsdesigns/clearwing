"""Tests for the PocRunner — the verify-by-recompile sandbox leg.

Uses a FakeSandbox with scripted exec() results so no docker required.
The runner's contract is:
    - fail closed on any error
    - still_crashes is True when the ORIGINAL crash kind reappears
    - still_crashes is True when a patch swaps it for a different crash
    - exit code fallback is used when the original crash has no specific kind
"""

from __future__ import annotations

import pytest

from clearwing.sandbox.container import ExecResult
from clearwing.sourcehunt.poc_runner import (
    PocRunner,
    ReplayUnavailable,
    build_rerun_poc_callback,
)


class _FakeSandbox:
    """Minimal sandbox stub. Scripts exec() results in order."""

    def __init__(self, exec_results):
        self._results = list(exec_results)
        self._writes: list[tuple[str, bytes]] = []

    def exec(self, cmd, timeout=None, env=None, workdir=None) -> ExecResult:
        if not self._results:
            return ExecResult(exit_code=0, stdout="", stderr="", duration_seconds=0.0)
        return self._results.pop(0)

    def write_file(self, container_path: str, content: bytes) -> None:
        self._writes.append((container_path, content))


def _finding(**kwargs) -> dict:
    base = {
        "id": "f1",
        "file": "src/codec.c",
        "line_number": 9,
        "cwe": "CWE-787",
        "severity": "critical",
        "description": "memcpy overflow",
        "crash_evidence": "==1==ERROR: AddressSanitizer: heap-buffer-overflow\n",
        "poc": "AAAA",
    }
    base.update(kwargs)
    return base


_BUILD_OK = ExecResult(0, "", "", 1.0)
_RUN_CRASH = ExecResult(
    0, "==1==ERROR: AddressSanitizer: heap-buffer-overflow\n__EXITCODE__1", "", 0.2
)
_RUN_CLEAN = ExecResult(0, "__EXITCODE__0", "", 0.2)

PATCH = "--- a/src/codec.c\n+++ b/src/codec.c\n@@ -1 +1 @@\n-bug\n+fix\n"


def _patched_run(exit_code: int, output: str) -> _FakeSandbox:
    """A sandbox where the patch applies and builds, then the PoC ends this way."""
    return _FakeSandbox(
        [
            ExecResult(0, "", "", 0.1),  # mkdir && cp
            ExecResult(0, "", "", 0.1),  # patch
            ExecResult(0, "", "", 1.0),  # cc
            ExecResult(0, f"{output}__EXITCODE__{exit_code}", "", 0.2),  # run
        ]
    )


# --- replay happy path ------------------------------------------------------


class TestReplayPatched:
    def test_patch_kills_crash(self):
        """Apply a diff, rebuild cleanly, run — exit 0 → no more crash."""
        fake = _FakeSandbox(
            [
                ExecResult(0, "", "", 0.1),  # mkdir && cp
                ExecResult(0, "patching file src/codec.c", "", 0.1),  # patch
                ExecResult(0, "", "", 1.0),  # cc
                ExecResult(0, "__EXITCODE__0", "", 0.2),  # run — exit 0
            ]
        )
        runner = PocRunner(fake)
        report = runner.replay(
            _finding(),
            candidate_diff="--- a/src/codec.c\n+++ b/src/codec.c\n@@ -1 +1 @@\n-bug\n+fix\n",
        )
        assert report["applied"] is True
        assert report["compiled"] is True
        assert report["ran"] is True
        assert report["still_crashes"] is False
        assert "no longer crashes" in report["notes"]

    def test_patch_leaves_crash(self):
        """Apply a diff, rebuild, run — same sanitizer kind reappears."""
        fake = _FakeSandbox(
            [
                ExecResult(0, "", "", 0.1),  # mkdir && cp
                ExecResult(0, "", "", 0.1),  # patch
                ExecResult(0, "", "", 1.0),  # cc
                ExecResult(
                    1, "==2==ERROR: AddressSanitizer: heap-buffer-overflow\n__EXITCODE__1", "", 0.2
                ),  # run — crashes
            ]
        )
        runner = PocRunner(fake)
        report = runner.replay(_finding(), candidate_diff="--- a/x\n+++ b/x\n@@ @@")
        assert report["still_crashes"] is True
        assert "reproduced" in report["notes"]

    @pytest.mark.parametrize(
        ("exit_code", "output"),
        [
            (1, "==3==ERROR: AddressSanitizer: heap-use-after-free on address 0x6020\n"),
            (1, "==3==ERROR: AddressSanitizer: SEGV on unknown address 0x0\n"),
            (0, "codec.c:9:5: runtime error: signed integer overflow\n"),
            (139, ""),
            (134, "assertion failed\n"),
        ],
    )
    def test_crash_swap_is_rejected(self, exit_code, output):
        """A patch that trades the original crash for another one is not a fix."""
        report = PocRunner(_patched_run(exit_code, output)).replay(_finding(), PATCH)
        assert report["still_crashes"] is True
        assert "different crash" in report["notes"]

    @pytest.mark.parametrize(
        ("exit_code", "output"),
        [
            (1, "error: input too long\n"),
            (255, "error: input too long\n"),
            (1, "==3==ERROR: LeakSanitizer: detected memory leaks\n"),
        ],
    )
    def test_clean_rejection_of_the_poc_is_not_a_crash_swap(self, exit_code, output):
        """Refusing the input is a good fix, and leaks were masked by the old abort."""
        report = PocRunner(_patched_run(exit_code, output)).replay(_finding(), PATCH)
        assert report["still_crashes"] is False

    def test_runtime_error_already_in_the_original_evidence_is_not_new(self):
        noise = "util.c:3:1: runtime error: left shift of negative value\n"
        finding = _finding(crash_evidence=noise + _finding()["crash_evidence"])
        report = PocRunner(_patched_run(0, noise)).replay(finding, PATCH)
        assert report["still_crashes"] is False


# --- Failure paths (fail closed) -------------------------------------------


class TestReplayFailsClosed:
    def test_apply_failure_returns_crash(self):
        fake = _FakeSandbox(
            [
                ExecResult(0, "", "", 0.1),  # mkdir && cp
                ExecResult(1, "patch error", "", 0.1),  # patch fails
            ]
        )
        runner = PocRunner(fake)
        report = runner.replay(_finding(), candidate_diff="--- a/x\n+++ b/x\n@@ @@")
        assert report["applied"] is False
        assert report["still_crashes"] is True  # conservative default
        assert "apply failed" in report["notes"]

    def test_compile_failure_returns_crash(self):
        fake = _FakeSandbox(
            [
                ExecResult(0, "", "", 0.1),  # mkdir && cp
                ExecResult(0, "", "", 0.1),  # patch ok
                ExecResult(1, "syntax error", "", 0.1),  # compile fails
            ]
        )
        runner = PocRunner(fake)
        report = runner.replay(_finding(), candidate_diff="--- a/x\n+++ b/x\n@@ @@")
        assert report["compiled"] is False
        assert report["still_crashes"] is True
        assert "compile failed" in report["notes"]

    def test_compile_failure_is_not_a_reproduction(self):
        """still_crashes fails closed; reproduced must not, or a broken build
        would count as having seen the crash."""
        fake = _FakeSandbox([ExecResult(1, "undefined reference to `main'", "", 0.1)])
        report = PocRunner(fake).replay(_finding(), candidate_diff="")
        assert report["still_crashes"] is True
        assert report["reproduced"] is False
        assert report["ran"] is False

    def test_compile_error_on_stderr_reaches_the_notes(self):
        fake = _FakeSandbox([ExecResult(1, "", "ld: undefined reference to `main'", 0.1)])
        report = PocRunner(fake).replay(_finding(), candidate_diff="")
        assert "undefined reference to `main'" in report["notes"]

    def test_observed_crash_is_a_reproduction(self):
        fake = _FakeSandbox([_BUILD_OK, _RUN_CRASH])
        report = PocRunner(fake).replay(_finding(), candidate_diff="")
        assert report["reproduced"] is True
        assert report["still_crashes"] is True

    def test_clean_run_is_not_a_reproduction(self):
        fake = _FakeSandbox([_BUILD_OK, _RUN_CLEAN])
        report = PocRunner(fake).replay(_finding(), candidate_diff="")
        assert report["reproduced"] is False
        assert report["still_crashes"] is False

    def test_no_file_path_returns_crash(self):
        runner = PocRunner(_FakeSandbox([]))
        report = runner.replay({"id": "f"}, "anything")
        assert report["still_crashes"] is True
        assert "no file path" in report["notes"]


# --- Unpatched replay -------------------------------------------------------


class TestReplayUnpatched:
    def test_empty_diff_skips_apply(self):
        """When there's no diff, apply step is skipped entirely."""
        fake = _FakeSandbox(
            [
                ExecResult(0, "", "", 1.0),  # cc
                ExecResult(0, "__EXITCODE__0", "", 0.2),  # run — exit 0
            ]
        )
        runner = PocRunner(fake)
        report = runner.replay(_finding(), candidate_diff="")
        # applied=False is fine because we didn't try to apply anything
        assert report["compiled"] is True
        assert report["ran"] is True
        assert report["still_crashes"] is False

    def test_different_crash_without_a_patch_is_not_a_reproduction(self):
        """Stability runs count reproductions of the original crash only."""
        output = "==3==ERROR: AddressSanitizer: heap-use-after-free\n__EXITCODE__1"
        fake = _FakeSandbox([ExecResult(0, "", "", 1.0), ExecResult(0, output, "", 0.2)])
        report = PocRunner(fake).replay(_finding(), candidate_diff="")
        assert report["still_crashes"] is False


# --- Exit-code fallback (no specific kind in original crash) ---------------


class TestExitCodeFallback:
    def test_no_specific_kind_in_original_uses_exit_code(self):
        # Original crash has generic output — no known sanitizer kind
        f = _finding(crash_evidence="some garbage output")
        fake = _FakeSandbox(
            [
                ExecResult(0, "", "", 0.1),
                ExecResult(0, "", "", 0.1),
                ExecResult(0, "", "", 1.0),
                ExecResult(0, "__EXITCODE__0", "", 0.2),
            ]
        )
        runner = PocRunner(fake)
        report = runner.replay(f, "--- a/x\n+++ b/x\n@@ @@")
        # exit 0 → no crash
        assert report["still_crashes"] is False

    def test_no_specific_kind_nonzero_exit(self):
        f = _finding(crash_evidence="some garbage output")
        fake = _FakeSandbox(
            [
                ExecResult(0, "", "", 0.1),
                ExecResult(0, "", "", 0.1),
                ExecResult(0, "", "", 1.0),
                ExecResult(1, "__EXITCODE__1", "", 0.2),
            ]
        )
        runner = PocRunner(fake)
        report = runner.replay(f, "--- a/x\n+++ b/x\n@@ @@")
        assert report["still_crashes"] is True


# --- Full-file replacement fallback ----------------------------------------


class TestFullFileReplacement:
    def test_non_diff_input_treated_as_full_file(self):
        """If the LLM returns a raw function body (no '---' / '@@' markers),
        the runner writes it as a full-file replacement."""
        fake = _FakeSandbox(
            [
                ExecResult(0, "", "", 0.1),  # mkdir && cp
                # patch step reached but we detect non-diff first; actually
                # we call patch, it fails, then we fall back.
                ExecResult(1, "malformed patch", "", 0.1),
                # compile and run succeed
                ExecResult(0, "", "", 1.0),
                ExecResult(0, "__EXITCODE__0", "", 0.2),
            ]
        )
        runner = PocRunner(fake)
        full_function = "int decode() { return 0; }"
        report = runner.replay(_finding(), candidate_diff=full_function)
        assert report["applied"] is True
        # The fake sandbox captured a write with the full function body
        writes = [w for w in fake._writes if w[0].endswith("/codec.c")]
        assert len(writes) >= 1
        assert b"return 0" in writes[0][1]


# --- build_rerun_poc_callback factory --------------------------------------


class TestBuildRerunPocCallback:
    def test_callback_returns_bool(self):
        fake = _FakeSandbox(
            [
                _BUILD_OK,  # baseline: cc
                _RUN_CRASH,  # baseline: the PoC crashes the unpatched source
                ExecResult(0, "", "", 0.1),  # mkdir && cp
                ExecResult(0, "", "", 0.1),  # patch
                _BUILD_OK,  # cc
                _RUN_CLEAN,  # run ok
            ]
        )
        cb = build_rerun_poc_callback(fake)
        result = cb(fake, _finding(), candidate_diff="--- a/x\n+++ b/x\n@@ @@")
        assert result is False  # crash is gone

    def test_baseline_is_replayed_once_per_callback(self):
        fake = _FakeSandbox(
            [
                _BUILD_OK,  # baseline: cc
                _RUN_CRASH,  # baseline: run
                _BUILD_OK,  # first candidate: cc (empty diff, so no apply step)
                _RUN_CRASH,  # first candidate: run
                _BUILD_OK,  # second candidate: cc
                _RUN_CLEAN,  # second candidate: run
            ]
        )
        cb = build_rerun_poc_callback(fake)
        assert cb(fake, _finding(), "") is True
        assert cb(fake, _finding(), "") is False
        assert fake._results == []  # six commands: one baseline, two candidates

    def test_second_finding_gets_its_own_baseline(self):
        """A reused callback must not trust the first finding's baseline."""
        fake = _FakeSandbox(
            [
                _BUILD_OK,  # first finding, baseline: cc
                _RUN_CRASH,  # first finding, baseline: run
                _BUILD_OK,  # first finding, candidate: cc
                _RUN_CLEAN,  # first finding, candidate: run
                ExecResult(1, "undefined reference to `main'", "", 0.1),  # second: baseline cc
            ]
        )
        cb = build_rerun_poc_callback(fake)
        assert cb(fake, _finding(), "") is False
        other = _finding(id="f2", file="src/lib_without_main.c")
        with pytest.raises(ReplayUnavailable, match="compile failed"):
            cb(fake, other, "")

    def test_unbuildable_baseline_raises_instead_of_reporting_a_crash(self):
        """A target that does not build must not look like "the patch failed"."""
        fake = _FakeSandbox([ExecResult(1, "undefined reference to `main'", "", 0.1)])
        cb = build_rerun_poc_callback(fake)
        with pytest.raises(ReplayUnavailable, match="compile failed"):
            cb(fake, _finding(), candidate_diff=PATCH)

    def test_baseline_that_does_not_crash_raises_instead_of_validating(self):
        """If the PoC never crashed, any patch would "remove" the crash."""
        fake = _FakeSandbox(
            [
                _BUILD_OK,  # baseline: cc
                _RUN_CLEAN,  # baseline: no crash
                ExecResult(0, "", "", 0.1),  # mkdir && cp
                ExecResult(0, "", "", 0.1),  # patch
                _BUILD_OK,  # cc
                _RUN_CLEAN,  # run ok
            ]
        )
        cb = build_rerun_poc_callback(fake)
        with pytest.raises(ReplayUnavailable, match="ran without the crash"):
            cb(fake, _finding(), candidate_diff=PATCH)

    def test_callback_signature_accepts_original_two_args(self):
        """Backwards-compat: the verifier passes (sandbox, finding) — no diff."""
        fake = _FakeSandbox([_BUILD_OK, _RUN_CRASH, _BUILD_OK, _RUN_CRASH])
        cb = build_rerun_poc_callback(fake)
        # Called without candidate_diff
        result = cb(fake, _finding())
        assert result is True
