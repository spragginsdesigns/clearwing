"""Tests for the saved, replayable reproducer.

Unit tests script a fake sandbox. The integration test at the bottom finds a
crash in a real library with the real fuzz tool, records the finding, and
replays it in fresh containers, with no model call.
"""

from __future__ import annotations

import base64
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from clearwing.agent.tools.hunt import HunterContext, build_analysis_tools
from clearwing.agent.tools.hunt.reporting import build_reporting_tools
from clearwing.findings.types import Finding
from clearwing.remediation.workflow import load_findings
from clearwing.sandbox.container import ExecResult
from clearwing.sourcehunt.poc_runner import (
    PocRunner,
    ReplayUnavailable,
    build_rerun_poc_callback,
)
from clearwing.sourcehunt.reporter import write_sourcehunt_report
from clearwing.sourcehunt.reproducer import (
    crash_input_of,
    make_reproducer,
    reproducer_for,
)

HARNESS = """\
#include <stddef.h>
#include <stdint.h>
int parse_record(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    parse_record(Data, Size);
    return 0;
}
"""
CRASH_INPUT = b"R\x00\xffAAAAAAAA"
ASAN = "==1==ERROR: AddressSanitizer: heap-buffer-overflow\n"


def _finding(**overrides) -> dict:
    finding = {
        "id": "f1",
        "file": "src/record.c",
        "crash_evidence": ASAN,
        "reproducer": make_reproducer(HARNESS, "src/record.c", CRASH_INPUT),
    }
    finding.update(overrides)
    return finding


class _FakeSandbox:
    """Returns scripted exec results in order; records commands and writes."""

    def __init__(self, results: list[ExecResult]):
        self._results = list(results)
        self.commands: list[list[str]] = []
        self.writes: dict[str, bytes] = {}

    def exec(self, cmd, timeout=None, env=None, workdir=None) -> ExecResult:
        self.commands.append(cmd)
        return self._results.pop(0) if self._results else ExecResult(0, "", "", 0.0)

    def write_file(self, path: str, content: bytes) -> None:
        self.writes[path] = content


_OK = ExecResult(0, "", "", 0.1)
_CRASH = ExecResult(0, f"{ASAN}__EXITCODE__1", "", 0.1)
_CLEAN = ExecResult(0, "Executed /scratch/repro_input in 1 ms\n__EXITCODE__0", "", 0.1)


class TestReproducerRecord:
    def test_input_survives_as_exact_bytes(self):
        reproducer = make_reproducer(HARNESS, "src/record.c", CRASH_INPUT)
        assert crash_input_of(reproducer) == CRASH_INPUT
        assert base64.b64decode(reproducer["input_b64"]) == CRASH_INPUT

    @pytest.mark.parametrize(
        ("harness", "target", "data"),
        [
            ("", "src/record.c", b"x"),
            (HARNESS, "../outside.c", b"x"),
            (HARNESS, "src/record.c", b""),
        ],
        ids=["no harness", "path outside the repo", "no input"],
    )
    def test_incomplete_reproducer_is_not_made(self, harness, target, data):
        assert make_reproducer(harness, target, data) is None

    def test_reproducer_for_another_file_is_ignored(self):
        assert reproducer_for(_finding(file="src/other.c")) is None

    def test_corrupt_input_is_ignored(self):
        finding = _finding()
        finding["reproducer"] = {**finding["reproducer"], "input_b64": "not base64!"}
        assert reproducer_for(finding) is None

    def test_reproducer_survives_findings_json(self, tmp_path: Path):
        """A report written to disk and loaded back still replays."""
        finding = Finding(
            id="f1",
            file="src/record.c",
            crash_evidence=ASAN,
            extra={"reproducer": make_reproducer(HARNESS, "src/record.c", CRASH_INPUT)},
        )
        paths = write_sourcehunt_report(
            str(tmp_path), "s1", "repo", [finding], [finding], {}, formats=["json"]
        )
        [reloaded] = load_findings(paths["json"])

        assert "reproducer" not in reloaded  # on disk it is under "extra"
        assert crash_input_of(reproducer_for(reloaded)) == CRASH_INPUT
        assert reproducer_for(reloaded) == reproducer_for(finding)

    def test_reproducer_altered_by_report_redaction_is_not_replayed(self, tmp_path: Path):
        """Redaction rewrites a secret-looking literal; that is another harness."""
        # Shaped like an AWS key id; built from pieces so no such literal is committed.
        key_shaped = "AKIA" + "IOSFODNN7" + "EXAMPLE"
        harness = HARNESS + f'static const char *key = "{key_shaped}";\n'
        finding = Finding(
            id="f1",
            file="src/record.c",
            crash_evidence=ASAN,
            extra={"reproducer": make_reproducer(harness, "src/record.c", CRASH_INPUT)},
        )
        assert reproducer_for(finding) is not None
        paths = write_sourcehunt_report(
            str(tmp_path), "s1", "repo", [finding], [], {}, formats=["json"]
        )
        [reloaded] = load_findings(paths["json"])

        assert reloaded["extra"]["reproducer"]["harness_source"] != harness
        assert reproducer_for(reloaded) is None

    def test_finding_without_one(self):
        assert reproducer_for({"file": "src/record.c", "poc": "AAAA"}) is None


class TestReplayFromReproducer:
    def test_builds_the_harness_with_the_target_and_runs_the_saved_input(self):
        sandbox = _FakeSandbox([_OK, _CRASH])
        report = PocRunner(sandbox).replay(_finding())

        assert report["replayed_from"] == "reproducer"
        assert report["reproduced"] is True
        build, run = sandbox.commands
        assert build[0] == "clang"
        assert "/scratch/repro_harness.c" in build
        assert "/workspace/src/record.c" in build
        assert sandbox.writes["/scratch/repro_harness.c"] == HARNESS.encode()
        assert sandbox.writes["/scratch/repro_input"] == CRASH_INPUT
        assert "/scratch/repro.bin /scratch/repro_input" in run[-1]

    def test_patched_replay_links_the_patched_copy(self):
        # mkdir+cp, patch, clang, run
        sandbox = _FakeSandbox([_OK, _OK, _OK, _CLEAN])
        diff = "--- a/src/record.c\n+++ b/src/record.c\n@@ -1 +1 @@\n-bug\n+fix\n"
        report = PocRunner(sandbox).replay(_finding(), diff)

        assert report["still_crashes"] is False
        build = sandbox.commands[2]
        assert "/scratch/patched/src/record.c" in build
        assert "/workspace/src/record.c" not in build
        # Headers next to the original file must still be found.
        assert "/workspace/src" in build

    def test_harness_that_no_longer_builds_is_not_a_reproduced_crash(self):
        missing = ExecResult(1, "", "undefined reference to `parse_record'", 0.1)
        # The link fails, the rest of the project is built, and it still fails.
        sandbox = _FakeSandbox([missing, _OK, missing])
        report = PocRunner(sandbox).replay(_finding())
        assert sandbox._results == []
        assert report["compiled"] is False
        assert report["reproduced"] is False
        assert "undefined reference" in report["notes"]

    def test_finding_without_a_reproducer_is_replayed_as_before(self):
        sandbox = _FakeSandbox([_OK, _CRASH])
        finding = _finding(poc="AAAA")
        del finding["reproducer"]
        report = PocRunner(sandbox).replay(finding)

        assert report["replayed_from"] == "poc"
        assert sandbox.commands[0][0] == "cc"
        assert "printf %s AAAA" in sandbox.commands[1][-1]


class TestSavingTheReproducer:
    def test_fuzz_tool_keeps_the_crash_it_found(self):
        saved = "/scratch/fuzz_abc.bin-crash-" + "a" * 40
        sandbox = _FakeSandbox(
            [
                _OK,  # compile
                ExecResult(77, f"{ASAN}Test unit written to {saved}\n", "", 1.0),  # fuzz
                ExecResult(0, base64.b64encode(CRASH_INPUT).decode(), "", 0.1),  # read input
            ]
        )
        ctx = HunterContext(repo_path="/tmp/repo", sandbox=sandbox, file_path="src/record.c")
        fuzz = next(t for t in build_analysis_tools(ctx) if t.name == "fuzz_harness")
        # The artifact prefix is random, so make the output match whatever it is.
        original_exec = sandbox.exec

        def exec_with_matching_prefix(cmd, **kwargs):
            result = original_exec(cmd, **kwargs)
            if "-artifact_prefix=" in str(cmd):
                prefix = str(cmd).split("-artifact_prefix=")[1].split()[0]
                result = ExecResult(
                    77, f"{ASAN}Test unit written to {prefix}crash-{'a' * 40}\n", "", 1.0
                )
            return result

        sandbox.exec = exec_with_matching_prefix
        result = fuzz.invoke({"target_function": "parse_record", "harness_source": HARNESS})

        assert result["reproducer_saved"] is True
        assert ctx.reproducer["target_file"] == "src/record.c"
        assert ctx.reproducer["harness_source"] == HARNESS
        assert crash_input_of(ctx.reproducer) == CRASH_INPUT

    def _record(self, ctx: HunterContext, file: str, line: int = 9, crash_evidence: str = ASAN):
        tools = {t.name: t.handler for t in build_reporting_tools(ctx)}
        tools["record_trace_step"](file=file, line=line, note="ENTRY/SINK: memcpy past the buffer")
        already = len(ctx.findings)
        result = tools["record_finding"](
            file=file,
            line_number=line,
            finding_type="memory_safety",
            severity="high",
            cwe="CWE-787",
            description=f"memcpy overflow at line {line}",
            crash_evidence=crash_evidence,
        )
        assert len(ctx.findings) == already + 1, result
        return ctx.findings[-1]

    def test_record_finding_saves_the_observed_crash(self):
        ctx = HunterContext(repo_path="/tmp/repo", sandbox=MagicMock(), agent_mode="deep")
        ctx.reproducer = make_reproducer(HARNESS, "src/record.c", CRASH_INPUT)
        finding = self._record(ctx, "src/record.c")
        assert reproducer_for(finding) == ctx.reproducer

    def test_record_finding_saves_the_seeded_crash(self):
        seeded = {
            "report": ASAN,
            "reproducer": make_reproducer(HARNESS, "src/record.c", CRASH_INPUT),
        }
        ctx = HunterContext(
            repo_path="/tmp/repo", sandbox=MagicMock(), agent_mode="deep", seeded_crash=seeded
        )
        finding = self._record(ctx, "src/record.c")
        assert reproducer_for(finding) == seeded["reproducer"]

    def test_finding_in_another_file_does_not_get_the_crash(self):
        ctx = HunterContext(repo_path="/tmp/repo", sandbox=MagicMock(), agent_mode="deep")
        ctx.reproducer = make_reproducer(HARNESS, "src/record.c", CRASH_INPUT)
        finding = self._record(ctx, "src/other.c")
        assert finding.get("reproducer") is None

    def test_finding_without_crash_evidence_does_not_get_the_crash(self):
        """A logic bug in the fuzzed file is not the crash the fuzzer saw."""
        ctx = HunterContext(repo_path="/tmp/repo", sandbox=MagicMock(), agent_mode="deep")
        ctx.reproducer = make_reproducer(HARNESS, "src/record.c", CRASH_INPUT)
        finding = self._record(ctx, "src/record.c", crash_evidence="")
        assert finding.get("reproducer") is None

    def test_one_crash_is_saved_on_one_finding(self):
        ctx = HunterContext(repo_path="/tmp/repo", sandbox=MagicMock(), agent_mode="deep")
        ctx.reproducer = make_reproducer(HARNESS, "src/record.c", CRASH_INPUT)
        first = self._record(ctx, "src/record.c", line=9)
        second = self._record(ctx, "src/record.c", line=80)
        assert reproducer_for(first) == ctx.reproducer
        assert second.get("reproducer") is None

    def test_a_new_crash_is_saved_on_the_next_finding(self):
        ctx = HunterContext(repo_path="/tmp/repo", sandbox=MagicMock(), agent_mode="deep")
        ctx.reproducer = make_reproducer(HARNESS, "src/record.c", CRASH_INPUT)
        self._record(ctx, "src/record.c", line=9)
        ctx.reproducer = make_reproducer(HARNESS, "src/record.c", b"another input")
        second = self._record(ctx, "src/record.c", line=80)
        assert crash_input_of(reproducer_for(second)) == b"another input"


# --- Real containers --------------------------------------------------------


def _docker_available() -> bool:
    try:
        result = subprocess.run(["docker", "info"], capture_output=True, timeout=10)
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


# A library: no main(), so it cannot be built into a program on its own.
LIBRARY = """\
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "record.h"

int parse_record(const uint8_t *data, size_t size) {
    if (size < 2 || data[0] != 'R') {
        return -1;
    }
    char *record = (char *)malloc(8);
    memcpy(record, data, size);  /* overflows when size > 8 */
    int first = record[1];
    free(record);
    return first;
}
"""
HEADER = "#include <stddef.h>\n#include <stdint.h>\nint parse_record(const uint8_t *data, size_t size);\n"
PATCH_HEAD = (
    "--- a/src/record.c\n+++ b/src/record.c\n@@ -10,3 +10,3 @@\n"
    "     char *record = (char *)malloc(8);\n"
    "-    memcpy(record, data, size);  /* overflows when size > 8 */\n"
)
PATCH_TAIL = "     int first = record[1];\n"
GOOD_PATCH = PATCH_HEAD + "+    memcpy(record, data, size > 8 ? 8 : size);\n" + PATCH_TAIL
# Raises the limit instead of enforcing one: 9 to 16 byte inputs still overflow.
BAD_PATCH = PATCH_HEAD + "+    memcpy(record, data, size > 16 ? 16 : size);\n" + PATCH_TAIL


@pytest.mark.integration
@pytest.mark.timeout(600)
@pytest.mark.skipif(not _docker_available(), reason="Docker daemon not available")
def test_fuzzed_library_crash_is_recorded_and_replayed(tmp_path: Path, tmp_path_factory):
    import asyncio

    from clearwing.sourcehunt.runner import SourceHuntRunner
    from clearwing.sourcehunt.stability import StabilityConfig, StabilityVerifier

    (tmp_path / "Makefile").write_text("all:\n")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "record.c").write_text(LIBRARY)
    (tmp_path / "src" / "record.h").write_text(HEADER)

    # The sandbox the way the runner builds it for a C project (with clang).
    runner = SourceHuntRunner(
        repo_url=str(tmp_path), local_path=str(tmp_path), depth="deep", agent_mode="constrained"
    )
    runner._ensure_sandbox_factory(str(tmp_path), [{"path": "src/record.c", "language": "c"}])
    manager = runner._sandbox_manager
    hunter_sandbox = manager.spawn(session_id="repro-hunter")
    patch_sandbox = manager.spawn(session_id="repro-patch")
    try:
        # 1. A hunter fuzzes the function and records what it found.
        ctx = HunterContext(
            repo_path=str(tmp_path),
            sandbox=hunter_sandbox,
            file_path="src/record.c",
            agent_mode="deep",
        )
        fuzz = next(t for t in build_analysis_tools(ctx) if t.name == "fuzz_harness")
        fuzzed = fuzz.invoke({"target_function": "parse_record", "duration_seconds": 15})
        assert fuzzed["crashes_found"] == 1 and fuzzed["reproducer_saved"], fuzzed

        report = {t.name: t.handler for t in build_reporting_tools(ctx)}
        report["record_trace_step"](file="src/record.c", line=11, note="ENTRY/SINK: memcpy")
        recorded = report["record_finding"](
            file="src/record.c",
            line_number=11,
            finding_type="memory_safety",
            severity="high",
            cwe="CWE-787",
            description="memcpy overflow",
            crash_evidence=fuzzed["crash_evidence"],
            evidence_level="crash_reproduced",
        )
        assert "Finding recorded" in str(recorded), recorded
        finding = ctx.findings[-1]
        assert crash_input_of(reproducer_for(finding)).startswith(b"R")

        # 2. Fresh containers reproduce it every time.
        verifier = StabilityVerifier(
            manager, StabilityConfig(num_containers=2, runs_per_container=3, enable_hardening=False)
        )
        stability = asyncio.run(verifier.averify(finding))
        assert (stability.classification, stability.total_runs) == ("stable", 6)

        # 3. The patch gate tells a fix from a patch that leaves the overflow.
        still_crashes = build_rerun_poc_callback(patch_sandbox)
        assert still_crashes(patch_sandbox, finding, GOOD_PATCH) is False
        assert still_crashes(patch_sandbox, finding, BAD_PATCH) is True

        # 4. Without the reproducer the same finding cannot be replayed at all.
        bare = {"id": "bare", "file": "src/record.c", "crash_evidence": finding["crash_evidence"]}
        with pytest.raises(ReplayUnavailable):
            build_rerun_poc_callback(patch_sandbox)(patch_sandbox, bare, GOOD_PATCH)

        # 5. Written to findings.json and loaded back, it is still replayable.
        report_dir = tmp_path_factory.mktemp("report")
        paths = write_sourcehunt_report(
            str(report_dir), "s1", "repo", [finding], [], {}, formats=["json"]
        )
        [reloaded] = load_findings(paths["json"])
        replay_reloaded = build_rerun_poc_callback(patch_sandbox)
        assert replay_reloaded(patch_sandbox, reloaded, GOOD_PATCH) is False
        assert replay_reloaded(patch_sandbox, reloaded, BAD_PATCH) is True
    finally:
        hunter_sandbox.stop()
        patch_sandbox.stop()
        manager.cleanup(remove_image=False)
