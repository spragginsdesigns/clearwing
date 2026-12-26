"""Linking a target file with the rest of its project.

The unit tests script the sandbox. The last test uses real containers and a
project in which the vulnerable file cannot be linked on its own.
"""

from __future__ import annotations

import asyncio
import subprocess
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from clearwing.agent.tools.hunt import HunterContext, build_analysis_tools
from clearwing.agent.tools.hunt.reporting import build_reporting_tools
from clearwing.sandbox.container import ExecResult
from clearwing.sourcehunt.fuzz_build import fuzz_compile_command, fuzz_object_flags
from clearwing.sourcehunt.poc_runner import PocRunner, build_rerun_poc_callback
from clearwing.sourcehunt.project_link import (
    MAX_PROJECT_SOURCES,
    link_with_project,
    missing_symbols,
)

COMMAND = fuzz_compile_command("/scratch/h.c", ["/workspace/src/record.c"], "/scratch/h")
GNU_LD = "/usr/bin/ld: record.c:13: undefined reference to `record_checksum'\n"
_OK = ExecResult(0, "", "", 0.1)


class _FakeSandbox:
    """Returns scripted exec results in order and records the commands."""

    def __init__(self, results: list[ExecResult]):
        self._results = list(results)
        self.commands: list[list[str]] = []

    def exec(self, command, timeout=None, env=None, workdir=None) -> ExecResult:
        self.commands.append(command)
        return self._results.pop(0)


def _link(sandbox, target_file="src/record.c", c_compiler="clang"):
    return link_with_project(
        sandbox,
        COMMAND,
        target_file=target_file,
        c_compiler=c_compiler,
        object_flags=fuzz_object_flags(),
        timeout=120,
    )


class TestMissingSymbols:
    def test_gnu_ld(self):
        assert missing_symbols(GNU_LD) == {"record_checksum"}

    def test_lld(self):
        output = "ld.lld: error: undefined symbol: record_checksum\n>>> referenced by record.c\n"
        assert missing_symbols(output) == {"record_checksum"}

    def test_a_compile_error_names_no_missing_symbol(self):
        assert missing_symbols("record.c:3:1: error: expected ';' before 'int'\n") == set()


class TestLinkWithProject:
    def test_file_that_links_alone_is_built_once(self):
        sandbox = _FakeSandbox([_OK])
        assert _link(sandbox).exit_code == 0
        assert sandbox.commands == [COMMAND]

    def test_compile_error_does_not_build_the_project(self):
        failed = ExecResult(1, "", "record.c:3:1: error: expected ';'\n", 0.1)
        sandbox = _FakeSandbox([failed])
        assert _link(sandbox) is failed
        assert len(sandbox.commands) == 1

    def test_missing_main_does_not_build_the_project(self):
        """No library supplies main(), so compiling the project would be wasted."""
        failed = ExecResult(1, "", "undefined reference to `main'\n" + GNU_LD, 0.1)
        sandbox = _FakeSandbox([failed])
        assert _link(sandbox) is failed
        assert len(sandbox.commands) == 1

    def test_missing_symbol_links_again_with_the_project_library(self):
        sandbox = _FakeSandbox([ExecResult(1, "", GNU_LD, 0.1), _OK, _OK])
        assert _link(sandbox).exit_code == 0

        _first, build, relink = sandbox.commands
        # sh -c <script> sh <out dir> <file left out> <limit> <cc> <c++> <flags...>
        out_dir = build[4]
        assert build[5:] == [
            "src/record.c",
            str(MAX_PROJECT_SOURCES),
            "clang",
            "",
            *fuzz_object_flags(),
        ]
        assert relink == [*COMMAND, f"{out_dir}/libproject.a", "-lm"]

    def test_project_that_does_not_build_keeps_the_first_error(self):
        failed = ExecResult(1, "", GNU_LD, 0.1)
        sandbox = _FakeSandbox([failed, ExecResult(1, "no other source file compiled\n", "", 0.1)])
        assert _link(sandbox) is failed

    @pytest.mark.parametrize(("c_compiler", "cxx_compiler"), [("clang", "clang++"), ("cc", "c++")])
    def test_cxx_target_also_compiles_cxx_sources(self, c_compiler, cxx_compiler):
        sandbox = _FakeSandbox([ExecResult(1, "", GNU_LD, 0.1), _OK, _OK])
        _link(sandbox, target_file="src/record.cpp", c_compiler=c_compiler)
        assert sandbox.commands[1][7:9] == [c_compiler, cxx_compiler]

    def test_other_flags_get_another_library(self):
        """A gcc-built library must not be handed to a clang link, or the reverse."""
        folders = []
        for c_compiler in ("clang", "cc"):
            sandbox = _FakeSandbox([ExecResult(1, "", GNU_LD, 0.1), _OK, _OK])
            _link(sandbox, c_compiler=c_compiler)
            folders.append(sandbox.commands[1][4])
        assert folders[0] != folders[1]


# --- Real containers --------------------------------------------------------


def _docker_available() -> bool:
    try:
        result = subprocess.run(["docker", "info"], capture_output=True, timeout=10)
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


# The overflow is in record.c. It calls record_checksum() from checksum.c and
# record_log() from tools/cli.c, so it links with neither file missing.
RECORD_C = """\
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "checksum.h"
#include "record.h"

int parse_record(const uint8_t *data, size_t size) {
    if (size < 2 || data[0] != 'R') {
        return -1;
    }
    char *record = (char *)malloc(8);
    memcpy(record, data, size);  /* overflows when size > 8 */
    int sum = record_checksum(record, 8);
    record_log("parsed a record");
    free(record);
    return sum;
}
"""
RECORD_H = "#include <stddef.h>\n#include <stdint.h>\nint parse_record(const uint8_t *data, size_t size);\n"
CHECKSUM_H = (
    "int record_checksum(const char *bytes, int count);\nvoid record_log(const char *message);\n"
)
CHECKSUM_C = """\
#include "checksum.h"

int record_checksum(const char *bytes, int count) {
    int sum = 0;
    for (int i = 0; i < count; i++) {
        sum += bytes[i];
    }
    return sum & 0x7f;
}
"""
# A program with its own main() that also defines a function the library uses.
CLI_C = """\
#include <stdio.h>
#include "../src/checksum.h"
#include "../src/record.h"

void record_log(const char *message) {
    (void)message;
}

int main(void) {
    uint8_t input[64];
    size_t size = fread(input, 1, sizeof(input), stdin);
    return parse_record(input, size) < 0;
}
"""
# Cannot be compiled in the sandbox, and nothing here needs it.
WIN32_C = "#include <windows.h>\nint record_open(void) { return 0; }\n"

PATCH_HEAD = (
    "--- a/src/record.c\n+++ b/src/record.c\n@@ -11,3 +11,3 @@\n"
    "     char *record = (char *)malloc(8);\n"
    "-    memcpy(record, data, size);  /* overflows when size > 8 */\n"
)
PATCH_TAIL = "     int sum = record_checksum(record, 8);\n"
GOOD_PATCH = PATCH_HEAD + "+    memcpy(record, data, size > 8 ? 8 : size);\n" + PATCH_TAIL
# Raises the limit instead of enforcing one: 9 to 16 byte inputs still overflow.
BAD_PATCH = PATCH_HEAD + "+    memcpy(record, data, size > 16 ? 16 : size);\n" + PATCH_TAIL

GENERATED_HARNESS = """\
#include <stddef.h>
#include <stdint.h>
int parse_record(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    parse_record(Data, Size);
    return 0;
}
"""


def _write_project(root: Path) -> None:
    (root / "Makefile").write_text("all:\n")
    (root / "src").mkdir()
    (root / "tools").mkdir()
    (root / "src" / "record.c").write_text(RECORD_C)
    (root / "src" / "record.h").write_text(RECORD_H)
    (root / "src" / "checksum.c").write_text(CHECKSUM_C)
    (root / "src" / "checksum.h").write_text(CHECKSUM_H)
    (root / "src" / "win32_io.c").write_text(WIN32_C)
    (root / "tools" / "cli.c").write_text(CLI_C)


@pytest.mark.integration
@pytest.mark.timeout(900)
@pytest.mark.skipif(not _docker_available(), reason="Docker daemon not available")
def test_file_that_needs_the_rest_of_its_project_is_fuzzed_and_replayed(tmp_path: Path):
    from genai_pyo3 import ChatResponse

    from clearwing.sourcehunt.harness_generator import HarnessGenerator, HarnessGeneratorConfig
    from clearwing.sourcehunt.runner import SourceHuntRunner
    from clearwing.sourcehunt.stability import StabilityConfig, StabilityVerifier

    _write_project(tmp_path)

    # The sandbox the way the runner builds it for a C project (with clang).
    runner = SourceHuntRunner(
        repo_url=str(tmp_path), local_path=str(tmp_path), depth="deep", agent_mode="constrained"
    )
    runner._ensure_sandbox_factory(str(tmp_path), [{"path": "src/record.c", "language": "c"}])
    manager = runner._sandbox_manager
    hunter_sandbox = manager.spawn(session_id="link-hunter")
    patch_sandbox = manager.spawn(session_id="link-patch")
    try:
        # 1. The hunter's fuzz tool reaches the overflow.
        ctx = HunterContext(
            repo_path=str(tmp_path),
            sandbox=hunter_sandbox,
            file_path="src/record.c",
            agent_mode="deep",
        )
        fuzz = next(t for t in build_analysis_tools(ctx) if t.name == "fuzz_harness")
        fuzzed = fuzz.invoke({"target_function": "parse_record", "duration_seconds": 15})
        assert fuzzed.get("crashes_found") == 1 and fuzzed.get("reproducer_saved"), fuzzed
        assert "heap-buffer-overflow" in fuzzed["crash_evidence"]

        report = {t.name: t.handler for t in build_reporting_tools(ctx)}
        report["record_trace_step"](file="src/record.c", line=12, note="ENTRY/SINK: memcpy")
        recorded = report["record_finding"](
            file="src/record.c",
            line_number=12,
            finding_type="memory_safety",
            severity="high",
            cwe="CWE-787",
            description="memcpy overflow",
            crash_evidence=fuzzed["crash_evidence"],
            evidence_level="crash_reproduced",
        )
        assert "Finding recorded" in str(recorded), recorded
        finding = ctx.findings[-1]

        # 2. Fresh containers, each building the project again, reproduce it.
        verifier = StabilityVerifier(
            manager, StabilityConfig(num_containers=2, runs_per_container=3, enable_hardening=False)
        )
        stability = asyncio.run(verifier.averify(finding))
        assert (stability.classification, stability.total_runs) == ("stable", 6)

        # 3. The patch gate tells a fix from a patch that leaves the overflow.
        still_crashes = build_rerun_poc_callback(patch_sandbox)
        assert still_crashes(patch_sandbox, finding, GOOD_PATCH) is False
        assert still_crashes(patch_sandbox, finding, BAD_PATCH) is True

        # 4. The PoC path: the program in tools/cli.c is built with the library
        #    files it calls, and fed the PoC on stdin.
        program = {
            "id": "cli",
            "file": "tools/cli.c",
            "poc": "R" + "A" * 30,
            "crash_evidence": "AddressSanitizer: heap-buffer-overflow",
        }
        replayed = PocRunner(patch_sandbox).replay(program)
        assert (replayed["replayed_from"], replayed["reproduced"]) == ("poc", True), replayed

        # 5. The harness generator (model scripted) seeds the same crash.
        llm = AsyncMock()
        llm.aask_text.return_value = ChatResponse(content=[{"text": GENERATED_HARNESS}])
        generator = HarnessGenerator(
            llm, manager, HarnessGeneratorConfig(per_harness_duration_seconds=10)
        )
        target = {
            "path": "src/record.c",
            "absolute_path": str(tmp_path / "src" / "record.c"),
            "tags": ["parser"],
            "surface": 5,
            "language": "c",
        }
        generated = generator.run([target], str(tmp_path))
        assert len(generated.seeded_crashes) == 1, generated
        assert "heap-buffer-overflow" in generated.seeded_crashes[0].report
    finally:
        hunter_sandbox.stop()
        patch_sandbox.stop()
        manager.cleanup(remove_image=False)
