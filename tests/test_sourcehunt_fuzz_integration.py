"""The fuzz harness lane against REAL Docker, with a scripted model.

The targets are libraries (no main) with a planted heap overflow, so a harness
only works if the target file is really linked in and libFuzzer really runs.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from genai_pyo3 import ChatResponse

from clearwing.agent.tools.hunt import HunterContext, build_analysis_tools
from clearwing.sourcehunt.harness_generator import HarnessGenerator, HarnessGeneratorConfig
from clearwing.sourcehunt.runner import SourceHuntRunner


def _docker_available() -> bool:
    try:
        result = subprocess.run(["docker", "info"], capture_output=True, timeout=10)
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


pytestmark = [
    pytest.mark.skipif(not _docker_available(), reason="Docker daemon not available"),
    pytest.mark.integration,
]

TARGET = """\
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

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

HARNESS = """\
#include <stddef.h>
#include <stdint.h>
int parse_record(const uint8_t *data, size_t size);
ENTRY_POINT(const uint8_t *Data, size_t Size) {
    parse_record(Data, Size);
    return 0;
}
"""
C_HARNESS = HARNESS.replace("ENTRY_POINT", "int LLVMFuzzerTestOneInput")
CXX_HARNESS = HARNESS.replace("ENTRY_POINT", 'extern "C" int LLVMFuzzerTestOneInput')


@pytest.fixture(scope="module")
def repo(tmp_path_factory) -> Path:
    path = tmp_path_factory.mktemp("fuzz_repo")
    (path / "Makefile").write_text("all:\n")
    (path / "src").mkdir()
    (path / "src" / "record.c").write_text(TARGET)
    (path / "src" / "record.cpp").write_text(TARGET)
    return path


@pytest.fixture(scope="module")
def sandbox_manager(repo: Path):
    """The sandbox the way the runner builds it, so its features are tested too."""
    runner = SourceHuntRunner(
        repo_url=str(repo), local_path=str(repo), depth="deep", agent_mode="constrained"
    )
    runner._ensure_sandbox_factory(str(repo), [{"path": "src/record.c", "language": "c"}])
    manager = runner._sandbox_manager
    assert manager is not None
    yield manager
    # The image is the one real hunts of C projects use, so it stays cached.
    manager.cleanup(remove_image=False)


def _generate(repo: Path, sandbox_manager, name: str, language: str, harness: str):
    llm = AsyncMock()
    llm.aask_text.return_value = ChatResponse(content=[{"text": harness}])
    generator = HarnessGenerator(
        llm, sandbox_manager, HarnessGeneratorConfig(per_harness_duration_seconds=10)
    )
    target = {
        "path": f"src/{name}",
        "absolute_path": str(repo / "src" / name),
        "tags": ["parser"],
        "surface": 5,
        "language": language,
    }
    return generator.run([target], str(repo))


@pytest.mark.timeout(300)
@pytest.mark.parametrize(
    ("name", "language", "harness"),
    [("record.c", "c", C_HARNESS), ("record.cpp", "cpp", CXX_HARNESS)],
    ids=["c", "cpp"],
)
def test_generator_finds_the_overflow_and_keeps_the_input(
    repo, sandbox_manager, name, language, harness
):
    result = _generate(repo, sandbox_manager, name, language, harness)

    assert len(result.seeded_crashes) == 1
    crash = result.seeded_crashes[0]
    assert crash.target_function == "parse_record"
    assert "heap-buffer-overflow" in crash.report
    assert "parse_record" in crash.report
    # Only an input of this shape reaches the overflow.
    assert crash.minimized_input.startswith(b"R")
    assert len(crash.minimized_input) > 8


@pytest.mark.timeout(300)
def test_harness_that_includes_the_target_is_counted_as_a_compile_failure(
    repo, sandbox_manager, caplog
):
    harness = C_HARNESS.replace(
        "int parse_record(const uint8_t *data, size_t size);", '#include "src/record.c"'
    )
    result = _generate(repo, sandbox_manager, "record.c", "c", harness)

    assert result.seeded_crashes == []
    assert result.harnesses_failed_to_compile == 1
    assert "multiple definition of `parse_record'" in caplog.text


@pytest.mark.timeout(300)
def test_hunter_tool_links_the_file_it_is_scoped_to(repo, sandbox_manager):
    sandbox = sandbox_manager.spawn()
    ctx = HunterContext(repo_path=str(repo), sandbox=sandbox, file_path="src/record.c")
    fuzz = next(t for t in build_analysis_tools(ctx) if t.name == "fuzz_harness")
    try:
        result = fuzz.invoke({"target_function": "parse_record", "duration_seconds": 10})
        saved = sandbox.exec(["sh", "-c", f"cat {result.get('binary_path')}-crash-*"])
    finally:
        sandbox.stop()

    assert result["status"] == "completed", result
    assert result["crashes_found"] == 1
    assert "heap-buffer-overflow" in result["crash_evidence"]
    assert saved.stdout.startswith("R")
