"""Tests for the shared libFuzzer compile line and where it needs clang."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from clearwing.sourcehunt.fuzz_build import fuzz_compile_command, harness_suffix
from clearwing.sourcehunt.runner import SourceHuntRunner


def test_c_target_is_linked_next_to_the_harness():
    command = fuzz_compile_command("/scratch/h.c", ["/workspace/src/parse.c"], "/scratch/h")

    assert command[0] == "clang"
    assert "-fsanitize=fuzzer,address,undefined" in command
    assert "-no-pie" in command
    assert command[-4:] == ["/scratch/h.c", "/workspace/src/parse.c", "-o", "/scratch/h"]
    include_dirs = [command[i + 1] for i, arg in enumerate(command) if arg == "-I"]
    assert include_dirs == ["/workspace", "/workspace/include", "/workspace/src"]


def test_file_name_with_shell_characters_stays_one_argument():
    target = "/workspace/a b;$(id).c"
    assert target in fuzz_compile_command("/scratch/h.c", [target], "/scratch/h")


def test_header_is_not_linked():
    command = fuzz_compile_command("/scratch/h.c", ["/workspace/lib/parse.h"], "/scratch/h")
    assert "/workspace/lib/parse.h" not in command
    assert "/workspace/lib" in command


@pytest.mark.parametrize("name", ["parse.cc", "parse.cpp", "parse.cxx", "parse.hpp"])
def test_cxx_target_gets_a_cxx_harness_and_compiler(name):
    assert harness_suffix(name) == ".cc"
    harness = f"/scratch/h{harness_suffix(name)}"
    assert fuzz_compile_command(harness, [f"/workspace/{name}"], "/scratch/h")[0] == "clang++"


def test_c_target_gets_a_c_harness():
    assert harness_suffix("parse.c") == ".c"


@pytest.mark.parametrize(
    ("languages", "expected"),
    [
        (["c"], ["toolchain.clang"]),
        (["cpp", "python"], ["toolchain.clang"]),
        (["python"], []),
        ([], []),
    ],
)
def test_runner_asks_for_clang_only_when_there_is_c_or_cxx(tmp_path, languages, expected):
    runner = SourceHuntRunner(repo_url=str(tmp_path), local_path=str(tmp_path), depth="standard")
    files = [{"path": f"f{i}", "language": language} for i, language in enumerate(languages)]

    with patch("clearwing.sourcehunt.runner.HunterSandbox") as sandbox:
        sandbox.return_value.default_cpu_limit = 1.0
        sandbox.return_value.available_cpus = 64.0
        runner._ensure_sandbox_factory(str(tmp_path), files)

    assert sandbox.call_args.kwargs["extra_features"] == expected
