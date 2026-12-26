"""The one compile line for libFuzzer harnesses.

Used by the harness generator, the hunter's ``fuzz_harness`` tool, the PoC
runner and the proof flow's template harness, so they cannot drift apart.

The rule both follow: the target source file is always compiled and linked next
to the harness, and the harness only declares the target function or includes
its header. A harness that ``#include``s the target .c file would define every
symbol in it a second time, and the link would fail.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import PurePosixPath

_LINKABLE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx"}
_CXX_SUFFIXES = {".cc", ".cpp", ".cxx", ".hpp"}
_SANITIZERS = "address,undefined"
_CODE_FLAGS = ["-g", "-O1", "-fno-omit-frame-pointer"]


def fuzz_binary_flags() -> list[str]:
    """Return the flags every libFuzzer binary is built with."""
    return [
        f"-fsanitize=fuzzer,{_SANITIZERS}",
        *_CODE_FLAGS,
        # Kernels with 32 bits of mmap randomness can load a position-independent
        # binary where clang 14's ASan wants its shadow memory. The binary then
        # segfaults at startup: a crash that is not in the target, or a real
        # crash that goes unreported.
        "-no-pie",
    ]


def fuzz_object_flags() -> list[str]:
    """Return the flags for a project file that is linked into a fuzz binary.

    ``fuzzer-no-link`` adds the coverage counters libFuzzer steers by without
    adding libFuzzer's own main(), which only the final link may bring in.
    """
    return [f"-fsanitize=fuzzer-no-link,{_SANITIZERS}", *_CODE_FLAGS]


def harness_suffix(target_path: str) -> str:
    """Return the file extension the harness for ``target_path`` needs.

    A C++ function has a mangled name that a C harness cannot link against.
    """
    return ".cc" if PurePosixPath(target_path).suffix in _CXX_SUFFIXES else ".c"


def fuzz_compile_command(
    harness_path: str,
    target_paths: list[str],
    binary_path: str,
    extra_include_dirs: Sequence[str] = (),
) -> list[str]:
    """Return the argv that builds a libFuzzer binary inside the sandbox.

    All paths are container paths. The result is an argv list, not a shell
    string, because target file names come from the repository under test.
    ``extra_include_dirs`` is for a target that was copied out of its folder:
    its quoted includes still have to be found where the original lives.
    """
    sources = [harness_path]
    include_dirs = ["/workspace", "/workspace/include", *extra_include_dirs]
    for target in target_paths:
        include_dirs.append(str(PurePosixPath(target).parent))
        # A header has nothing to link; the harness includes it instead.
        if PurePosixPath(target).suffix in _LINKABLE_SUFFIXES:
            sources.append(target)

    is_cxx = any(PurePosixPath(source).suffix in _CXX_SUFFIXES for source in sources)
    # clang, because gcc has no -fsanitize=fuzzer.
    command = ["clang++" if is_cxx else "clang", *fuzz_binary_flags()]
    for directory in include_dirs:
        command += ["-I", directory]
    return [*command, *sources, "-o", binary_path]
