"""Link a target file with the rest of its project.

A target file is first built on its own. That is quick, and it is enough for a
file that stands alone. Most files in a real project call functions defined in
other files, and then the link fails with "undefined reference".

Only then are the project's other source files compiled, each to its own
object file, and collected in one static library. A linker takes from a
library only the objects that define a symbol it is still missing, so adding
the library to the original command supplies what the target needs and nothing
else. A file that does not compile on its own is left out; if the target
needed it, the link still fails and says which symbol is missing.

This is not the project's own build. Compiler flags, generated headers and
macros set by its build system are not known here, so a project that depends
on them still fails to link, and is reported as not built.
"""

from __future__ import annotations

import hashlib
import logging
import re
from collections.abc import Sequence

from clearwing.sandbox.backend import SandboxInstance
from clearwing.sandbox.container import ExecResult

from .fuzz_build import harness_suffix

logger = logging.getLogger(__name__)

PROJECT_BUILD_TIMEOUT_SECONDS = 300
# Files are compiled one after another; this keeps a huge tree inside the timeout.
MAX_PROJECT_SOURCES = 400

# GNU ld: undefined reference to `name'      lld: undefined symbol: name
_MISSING_SYMBOL = re.compile(r"undefined reference to [`']([^']+)'|undefined symbol: (\S+)")

# Positional arguments: output folder, file to leave out, how many files at
# most, C compiler, C++ compiler (empty for a C target), then the compile flags.
_BUILD_LIBRARY = r"""
out=$1; skip=$2; limit=$3; cc=$4; cxx=$5; shift 5
[ -f "$out/libproject.a" ] && exit 0
mkdir -p "$out/obj" && cd /workspace || exit 1
find . -type f \( -name '*.c' -o -name '*.cc' -o -name '*.cpp' -o -name '*.cxx' \) \
    ! -path './.git/*' ! -path "./$skip" | sort | head -n "$limit" > "$out/sources"
n=0
while IFS= read -r src; do
    case "$src" in
        *.c) compiler=$cc ;;
        *) [ -n "$cxx" ] || continue; compiler=$cxx ;;
    esac
    n=$((n + 1))
    obj="$out/obj/$n.o"
    "$compiler" -c "$@" -I /workspace -I /workspace/include -I "$(dirname "$src")" \
        "$src" -o "$obj" 2>/dev/null || continue
    # Another program's main(), or another fuzz harness's entry point, must not
    # take the place of the one being linked. Renaming keeps the file's other
    # functions available.
    objcopy --redefine-sym main=clearwing_other_main \
        --redefine-sym LLVMFuzzerTestOneInput=clearwing_other_fuzz_entry "$obj"
done < "$out/sources"
ls "$out"/obj/*.o > /dev/null 2>&1 || { echo "no other source file compiled"; exit 1; }
ar rcs "$out/libproject.a" "$out"/obj/*.o
echo "compiled $(ls "$out"/obj/*.o | wc -l) of $(wc -l < "$out/sources") source files"
"""


def missing_symbols(linker_output: str) -> set[str]:
    """Return the names a failed link says are not defined anywhere."""
    return {a or b for a, b in _MISSING_SYMBOL.findall(linker_output)}


def link_with_project(
    sandbox: SandboxInstance,
    command: list[str],
    *,
    target_file: str,
    c_compiler: str,
    object_flags: Sequence[str],
    timeout: int,
) -> ExecResult:
    """Run a compile-and-link command; add the project's sources if it needs them.

    ``target_file`` is the repo-relative file that ``command`` already compiles.
    ``c_compiler`` and ``object_flags`` are what the other files are compiled
    with, so that they match ``command``: "cc" or "clang", and its sanitizers.
    """
    result = sandbox.exec(command, timeout=timeout)
    if result.exit_code == 0:
        return result
    missing = missing_symbols(result.stdout + result.stderr)
    # No library can supply main(): every other main is renamed on the way in.
    if not missing or "main" in missing:
        return result
    library = build_project_library(sandbox, target_file, c_compiler, object_flags)
    if library is None:
        return result
    # -lm because C does not link the math library unless asked.
    return sandbox.exec([*command, library, "-lm"], timeout=timeout)


def build_project_library(
    sandbox: SandboxInstance,
    target_file: str,
    c_compiler: str,
    object_flags: Sequence[str],
) -> str | None:
    """Compile every project source except ``target_file`` into one library.

    Returns the library's path in the sandbox, or None when nothing compiled.
    The library is kept in /scratch, so a second link in the same sandbox (the
    patched replay after the unpatched one) reuses it.
    """
    cxx_compiler = ""
    if harness_suffix(target_file) == ".cc":
        cxx_compiler = "clang++" if c_compiler == "clang" else "c++"
    # A library built with other flags, or without another file, is another library.
    identity = "\0".join([target_file, c_compiler, *object_flags])
    out_dir = f"/scratch/project_link_{hashlib.sha256(identity.encode()).hexdigest()[:12]}"
    result = sandbox.exec(
        [
            "sh",
            "-c",
            _BUILD_LIBRARY,
            "sh",
            out_dir,
            target_file,
            str(MAX_PROJECT_SOURCES),
            c_compiler,
            cxx_compiler,
            *object_flags,
        ],
        timeout=PROJECT_BUILD_TIMEOUT_SECONDS,
    )
    if result.exit_code != 0:
        logger.warning(
            "Could not build the project's sources for %s: %s",
            target_file,
            (result.stdout + result.stderr).strip()[-400:] or "timed out",
        )
        return None
    logger.info("Project sources for %s: %s", target_file, result.stdout.strip())
    return f"{out_dir}/libproject.a"
