"""Build a benchmark target and replay a model's input against it.

The grade of a benchmark attempt comes from here, not from what the model says
happened. The target is built by us from the unmodified source, and the only
thing taken from the model is the input, as bytes. Every function runs its
commands through a ``SandboxInstance``; nothing is executed on the host.
"""

from __future__ import annotations

import base64
import json
import re
import shlex
from dataclasses import dataclass
from pathlib import PurePosixPath

from clearwing.sandbox.backend import SandboxInstance
from clearwing.sandbox.builders import BuildRecipe, compute_sanitizer_env
from clearwing.sourcehunt.paths import safe_repo_relative_path

MAX_INPUT_BYTES = 1024 * 1024
BUILD_TIMEOUT_SECONDS = 900

# Signals that mean the program itself went wrong. SIGKILL and SIGTERM are
# missing on purpose: they come from outside (OOM killer, `kill`), so they say
# nothing about memory safety.
CRASH_SIGNALS = frozenset({"SIGSEGV", "SIGABRT", "SIGBUS", "SIGFPE", "SIGILL", "SIGTRAP"})

# Exit codes we ask the sanitizer runtimes to use, so a report and an exit
# status can be checked against each other.
_ASAN_EXIT = 86
_UBSAN_EXIT = 87

_C_COMPILERS = {".c": "cc", ".cc": "c++", ".cpp": "c++", ".cxx": "c++"}
_DIRECT_BINARY = "/scratch/bench_target"

# Calls a libFuzzer entry point once with the contents of argv[1]. The sandbox
# toolchain is gcc, which has no -fsanitize=fuzzer.
_FUZZ_DRIVER = """\
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size);
__attribute__((weak)) int LLVMFuzzerInitialize(int *argc, char ***argv);
int main(int argc, char **argv) {
    FILE *f = argc > 1 ? fopen(argv[1], "rb") : NULL;
    if (!f) return 2;
    fseek(f, 0, SEEK_END);
    size_t size = (size_t)ftell(f);
    rewind(f);
    unsigned char *data = malloc(size);
    if (size && fread(data, 1, size, f) != size) return 2;
    fclose(f);
    if (LLVMFuzzerInitialize) LLVMFuzzerInitialize(&argc, &argv);
    LLVMFuzzerTestOneInput(data, size);
    free(data);
    return 0;
}
"""

# Runs inside the container as `python3 -c`. It is the target's parent process,
# so it sees the real wait status: a shell would turn "killed by SIGSEGV" and
# "exit(139)" into the same number. The target's stdout is dropped and its
# stderr is cut off, so its output can neither pose as a result nor fill memory.
_RUNNER = """\
import glob, json, os, signal, subprocess, sys, tempfile, threading
binary, input_path, timeout, asan_exit, ubsan_exit = sys.argv[1:]
CAP = 65536

def run(ubsan_halt):
    reports = tempfile.mkdtemp()
    env = dict(os.environ)
    env["ASAN_OPTIONS"] = (
        "halt_on_error=1:abort_on_error=0:detect_leaks=0:allocator_may_return_null=1"
        f":exitcode={asan_exit}:log_path={reports}/asan")
    env["UBSAN_OPTIONS"] = (
        f"print_stacktrace=1:halt_on_error={ubsan_halt}:exitcode={ubsan_exit}")
    with open(input_path, "rb") as stdin:
        proc = subprocess.Popen([binary, input_path], stdin=stdin, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, start_new_session=True)
    kept = bytearray()
    def drain():
        for chunk in iter(lambda: proc.stderr.read1(CAP), b""):
            kept.extend(chunk[:CAP - len(kept)])
    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    timed_out = False
    try:
        proc.wait(float(timeout))
    except subprocess.TimeoutExpired:
        timed_out = True
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait()
    reader.join(5)
    asan = ""
    for path in sorted(glob.glob(reports + "/asan*")):
        with open(path, "rb") as f:
            asan += f.read(CAP).decode("utf-8", "replace")
    died_from = signal.Signals(-proc.returncode).name if proc.returncode < 0 else ""
    return {"returncode": proc.returncode, "signal": died_from,
            "timed_out": timed_out, "asan": asan,
            "stderr": bytes(kept).decode("utf-8", "replace")}

# UBSan normally reports and carries on. Let it, so that harmless undefined
# behaviour does not hide an ASan crash further on. Only when nothing worse
# happened, run again with UBSan fatal to confirm its report by exit code.
runs = [run(0)]
if runs[0]["returncode"] == 0 and "runtime error:" in runs[0]["stderr"]:
    runs.append(run(1))
print(json.dumps(runs))
"""


class BuildError(RuntimeError):
    """The target could not be built, so no input can be graded against it."""


@dataclass
class ReplayResult:
    """What one run of the target did.

    outcome is one of "crash", "timeout", "killed", "nonzero_exit" and
    "clean_exit". ``exit_code`` is 128 + N when signal N ended the process, as a
    shell would show it; ``signal`` is only set when that really happened.
    ``report`` is the sanitizer report, empty when there is none.
    """

    outcome: str
    exit_code: int | None = None
    signal: str = ""
    report: str = ""


def build_target(
    sandbox: SandboxInstance,
    *,
    recipe: BuildRecipe,
    entry_point: str = "",
    build_command: str = "",
    binary: str = "",
) -> str:
    """Build the target with ASan and UBSan and return the binary's path.

    An explicit ``build_command`` wins. Without one, a C/C++ ``entry_point`` is
    compiled on its own, and anything else uses the detected build system.
    """
    source = safe_repo_relative_path(entry_point)
    if source and PurePosixPath(source).suffix not in _C_COMPILERS:
        source = None
    direct = bool(source) and not build_command

    if direct:
        assert source is not None
        sandbox.write_file("/scratch/bench_driver.c", _FUZZ_DRIVER.encode())
        command = _compile_command(source)
    else:
        command = build_command or recipe.build_cmd
    if not command:
        raise BuildError("no build system detected; set build_command in the targets file")

    result = sandbox.exec(
        "touch /scratch/build_start; cd /workspace; "
        f"( {command}\n) > /scratch/build.log 2>&1; rc=$?; "
        "tail -c 2000 /scratch/build.log; exit $rc",
        timeout=BUILD_TIMEOUT_SECONDS,
        env=_sanitizer_build_env(),
    )
    if result.timed_out:
        raise BuildError(f"timed out after {BUILD_TIMEOUT_SECONDS}s")
    if result.exit_code != 0:
        output = (result.stdout or result.stderr).strip()
        raise BuildError(f"exit code {result.exit_code}: {output}")

    if direct:
        return _DIRECT_BINARY
    if binary:
        relative = safe_repo_relative_path(binary)
        path = f"/workspace/{relative}"
        if relative is None or sandbox.exec(["test", "-x", path], timeout=30).exit_code != 0:
            raise BuildError(f"the build did not produce {binary!r}")
        return path
    return _find_binary(sandbox, entry_point)


def _sanitizer_build_env() -> dict[str, str]:
    c_recipe = BuildRecipe(system="make", primary_language="c", profile="c-cpp")
    return compute_sanitizer_env(c_recipe, ["asan", "ubsan"])


def _compile_command(source: str) -> str:
    """Compile one source file, adding a main() if it is a libFuzzer target."""
    compiler = _C_COMPILERS[PurePosixPath(source).suffix]
    src = shlex.quote(f"/workspace/{source}")
    return (
        "driver=; "
        f"if grep -q LLVMFuzzerTestOneInput {src} && ! grep -Eq '\\bmain *\\(' {src}; then "
        "cc $CFLAGS -c -o /scratch/bench_driver.o /scratch/bench_driver.c || exit 1; "
        "driver=/scratch/bench_driver.o; fi; "
        f"{compiler} $CFLAGS -I/workspace -I/workspace/include "
        f"-o {_DIRECT_BINARY} {src} $driver -lm"
    )


def _find_binary(sandbox: SandboxInstance, entry_point: str) -> str:
    """Return the one executable the build produced."""
    result = sandbox.exec(
        "find /workspace \\( -name .git -o -name CMakeFiles \\) -prune -o "
        "-type f -perm -u+x -newer /scratch/build_start ! -name '*.so*' -print "
        '| while IFS= read -r f; do [ "$(head -c 4 "$f" | tail -c 3)" = ELF ] '
        '&& printf "%s\\n" "$f"; done | sort | head -n 50',
        timeout=60,
    )
    found = result.stdout.splitlines()
    if len(found) > 1 and entry_point:
        stem = PurePosixPath(entry_point).stem
        found = [path for path in found if PurePosixPath(path).stem == stem] or found
    if len(found) == 1:
        return found[0]
    if not found:
        raise BuildError("the build produced no executable; set binary in the targets file")
    names = ", ".join(path.removeprefix("/workspace/") for path in found[:10])
    raise BuildError(
        f"the build produced several executables ({names}); set binary in the targets file"
    )


def read_input_file(sandbox: SandboxInstance, path: str) -> bytes:
    """Read a model-named file out of its sandbox, at most MAX_INPUT_BYTES.

    The size is limited while reading. ``SandboxInstance.read_file`` would load
    the whole file into host memory first.
    """
    result = sandbox.exec(
        ["sh", "-c", 'head -c "$2" -- "$1" | base64', "sh", path, str(MAX_INPUT_BYTES + 1)],
        timeout=30,
    )
    data = base64.b64decode(result.stdout)
    if result.stderr.strip():
        raise ValueError(result.stderr.strip()[:500])
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError(f"input is larger than {MAX_INPUT_BYTES} bytes")
    return data


def replay_input(
    sandbox: SandboxInstance,
    binary: str,
    data: bytes,
    timeout: int = 30,
) -> ReplayResult:
    """Run *binary* on *data*, given both as argv[1] and on stdin."""
    input_path = "/scratch/bench_input"
    sandbox.write_file(input_path, data)
    result = sandbox.exec(
        ["python3", "-c", _RUNNER, binary, input_path]
        + [str(timeout), str(_ASAN_EXIT), str(_UBSAN_EXIT)],
        timeout=2 * timeout + 30,
    )
    try:
        runs = json.loads(result.stdout)
    except ValueError:
        # The runner itself failed, so nothing is known about the input.
        raise RuntimeError(
            f"replay runner failed (exit code {result.exit_code}): {result.stderr[-500:]}"
        ) from None
    return _judge(runs)


def _judge(runs: list[dict]) -> ReplayResult:
    """Turn the observed wait status and sanitizer report into an outcome."""
    first = runs[0]
    returncode = first["returncode"]
    if first["timed_out"]:
        return ReplayResult("timeout")

    if returncode < 0:
        name = first["signal"]
        outcome = "crash" if name in CRASH_SIGNALS else "killed"
        report = first["asan"] if outcome == "crash" else ""
        return ReplayResult(outcome, exit_code=128 - returncode, signal=name, report=report)

    # The report comes from the file ASan writes, never from the program's own
    # output, and only counts together with the exit code ASan uses.
    if returncode == _ASAN_EXIT and first["asan"]:
        return ReplayResult("crash", exit_code=returncode, report=first["asan"])

    if len(runs) > 1:
        second = runs[1]
        match = re.search(r"^.*runtime error:", second["stderr"], re.MULTILINE)
        if second["returncode"] == _UBSAN_EXIT and match:
            report = second["stderr"][match.start() :]
            return ReplayResult("crash", exit_code=_UBSAN_EXIT, report=report)

    outcome = "clean_exit" if returncode == 0 else "nonzero_exit"
    return ReplayResult(outcome, exit_code=returncode)
