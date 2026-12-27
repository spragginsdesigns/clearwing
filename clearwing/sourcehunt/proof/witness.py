"""Find and confirm a crashing input for a memory-write candidate without a manifest.

The proof flow will not certify a memory finding without an observed crash.
Until now the only way to supply one was a hand-written validation manifest.
This module builds the experiment from what the run already knows:

1. Read the candidate's allocation and write facts and the Clang type of the
   function they are in.
2. If the function takes a byte buffer in a form the libFuzzer harness
   template can call with exactly the declared types, build that harness with
   the target file, in the sandbox, and fuzz it. If the link is missing
   symbols, the project's other source files are added (project_link.py).
3. Keep the input libFuzzer saved as an artifact in the proof store and replay
   it. A crash counts only when ASan reports the candidate's write overflowing
   the candidate's allocation.
4. Give the same stored input to the target file's own ``main``.

Step 3 calls the function directly, so it can pass arguments that no caller
ever would. On its own it is recorded under its own evidence kind
(``direct_call_sanitizer_crash``) and proves nothing. Only step 4, the program
crashing at the same place on its own input path, resolves a proof obligation.
Before step 4 the program is run on an empty input. If it reports the write
then too, the crash does not depend on the input and nothing is resolved.

A report is read only from the log file ASan is told to write, because the
program can print anything it likes.

The ``main`` must be in the target file. A ``main`` in another file is not
tried: nothing here can tell a shipped program from a test driver that calls
the function directly, and such a driver is just another harness. A target
file without a ``main`` therefore stays unresolved.

Even then the crash does not show that the build matches a real deployment or
that a security boundary is crossed. Those obligations are left to the rest of
the proof plan.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from clearwing.agent.tools.hunt.analysis import _default_libfuzzer_template

from ..reproducer import read_crash_input
from .extractors import CommandRunner, CompilationDatabase, ProofPreflightError
from .models import Candidate, Evidence, Fact
from .store import ProofStore
from .validation import (
    CONTROL_RUN_CRASH,
    DIRECT_CALL_CRASH,
    CrashSite,
    HarnessTemplateSpec,
    RunnerAsSandbox,
    SanitizerValidationBackend,
    TemplateHarnessBackend,
    ValidationRequest,
    ValidationResult,
    link_in_sandbox,
)

# The proof obligations a witness can resolve, and the plan action that runs it.
WITNESS_ACTIONS = {
    "concrete_trigger_satisfies_path": "fuzz",
    "runtime_confirms_unsafe_memory_access": "sanitizer_run",
}
WITNESS_MECHANISM = "allocation_access_extent_contrast"
FUZZ_SECONDS = 20
REPLAYS = 3
WITNESS_LIMITATION = (
    "The input was found by calling the function directly and confirmed by giving "
    "it to the target file's own main, on stdin and as the file named by argv[1]. "
    "The target file was built alone or, when the link needed them, with the "
    "project's other source files compiled with default flags, which is not the "
    "project's own build. The crash report is read from a log file that ASan "
    "writes, not from the program's output, but a target that reads ASAN_OPTIONS "
    "and writes that file itself could still forge it. This does not show that "
    "the build matches a real deployment or that a security boundary is crossed."
)

# Clang prints a function type as "int (const char *, size_t)". Parentheses
# inside either part mean a function pointer, which is never supported.
_FUNCTION_TYPE = re.compile(r"^(?P<returns>[^()]+) \((?P<parameters>[^()]*)\)$")

# The parameter lists the harness template can call, mapped to the parameters
# the template writes in its own declaration of the function. Anything else
# would mean calling the function through a declaration that does not match it.
_HARNESS_PARAMETERS = {
    ("const uint8_t *", "size_t"): "const unsigned char *data, size_t size",
    ("const unsigned char *", "size_t"): "const unsigned char *data, size_t size",
    ("const char *", "size_t"): "const char *data, size_t size",
    ("const char *",): "const char *s",
}

# The program is built like the harness (fuzz_build.py) but without the fuzzer.
# -no-pie is for the final link only, so it is not in the flags that the
# project's other files are compiled with.
_PROGRAM_FLAGS = ["-fsanitize=address,undefined", "-g", "-O1", "-fno-omit-frame-pointer"]
_PROGRAM_BUILD = ["clang", *_PROGRAM_FLAGS, "-no-pie"]


class NoWitness(Exception):
    """The candidate cannot be driven soundly from a byte buffer."""


@dataclass(frozen=True)
class WitnessPlan:
    harness: HarnessTemplateSpec
    crash_site: CrashSite
    # The command that builds the target file as its own program. None when
    # the file has no main, so there is no entry point to confirm through.
    program_build: tuple[str, ...] | None


@dataclass(frozen=True)
class WitnessResult:
    proven: bool
    # What was observed when proven, otherwise why there is no witness.
    reason: str
    evidence_ids: list[str] = field(default_factory=list)


def derive_witness(
    candidate: Candidate,
    facts: Sequence[Fact],
    compile_commands_path: Path,
    repo_root: Path,
    runner: CommandRunner,
) -> WitnessPlan:
    """Return the experiment for ``candidate``, or raise NoWitness."""
    if candidate.suspected_mechanism != WITNESS_MECHANISM:
        raise NoWitness(f"mechanism {candidate.suspected_mechanism!r} is not supported")
    own_fact_ids = set(candidate.fact_ids)
    own_facts = [fact for fact in facts if fact.id in own_fact_ids]
    writes = [fact for fact in own_facts if fact.kind == "memory_write"]
    allocations = [fact for fact in own_facts if fact.kind == "allocation"]
    if not writes or not allocations:
        raise NoWitness("the candidate has no allocation fact and write fact")
    files = {fact.location.file for fact in [*writes, *allocations] if fact.location}
    if len(files) != 1:
        raise NoWitness("the allocation and the write are in different files")
    target_file = files.pop()
    if Path(target_file).suffix != ".c":
        raise NoWitness(f"{target_file} is not a C file; the harness template is C")

    write_lines = _lines(writes)
    allocation_lines = _lines(allocations)
    file_facts = [fact for fact in facts if fact.location and fact.location.file == target_file]
    function = _enclosing_function(file_facts, write_lines | allocation_lines)
    parameters = _harness_parameters(file_facts, function)
    signature = f"int {function}({', '.join(parameters)})"
    declaration = f"extern int {function}({_HARNESS_PARAMETERS[parameters]});"
    if declaration not in _default_libfuzzer_template(function, signature):
        raise NoWitness(f"the harness template does not declare {signature} as written")

    include_dirs, defines = _build_flags(compile_commands_path, repo_root, target_file)
    try:
        source_path = runner.map_path((repo_root / target_file).resolve())
    except ProofPreflightError as exc:
        raise NoWitness(str(exc)) from exc
    if any(character.isspace() for character in source_path):
        # A stack frame is read as "function file:line", split at the space.
        raise NoWitness(f"path not supported: {source_path!r} contains whitespace")
    harness_arguments = list(defines)
    program_build = None
    if any(fact.kind == "function_range" and fact.subject == "main" for fact in file_facts):
        # libFuzzer brings its own main. If the target file also defines one,
        # the linker keeps the target's and the binary never fuzzes anything.
        harness_arguments.append("-Dmain=clearwing_witness_target_main")
        name = hashlib.sha256(source_path.encode("utf-8")).hexdigest()[:12]
        program_build = (
            *_PROGRAM_BUILD,
            *(f"-I{runner.map_path((repo_root / path).resolve())}" for path in include_dirs),
            *defines,
            source_path,
            "-o",
            f"/scratch/clearwing-program-{name}",
        )
    return WitnessPlan(
        harness=HarnessTemplateSpec(
            target_function=function,
            signature=signature,
            source_files=[target_file],
            include_dirs=include_dirs,
            extra_compile_args=harness_arguments,
            duration_seconds=FUZZ_SECONDS,
        ),
        crash_site=CrashSite(
            function=function,
            source_path=source_path,
            write_lines=write_lines,
            allocation_lines=allocation_lines,
        ),
        program_build=program_build,
    )


def run_witness(
    store: ProofStore,
    runner: CommandRunner,
    candidate: Candidate,
    facts: Sequence[Fact],
    compile_commands_path: Path,
    repo_root: Path,
) -> WitnessResult:
    """Find or reuse a crashing input and confirm it through the program's main."""
    try:
        plan = derive_witness(candidate, facts, compile_commands_path, repo_root, runner)
    except NoWitness as exc:
        return WitnessResult(proven=False, reason=f"no self-witness: {exc}")
    site = plan.crash_site
    preparation = TemplateHarnessBackend(runner, store).prepare(
        snapshot_id=candidate.snapshot_id,
        candidate_id=candidate.logical_id,
        spec=plan.harness,
        repo_root=repo_root,
        timeout_seconds=120,
        link_project=True,
    )
    evidence_ids = [preparation.evidence.logical_id]
    if not preparation.succeeded:
        return WitnessResult(False, "no self-witness: the harness did not compile", evidence_ids)

    crash_input_uri = _stored_crash_input(store, candidate)
    if crash_input_uri is None:
        crash_input = _fuzz_for_crash_input(runner, preparation.command, repo_root)
        if not crash_input:
            reason = f"no self-witness: fuzzing for {FUZZ_SECONDS}s saved no crashing input"
            return WitnessResult(False, reason, evidence_ids)
        crash_input_uri, _ = store.store_artifact(
            crash_input,
            name="self-witness-crash-input.bin",
            metadata={"candidate_id": candidate.logical_id},
        )

    # Replay what is in the store, not what is in the sandbox, so the artifact
    # a reader is pointed to is the input that was seen to crash.
    input_path = f"/scratch/clearwing-witness-{crash_input_uri.removeprefix('sha256:')[:12]}"
    runner.write_file(input_path, store.read_artifact(crash_input_uri))
    direct = _replay(
        store,
        runner,
        candidate,
        site,
        repo_root,
        crash_input_uri,
        command=(preparation.command[0], input_path),
        entry="generated libFuzzer harness that calls the function directly",
        record_crash_as=DIRECT_CALL_CRASH,
    )
    evidence_ids.append(direct.evidence.logical_id)
    if direct.reproductions < REPLAYS:
        reason = (
            f"no self-witness: input {crash_input_uri} crashed the harness, but ASan reported "
            f"the write in {site.function} overflowing its allocation in only "
            f"{direct.reproductions}/{direct.runs} replays"
        )
        return WitnessResult(False, reason, evidence_ids)

    direct_only = (
        f"no self-witness from an entry point: input {crash_input_uri} overflows the "
        f"allocation in {site.function} when a harness calls it directly, but "
    )
    if plan.program_build is None:
        return WitnessResult(
            False,
            direct_only + f"{site.source_path} has no main to confirm it through",
            evidence_ids,
        )
    build = link_in_sandbox(
        runner,
        list(plan.program_build),
        repo_root=repo_root,
        target_file=plan.harness.source_files[0],
        object_flags=_PROGRAM_FLAGS,
        timeout=120,
    )
    if build.exit_code != 0 or build.timed_out:
        return WitnessResult(
            False, direct_only + f"{site.source_path} does not build as a program", evidence_ids
        )
    binary = plan.program_build[-1]
    # Control: the same program on an empty input. If it reports the write
    # anyway, the stored input is not what causes it. The control's file name
    # has the same length as the input's, in case main uses argv[1] itself as
    # the data: a name of another length could miss a bug that only a certain
    # length triggers, and the file's content would wrongly get the credit.
    control_path = input_path.replace("clearwing-witness-", "clearwing-control-")
    runner.write_file(control_path, b"")
    control = _replay(
        store,
        runner,
        candidate,
        site,
        repo_root,
        crash_input_uri,
        command=_through_main(binary, control_path),
        entry="control: the target file's own main on an empty input",
        record_crash_as=CONTROL_RUN_CRASH,
    )
    evidence_ids.append(control.evidence.logical_id)
    if control.reproductions:
        reason = direct_only + (
            f"the main of {site.source_path} reports the write regardless of input: "
            f"it did so on an empty input in {control.reproductions}/{control.runs} runs"
        )
        return WitnessResult(False, reason, evidence_ids)
    program = _replay(
        store,
        runner,
        candidate,
        site,
        repo_root,
        crash_input_uri,
        command=_through_main(binary, input_path),
        entry="the target file's own main, input on stdin and as argv[1]",
    )
    evidence_ids.append(program.evidence.logical_id)
    if program.reproductions < REPLAYS:
        reason = direct_only + (
            f"the file's own main crashed there on that input in only "
            f"{program.reproductions}/{program.runs} runs"
        )
        return WitnessResult(False, reason, evidence_ids)
    observed = (
        f"Stored input {crash_input_uri}, given to the main of {site.source_path}, made ASan "
        f"report the write in {site.function} overflowing its allocation in "
        f"{program.reproductions}/{program.runs} runs. An empty input did not."
    )
    return WitnessResult(True, observed, evidence_ids)


def _through_main(binary: str, input_path: str) -> tuple[str, ...]:
    """Return the command that gives a file to a program both ways it may read one."""
    return ("sh", "-c", '"$1" "$2" < "$2"', "sh", binary, input_path)


def _replay(
    store: ProofStore,
    runner: CommandRunner,
    candidate: Candidate,
    site: CrashSite,
    repo_root: Path,
    crash_input_uri: str,
    *,
    command: tuple[str, ...],
    entry: str,
    record_crash_as: str = "",
) -> ValidationResult:
    """Run ``command`` three times and count crashes at the site."""
    return SanitizerValidationBackend(runner, store).validate(
        ValidationRequest(
            snapshot_id=candidate.snapshot_id,
            candidate_id=candidate.logical_id,
            command=command,
            cwd=repo_root,
            repeats=REPLAYS,
            timeout_seconds=60,
            metadata={
                "self_witness_candidate": candidate.logical_id,
                "crash_input_uri": crash_input_uri,
                "crash_input_digest": crash_input_uri.removeprefix("sha256:"),
                "target_function": site.function,
                "entry": entry,
            },
            required_reproductions=REPLAYS,
            crash_site=site,
            record_crash_as=record_crash_as,
        )
    )


def _lines(facts: Sequence[Fact]) -> frozenset[int]:
    """Return every source line the facts cover."""
    lines: set[int] = set()
    for fact in facts:
        if fact.location is not None:
            last = fact.location.end_line or fact.location.line
            lines.update(range(fact.location.line, last + 1))
    return frozenset(lines)


def _enclosing_function(file_facts: Sequence[Fact], lines: frozenset[int]) -> str:
    """Return the one function whose body holds all of ``lines``."""
    names = set()
    for fact in file_facts:
        if fact.kind != "function_range":
            continue
        first = int(fact.properties.get("start_line", 0))
        last = int(fact.properties.get("end_line", 0))
        if all(first <= line <= last for line in lines):
            names.add(fact.subject)
    if len(names) != 1:
        raise NoWitness("the allocation and the write are not inside one known function")
    return names.pop()


def _harness_parameters(file_facts: Sequence[Fact], function: str) -> tuple[str, ...]:
    """Return the function's parameter types if the harness template can call them."""
    types = {
        str(fact.properties.get("type") or "")
        for fact in file_facts
        if fact.kind == "function" and fact.predicate == "FunctionDecl" and fact.subject == function
    }
    if len(types) != 1:
        raise NoWitness(f"there is not exactly one Clang type for {function}")
    function_type = types.pop()
    parsed = _FUNCTION_TYPE.match(function_type)
    if parsed is None:
        raise NoWitness(f"cannot read the function type {function_type!r}")
    if parsed["returns"] != "int":
        raise NoWitness(
            f"{function} returns {parsed['returns']!r}; the harness template declares int"
        )
    parameters = tuple(part.strip() for part in parsed["parameters"].split(","))
    if parameters not in _HARNESS_PARAMETERS:
        raise NoWitness(
            f"{function} has the signature {function_type!r}, which is not "
            "(bytes, length) or a C string"
        )
    return parameters


def _flag_values(arguments: Sequence[str], flag: str) -> Iterator[str]:
    """Yield the values of ``flag``, written as ``-Ivalue`` or ``-I value``."""
    for index, argument in enumerate(arguments):
        if argument == flag and index + 1 < len(arguments):
            yield arguments[index + 1]
        elif argument.startswith(flag) and argument != flag:
            yield argument[len(flag) :]


def _build_flags(
    compile_commands_path: Path,
    repo_root: Path,
    target_file: str,
) -> tuple[list[str], list[str]]:
    """Return the include directories and defines the target file is built with."""
    root = repo_root.resolve()
    try:
        commands = CompilationDatabase(compile_commands_path, root).for_translation_units(
            {root / target_file}
        )
    except ProofPreflightError as exc:
        raise NoWitness(str(exc)) from exc
    if not commands:
        raise NoWitness(f"{target_file} has no entry in the compilation database")
    command = commands[0]
    include_dirs: list[str] = []
    for value in _flag_values(command.arguments, "-I"):
        directory = (command.directory / value).resolve()
        if not directory.is_relative_to(root):
            raise NoWitness(f"include directory {value} is outside the repository")
        include_dirs.append(directory.relative_to(root).as_posix())
    defines = [f"-D{value}" for value in _flag_values(command.arguments, "-D")]
    return include_dirs, defines


def _stored_crash_input(store: ProofStore, candidate: Candidate) -> str | None:
    """Return the artifact URI of an input already seen to crash this candidate."""
    for evidence in store.latest(Evidence).values():
        if (
            evidence.kind == DIRECT_CALL_CRASH
            and evidence.snapshot_id == candidate.snapshot_id
            and evidence.reliability.get("self_witness_candidate") == candidate.logical_id
        ):
            return str(evidence.reliability["crash_input_uri"])
    return None


def _fuzz_for_crash_input(
    runner: CommandRunner,
    fuzz_command: tuple[str, ...],
    repo_root: Path,
) -> bytes:
    """Run the fuzzer once and return the input it saved, or nothing."""
    # The working directory is the read-only repository, so the input has to
    # be saved next to the binary in /scratch.
    artifact_prefix = f"{fuzz_command[0]}-"
    result = runner.run(
        [*fuzz_command, f"-artifact_prefix={artifact_prefix}", "-seed=1"],
        cwd=repo_root,
        timeout=FUZZ_SECONDS + 60,
    )
    output = f"{result.stdout}\n{result.stderr}"
    if "Test unit written to" not in output:
        return b""
    return read_crash_input(RunnerAsSandbox(runner, repo_root), output, artifact_prefix)
