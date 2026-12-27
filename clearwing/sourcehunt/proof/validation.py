"""Typed, manifest-driven dynamic-validation backends for proof actions."""

from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, cast

from pydantic import Field, model_validator

from clearwing.agent.tools.hunt.analysis import _default_libfuzzer_template
from clearwing.sandbox.backend import SandboxInstance
from clearwing.sandbox.container import ExecResult
from clearwing.sourcehunt.fuzz_build import fuzz_binary_flags, fuzz_object_flags
from clearwing.sourcehunt.project_link import link_with_project

from .extractors import CommandResult, CommandRunner, ProofPreflightError
from .models import Candidate, Evidence, Obligation, Provenance, StrictModel
from .store import ProofStore

# A sanitizer crash seen only when a generated harness called the function
# directly. The harness chooses the arguments, so this does not show that the
# program can be made to crash. It has its own kind so that nothing that looks
# for "sanitizer_crash" (certificates, the eval funnel, learning profiles)
# reads it as a confirmed crash.
DIRECT_CALL_CRASH = "direct_call_sanitizer_crash"
# A sanitizer crash of the program on an input that was not meant to crash it.
# It shows that the crash does not depend on the input, so it is not a
# confirmed crash either.
CONTROL_RUN_CRASH = "control_run_sanitizer_crash"

# Runs a command with ASan told to write its report to a file. $1 is the file
# name without the ".<pid>" that ASan adds; the rest is the command. Whatever
# ASAN_OPTIONS the sandbox already has is kept.
_RUN_WITH_SANITIZER_LOG = (
    'ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}log_path=$1"; '
    'export ASAN_OPTIONS; shift; exec "$@"'
)
# Prints the report files of one run and removes them.
_READ_SANITIZER_LOG = 'cat "$1".* 2>/dev/null; rm -f "$1".*'

DynamicAction = Literal[
    "harness",
    "fuzz",
    "sanitizer_run",
    "integration_test",
    "differential_test",
    "symbolic_execution",
    "model_check",
    "protocol_replay",
    "race_detector",
    "schedule_perturbation",
    "load_test",
    "fault_injection",
    "configuration_matrix",
    "patch_differential",
]

SuccessCondition = Literal[
    "sanitizer",
    "exit_zero",
    "exit_nonzero",
    "output_regex",
]

_DECISIVE_EVIDENCE_KINDS = {
    "authorization_differential",
    "bounded_resource_exhaustion",
    "cryptographic_differential",
    "debugger_memory_violation",
    "injection_differential",
    "protocol_transition_violation",
    "race_detector_violation",
    "sanitizer_crash",
    "sanitizer_uaf",
    "symbolic_memory_violation",
    "fault_injection_violation",
    "configuration_differential",
    "patch_differential",
}


class HarnessTemplateSpec(StrictModel):
    """Deterministic libFuzzer harness materialization instructions."""

    target_function: str = Field(pattern=r"^[A-Za-z_]\w*$")
    signature: str = ""
    source_files: list[str] = Field(default_factory=list)
    include_dirs: list[str] = Field(default_factory=list)
    extra_compile_args: list[str] = Field(default_factory=list)
    duration_seconds: int = Field(default=30, ge=1, le=3600)

    @model_validator(mode="after")
    def _validate_paths_and_flags(self) -> HarnessTemplateSpec:
        for value in [*self.source_files, *self.include_dirs]:
            path = Path(value)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("Harness template paths must remain inside the repository")
        forbidden = ("@", "-fplugin", "-Xclang", "-load", "-wrapper")
        if any(argument.startswith(forbidden) for argument in self.extra_compile_args):
            raise ValueError("Harness template contains a forbidden compiler option")
        return self


class ValidationCommandSpec(StrictModel):
    """One bounded experiment tied to one proof predicate."""

    name: str = Field(min_length=1)
    action_template: DynamicAction
    obligation_predicate: str = Field(min_length=1)
    candidate_mechanism: str | None = None
    command: list[str] = Field(default_factory=list)
    harness_template: HarnessTemplateSpec | None = None
    cwd: str = "."
    repeats: int = Field(default=1, ge=1, le=20)
    timeout_seconds: int = Field(default=300, ge=1, le=3600)
    success_condition: SuccessCondition
    output_regex: str | None = None
    evidence_kind: str | None = None
    minimum_reproductions: int | None = Field(default=None, ge=1, le=20)
    metadata: dict[str, object] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_contract(self) -> ValidationCommandSpec:
        path = Path(self.cwd)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("Validation cwd must remain inside the repository")
        if self.success_condition == "output_regex" and not self.output_regex:
            raise ValueError("output_regex success requires an output_regex")
        if not self.command and self.harness_template is None:
            raise ValueError("Validation requires a command or harness_template")
        if self.command and self.harness_template is not None:
            raise ValueError("Validation command and harness_template are mutually exclusive")
        if self.harness_template is not None and self.action_template not in {
            "harness",
            "fuzz",
            "sanitizer_run",
        }:
            raise ValueError("Harness templates require a harness, fuzz, or sanitizer action")
        if self.harness_template is not None and self.success_condition != "sanitizer":
            raise ValueError("Harness templates require sanitizer success evidence")
        if self.output_regex:
            try:
                re.compile(self.output_regex)
            except re.error as exc:
                raise ValueError(f"Invalid validation output_regex: {exc}") from exc
        if self.minimum_reproductions is not None and self.minimum_reproductions > self.repeats:
            raise ValueError("minimum_reproductions cannot exceed repeats")
        if self.action_template in {"sanitizer_run", "race_detector"}:
            if self.success_condition != "sanitizer":
                raise ValueError("sanitizer and race-detector actions require sanitizer output")
        elif (
            self.success_condition != "sanitizer"
            and self.evidence_kind not in _DECISIVE_EVIDENCE_KINDS
        ):
            raise ValueError(
                "Non-sanitizer validation requires a recognized decisive evidence_kind"
            )
        if self.evidence_kind is not None and self.evidence_kind not in _DECISIVE_EVIDENCE_KINDS:
            raise ValueError("Validation evidence_kind is not recognized as decisive")
        return self

    @property
    def required_reproductions(self) -> int:
        return self.minimum_reproductions or self.repeats


class ValidationManifest(StrictModel):
    schema_version: Literal[1] = 1
    commands: list[ValidationCommandSpec] = Field(default_factory=list)

    @classmethod
    def load(cls, path: str | Path) -> ValidationManifest:
        source = Path(path).expanduser().resolve()
        if not source.is_file():
            raise ProofPreflightError(
                f"Validation manifest does not exist: {source}",
                missing=("validation_manifest",),
            )
        try:
            return cast(
                ValidationManifest,
                cls.model_validate_json(source.read_text(encoding="utf-8")),
            )
        except Exception as exc:
            raise ProofPreflightError(
                f"Invalid validation manifest {source}: {exc}",
                missing=("valid_validation_manifest",),
            ) from exc

    def match(
        self,
        candidate: Candidate,
        obligation: Obligation,
        action_template: str,
    ) -> ValidationCommandSpec | None:
        matches = [
            spec
            for spec in self.commands
            if spec.action_template == action_template
            and spec.obligation_predicate == obligation.predicate
            and spec.candidate_mechanism
            in {
                None,
                candidate.suspected_mechanism,
            }
        ]
        if not matches:
            return None
        return sorted(
            matches,
            key=lambda spec: (
                spec.candidate_mechanism is None,
                spec.name,
            ),
        )[0]


@dataclass(frozen=True)
class CrashSite:
    """Where a heap overflow must be reported to count for one candidate.

    A sanitizer report only supports a candidate when it says that the
    candidate's write overflowed the candidate's allocation. A crash anywhere
    else, such as in the harness or in another function, is a different bug or
    no bug at all.
    """

    function: str
    # The source file as the sanitizer prints it, which is its sandbox path.
    source_path: str
    write_lines: frozenset[int]
    allocation_lines: frozenset[int]


@dataclass(frozen=True)
class ValidationRequest:
    snapshot_id: str
    candidate_id: str
    command: tuple[str, ...]
    cwd: Path
    repeats: int = 1
    timeout_seconds: int = 300
    environment_digest: str = ""
    metadata: dict[str, object] = field(default_factory=dict)
    success_condition: SuccessCondition = "sanitizer"
    output_regex: str | None = None
    evidence_kind: str | None = None
    required_reproductions: int = 1
    # When set, a sanitizer report counts only if it is at this site, and the
    # report is read from a file that ASan writes, never from what the command
    # prints: the target could print text that looks like a report.
    crash_site: CrashSite | None = None
    # When set, a crash is recorded under this kind instead of a decisive one
    # such as "sanitizer_crash". Used for runs whose crash confirms nothing.
    record_crash_as: str = ""


class RunnerAsSandbox:
    """Lets code written for a sandbox run its commands through a CommandRunner.

    ``link_with_project`` and ``read_crash_input`` only call ``exec``.
    """

    def __init__(self, runner: CommandRunner, cwd: Path):
        self.runner = runner
        self.cwd = cwd

    def exec(self, command: list[str], timeout: int) -> ExecResult:
        result = self.runner.run(command, cwd=self.cwd, timeout=timeout)
        return ExecResult(
            exit_code=result.exit_code,
            stdout=result.stdout,
            stderr=result.stderr,
            timed_out=result.timed_out,
        )


def link_in_sandbox(
    runner: CommandRunner,
    command: list[str],
    *,
    repo_root: Path,
    target_file: str,
    object_flags: list[str],
    timeout: int,
) -> ExecResult:
    """Build with clang; add the project's other source files if the link needs them."""
    return link_with_project(
        # Not a full SandboxInstance: link_with_project only calls exec().
        cast(SandboxInstance, RunnerAsSandbox(runner, repo_root)),
        command,
        target_file=target_file,
        c_compiler="clang",
        object_flags=object_flags,
        timeout=timeout,
    )


@dataclass(frozen=True)
class ValidationResult:
    evidence: Evidence
    runs: int
    reproductions: int


@dataclass(frozen=True)
class HarnessPreparationResult:
    command: tuple[str, ...]
    evidence: Evidence
    succeeded: bool
    error: str | None = None


class TemplateHarnessBackend:
    """Materialize, compile, and provenance-track a bounded harness template."""

    def __init__(self, runner: CommandRunner, store: ProofStore):
        if not runner.sandboxed:
            raise ProofPreflightError(
                "Template harnesses require a sandboxed command runner",
                missing=("sandboxed_validation_runner",),
            )
        if not callable(getattr(runner, "write_file", None)):
            raise ProofPreflightError(
                "The validation sandbox cannot materialize harness files",
                missing=("sandbox_scratch_write",),
            )
        self.runner = runner
        self.store = store

    def prepare(
        self,
        *,
        snapshot_id: str,
        candidate_id: str,
        spec: HarnessTemplateSpec,
        repo_root: Path,
        timeout_seconds: int,
        link_project: bool = False,
    ) -> HarnessPreparationResult:
        source = _default_libfuzzer_template(spec.target_function, spec.signature)
        digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
        harness_path = f"/scratch/clearwing-harness-{digest[:12]}.c"
        binary_path = f"/scratch/clearwing-harness-{digest[:12]}"
        self.runner.write_file(harness_path, source.encode("utf-8"))
        source_uri, source_digest = self.store.store_artifact(
            source,
            media_type="text/x-c",
            name="generated-harness.c",
            metadata={
                "candidate_id": candidate_id,
                "target_function": spec.target_function,
                "signature": spec.signature,
            },
        )
        # The same flags as every other fuzz binary in sourcehunt.
        command = ["clang", *fuzz_binary_flags(), harness_path]
        for directory in spec.include_dirs:
            command.extend(["-I", self.runner.map_path((repo_root / directory).resolve())])
        command.extend(
            self.runner.map_path((repo_root / path).resolve()) for path in spec.source_files
        )
        command.extend(spec.extra_compile_args)
        command.extend(["-o", binary_path])
        result: CommandResult | ExecResult
        if link_project and len(spec.source_files) == 1:
            # The target file may call functions defined in other files.
            result = link_in_sandbox(
                self.runner,
                command,
                repo_root=repo_root,
                target_file=spec.source_files[0],
                object_flags=fuzz_object_flags(),
                timeout=timeout_seconds,
            )
        else:
            result = self.runner.run(
                command,
                cwd=repo_root,
                timeout=timeout_seconds,
            )
        compile_output = f"{result.stdout}\n{result.stderr}"
        output_uri, output_digest = self.store.store_artifact(
            compile_output,
            media_type="text/plain",
            name="harness-build.txt",
            metadata={"candidate_id": candidate_id, "command": command},
        )
        succeeded = result.exit_code == 0 and not result.timed_out
        evidence = Evidence(
            snapshot_id=snapshot_id,
            kind="harness_build" if succeeded else "harness_build_failure",
            artifact_uri=output_uri,
            artifact_digest=output_digest,
            observations=[
                {
                    "exit_code": result.exit_code,
                    "timed_out": result.timed_out,
                    "harness_source_uri": source_uri,
                    "harness_source_digest": source_digest,
                    "target_function": spec.target_function,
                }
            ],
            provenance=Provenance(
                producer="template-harness-backend",
                producer_version="1",
                command=command,
                environment_digest=self.runner.identity,
            ),
            reliability={
                "template": "default-libfuzzer",
                "generated": True,
                "compile_succeeded": succeeded,
                "scope": "harness construction only; no vulnerability claim",
            },
        )
        self.store.append(evidence)
        run_command = (
            binary_path,
            f"-max_total_time={spec.duration_seconds}",
            f"-timeout={max(10, spec.duration_seconds // 2)}",
            "-error_exitcode=77",
            "-print_final_stats=1",
        )
        return HarnessPreparationResult(
            command=run_command,
            evidence=evidence,
            succeeded=succeeded,
            error=(None if succeeded else "generated harness did not compile"),
        )


class SanitizerValidationBackend:
    """Run an existing harness/integration command in an isolated backend."""

    def __init__(self, runner: CommandRunner, store: ProofStore):
        if not runner.sandboxed:
            raise ProofPreflightError(
                "Dynamic proof validation requires a sandboxed command runner",
                missing=("sandboxed_validation_runner",),
            )
        self.runner = runner
        self.store = store

    def validate(self, request: ValidationRequest) -> ValidationResult:
        if not request.command:
            raise ValueError("Validation command cannot be empty")
        observations: list[dict[str, object]] = []
        reproductions = 0
        combined = ""
        signatures: set[str] = set()
        for attempt in range(1, max(1, request.repeats) + 1):
            if request.crash_site is None:
                result = self.runner.run(
                    request.command,
                    cwd=request.cwd,
                    timeout=request.timeout_seconds,
                )
                output = f"{result.stdout}\n{result.stderr}"
                report = output
            else:
                result, report = self._run_with_sanitizer_log(request)
                output = f"{result.stdout}\n{result.stderr}\n--- sanitizer log file ---\n{report}"
            combined += f"\n--- attempt {attempt} ---\n{output}"
            signature = _sanitizer_signature(report)
            observation: dict[str, object] = {
                "attempt": attempt,
                "exit_code": result.exit_code,
                "timed_out": result.timed_out,
                "sanitizer_signature": signature,
            }
            if request.crash_site is not None:
                at_site = heap_overflow_is_at_site(report, request.crash_site)
                observation["at_crash_site"] = at_site
                if not at_site:
                    # Keep what was seen, but do not count it for this candidate.
                    signature = ""
            if signature:
                reproductions += 1
                signatures.add(signature)
            observations.append(observation)
        uri, digest = self.store.store_artifact(
            combined,
            media_type="text/plain",
            name="dynamic-validation.txt",
            metadata={
                "candidate_id": request.candidate_id,
                "command": list(request.command),
            },
        )
        evidence_kind = _evidence_kind(signatures)
        if request.record_crash_as and evidence_kind != "runtime_execution":
            evidence_kind = request.record_crash_as
        evidence = Evidence(
            snapshot_id=request.snapshot_id,
            kind=evidence_kind,
            artifact_uri=uri,
            artifact_digest=digest,
            observations=observations,
            provenance=Provenance(
                producer="sanitizer-validation-backend",
                producer_version="1",
                command=list(request.command),
                environment_digest=(request.environment_digest or self.runner.identity),
            ),
            reliability={
                "runs": max(1, request.repeats),
                "reproductions": reproductions,
                "stable": reproductions == max(1, request.repeats),
                "scope": "runtime behavior only; does not establish attacker reachability",
                **request.metadata,
            },
        )
        self.store.append(evidence)
        return ValidationResult(
            evidence=evidence,
            runs=max(1, request.repeats),
            reproductions=reproductions,
        )

    def _run_with_sanitizer_log(self, request: ValidationRequest) -> tuple[CommandResult, str]:
        """Run the command once; return its result and what ASan wrote to its log file."""
        # New for every run, and not something the target's source can contain.
        log_path = f"/scratch/clearwing-sanitizer-{secrets.token_hex(16)}"
        result = self.runner.run(
            ["sh", "-c", _RUN_WITH_SANITIZER_LOG, "sh", log_path, *request.command],
            cwd=request.cwd,
            timeout=request.timeout_seconds,
        )
        log = self.runner.run(
            ["sh", "-c", _READ_SANITIZER_LOG, "sh", log_path],
            cwd=request.cwd,
            timeout=60,
        )
        return result, log.stdout


class CommandValidationBackend:
    """Execute a typed differential, integration, or bounded-load check."""

    def __init__(self, runner: CommandRunner, store: ProofStore):
        if not runner.sandboxed:
            raise ProofPreflightError(
                "Dynamic proof validation requires a sandboxed command runner",
                missing=("sandboxed_validation_runner",),
            )
        self.runner = runner
        self.store = store

    def validate(self, request: ValidationRequest) -> ValidationResult:
        if not request.command:
            raise ValueError("Validation command cannot be empty")
        if request.success_condition == "output_regex" and not request.output_regex:
            raise ValueError("output_regex success requires a pattern")
        observations: list[dict[str, object]] = []
        reproductions = 0
        combined = ""
        for attempt in range(1, max(1, request.repeats) + 1):
            result = self.runner.run(
                request.command,
                cwd=request.cwd,
                timeout=request.timeout_seconds,
            )
            output = f"{result.stdout}\n{result.stderr}"
            combined += f"\n--- attempt {attempt} ---\n{output}"
            matched = _condition_matched(
                request.success_condition,
                result.exit_code,
                output,
                request.output_regex,
            )
            reproductions += int(matched)
            observations.append(
                {
                    "attempt": attempt,
                    "exit_code": result.exit_code,
                    "timed_out": result.timed_out,
                    "success_condition_matched": matched,
                }
            )
        succeeded = reproductions >= request.required_reproductions
        uri, digest = self.store.store_artifact(
            combined,
            media_type="text/plain",
            name="dynamic-validation.txt",
            metadata={
                "candidate_id": request.candidate_id,
                "command": list(request.command),
            },
        )
        evidence = Evidence(
            snapshot_id=request.snapshot_id,
            kind=(
                request.evidence_kind or "runtime_execution" if succeeded else "runtime_execution"
            ),
            artifact_uri=uri,
            artifact_digest=digest,
            observations=observations,
            provenance=Provenance(
                producer="command-validation-backend",
                producer_version="1",
                command=list(request.command),
                environment_digest=(request.environment_digest or self.runner.identity),
            ),
            reliability={
                "runs": max(1, request.repeats),
                "reproductions": reproductions,
                "required_reproductions": request.required_reproductions,
                "stable": reproductions == max(1, request.repeats),
                "scope": (
                    "bounded runtime behavior only; reachability and threat-model "
                    "claims require separate evidence"
                ),
                **request.metadata,
            },
        )
        self.store.append(evidence)
        return ValidationResult(
            evidence=evidence,
            runs=max(1, request.repeats),
            reproductions=reproductions,
        )


def _sanitizer_signature(output: str) -> str:
    patterns = (
        ("heap-buffer-overflow", r"AddressSanitizer: heap-buffer-overflow"),
        ("stack-buffer-overflow", r"AddressSanitizer: stack-buffer-overflow"),
        ("global-buffer-overflow", r"AddressSanitizer: global-buffer-overflow"),
        ("use-after-free", r"AddressSanitizer: heap-use-after-free"),
        ("double-free", r"AddressSanitizer: attempting double-free"),
        ("undefined-behavior", r"(?:UndefinedBehaviorSanitizer|runtime error:)"),
        ("memory-sanitizer", r"MemorySanitizer:"),
        ("thread-sanitizer", r"ThreadSanitizer:"),
    )
    for name, pattern in patterns:
        if re.search(pattern, output, re.IGNORECASE):
            return name
    return ""


# One symbolized stack frame: "#1 0x4c3a2b in parse_packet /workspace/main.c:17:5".
# A frame without debug info, such as ASan's own memcpy, ends in
# "(/path/to/binary+0x1234)" instead of a file and line, and does not match.
_SOURCE_FRAME = re.compile(
    r"^#\d+ 0x[0-9a-f]+ in (?P<function>.+) (?P<file>/[^\s:]+):(?P<line>\d+)"
)


# The start of every ASan report: "==1234==ERROR: AddressSanitizer: <kind> ...".
_REPORT_HEADER = re.compile(r"^==\d+==ERROR: AddressSanitizer: ", re.MULTILINE)


def _first_source_frame(report_lines: list[str], heading: str) -> re.Match[str] | None:
    """Return the innermost frame with a source line in the stack under ``heading``."""
    for index, line in enumerate(report_lines):
        if not re.match(heading, line.strip()):
            continue
        for frame_line in report_lines[index + 1 :]:
            frame_line = frame_line.strip()
            if not frame_line.startswith("#"):
                return None
            frame = _SOURCE_FRAME.match(frame_line)
            if frame is not None:
                return frame
        return None
    return None


def _frame_is_at(frame: re.Match[str] | None, site: CrashSite, lines: frozenset[int]) -> bool:
    if frame is None:
        return False
    # A C++ frame is printed with its parameter list: "decode(char const*)".
    function = frame["function"].split("(")[0]
    return (
        function == site.function
        and frame["file"] == site.source_path
        and int(frame["line"]) in lines
    )


def heap_overflow_is_at_site(report: str, site: CrashSite) -> bool:
    """Return whether ASan reports the site's write overflowing the site's allocation.

    Both stacks in the report are checked. The write stack shows which
    statement went out of bounds. The allocation stack shows which object it
    overflowed, so an overflow of the harness's own input buffer is rejected
    even when the faulting statement is in the target function.
    """
    # One run can hold several reports. Each is judged alone, so the write of
    # one report and the allocation of another never add up to a match.
    # Splitting gives the text before the first report, then one piece per
    # report, each starting with its kind.
    return any(_one_report_is_at_site(block, site) for block in _REPORT_HEADER.split(report)[1:])


def _one_report_is_at_site(report: str, site: CrashSite) -> bool:
    """Judge one report, given as its text after "ERROR: AddressSanitizer: "."""
    if not report.startswith("heap-buffer-overflow"):
        return False
    report_lines = report.splitlines()
    write = _first_source_frame(report_lines, r"WRITE of size \d+")
    allocation = _first_source_frame(report_lines, r"allocated by thread")
    return _frame_is_at(write, site, site.write_lines) and _frame_is_at(
        allocation, site, site.allocation_lines
    )


def _evidence_kind(signatures: set[str]) -> str:
    if "use-after-free" in signatures or "double-free" in signatures:
        return "sanitizer_uaf"
    if "thread-sanitizer" in signatures:
        return "race_detector_violation"
    if signatures:
        return "sanitizer_crash"
    return "runtime_execution"


def _condition_matched(
    condition: SuccessCondition,
    exit_code: int,
    output: str,
    output_regex: str | None,
) -> bool:
    if condition == "sanitizer":
        return bool(_sanitizer_signature(output))
    if condition == "exit_zero":
        return exit_code == 0
    if condition == "exit_nonzero":
        return exit_code != 0
    if condition == "output_regex" and output_regex:
        return re.search(output_regex, output, re.MULTILINE) is not None
    return False
