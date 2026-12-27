"""Self-witness: a crash derived from the candidate, counted only where it is sound.

These tests need no Docker; the sandbox is scripted. The same behaviour with
real clang, ASan and libFuzzer is in test_sourcehunt_proof_self_witness_integration.py.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path

import pytest

from clearwing.eval.proof_flow import GroundTruth, ProofFunnel, inspect_proof_session
from clearwing.sourcehunt.proof import (
    Candidate,
    Evidence,
    EvidencePolicy,
    Fact,
    ProofRunConfig,
    ProofStore,
    Provenance,
    SourceLocation,
    learning,
    validation,
)
from clearwing.sourcehunt.proof import engine as proof_engine
from clearwing.sourcehunt.proof.extractors import CommandResult, ProofPreflightError
from clearwing.sourcehunt.proof.plans import ProofPlanRegistry
from clearwing.sourcehunt.proof.validation import (
    _READ_SANITIZER_LOG,
    _RUN_WITH_SANITIZER_LOG,
    CONTROL_RUN_CRASH,
    DIRECT_CALL_CRASH,
    CrashSite,
    HarnessTemplateSpec,
    SanitizerValidationBackend,
    TemplateHarnessBackend,
    ValidationRequest,
    _sanitizer_signature,
    heap_overflow_is_at_site,
)
from clearwing.sourcehunt.proof.witness import (
    WITNESS_MECHANISM,
    NoWitness,
    derive_witness,
    run_witness,
)
from clearwing.sourcehunt.runner import SourceHuntRunner
from clearwing.ui.commands import sourcehunt as sourcehunt_command

SNAPSHOT = "snapshot-1"

# What Debian clang 14 ASan printed for the heap-overflow fixture, shortened.
# Frame #0 of each stack is ASan's own interceptor and has no source line.
ASAN_REPORT = """\
==55==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6060000000c0 at pc 0x4dafca
WRITE of size 109 at 0x6060000000c0 thread T0
    #0 0x4dafc9 in __asan_memcpy (/scratch/harness+0x4dafc9) (BuildId: c04e5e5c)
    #1 0x516a22 in parse_packet /workspace/main.c:17:5
    #2 0x516965 in LLVMFuzzerTestOneInput /scratch/harness.c:8:5
    #3 0x43f2e3 in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) (/scratch/harness+0x43f2e3)

0x6060000000c0 is located 0 bytes to the right of 64-byte region [0x606000000080,0x6060000000c0)
allocated by thread T0 here:
    #0 0x4dbbee in malloc (/scratch/harness+0x4dbbee) (BuildId: c04e5e5c)
    #1 0x5169f1 in parse_packet /workspace/main.c:15:19
    #2 0x516965 in LLVMFuzzerTestOneInput /scratch/harness.c:8:5

SUMMARY: AddressSanitizer: heap-buffer-overflow (/scratch/harness+0x4dafc9) in __asan_memcpy
"""
SITE = CrashSite(
    function="parse_packet",
    source_path="/workspace/main.c",
    write_lines=frozenset({17}),
    allocation_lines=frozenset({15}),
)
# The shell script that gives a file to the program's main, on stdin and as argv[1].
THROUGH_MAIN = '"$1" "$2" < "$2"'


# --- Which sanitizer reports count for a candidate ---------------------------


def test_report_of_the_candidates_write_overflowing_its_allocation_counts() -> None:
    assert heap_overflow_is_at_site(ASAN_REPORT, SITE)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        # The write is in another function.
        ("in parse_packet /workspace/main.c:17:5", "in copy_frame /workspace/main.c:17:5"),
        # The write is in a function of the same name in another file.
        ("in parse_packet /workspace/main.c:17:5", "in parse_packet /workspace/other.c:17:5"),
        # The write is in the right function but is not the candidate's statement.
        ("in parse_packet /workspace/main.c:17:5", "in parse_packet /workspace/main.c:19:5"),
        # The function read past its input. That is the harness's buffer.
        ("WRITE of size 109", "READ of size 109"),
        # The overflowed object was allocated by the harness, not by the candidate.
        (
            "in parse_packet /workspace/main.c:15:19",
            "in LLVMFuzzerTestOneInput /scratch/harness.c:6:17",
        ),
        # A different kind of error at the same place.
        ("heap-buffer-overflow on address", "stack-buffer-overflow on address"),
    ],
    ids=[
        "other-function",
        "other-file",
        "other-line",
        "read-not-write",
        "allocated-elsewhere",
        "other-error",
    ],
)
def test_report_that_is_not_at_the_crash_site_is_rejected(old: str, new: str) -> None:
    assert old in ASAN_REPORT

    assert not heap_overflow_is_at_site(ASAN_REPORT.replace(old, new), SITE)


def test_report_without_source_lines_is_rejected() -> None:
    # Without a symbolizer no frame names a function, so nothing can be attributed.
    unsymbolized = "\n".join(
        line for line in ASAN_REPORT.splitlines() if "/workspace/main.c" not in line
    )

    assert not heap_overflow_is_at_site(unsymbolized, SITE)


def test_two_reports_are_not_added_up_to_one_at_the_crash_site() -> None:
    # With halt_on_error=0 one run can print several reports. Here the first
    # has the candidate's write but another allocation, and the second has
    # the candidate's allocation but another write.
    write_only = ASAN_REPORT.replace(
        "in parse_packet /workspace/main.c:15:19", "in make_buffer /workspace/main.c:40:12"
    )
    allocation_only = ASAN_REPORT.replace(
        "in parse_packet /workspace/main.c:17:5", "in copy_tail /workspace/main.c:52:5"
    )

    assert not heap_overflow_is_at_site(write_only, SITE)
    assert not heap_overflow_is_at_site(allocation_only, SITE)
    assert not heap_overflow_is_at_site(write_only + allocation_only, SITE)
    # A second report does not hide one that is at the site.
    assert heap_overflow_is_at_site(write_only + ASAN_REPORT, SITE)
    assert heap_overflow_is_at_site(ASAN_REPORT + allocation_only, SITE)


@pytest.mark.parametrize(
    "output",
    [
        "Segmentation fault (core dumped)",
        "AddressSanitizer:DEADLYSIGNAL\n==7==ERROR: AddressSanitizer: SEGV on unknown address",
    ],
)
def test_startup_crash_without_a_memory_error_report_is_never_evidence(
    tmp_path: Path, output: str
) -> None:
    # A binary built without -no-pie died like this at startup in about one
    # run in four. That is not a crash in the target.
    assert _sanitizer_signature(output) == ""

    result = SanitizerValidationBackend(
        _FixedOutputRunner(139, output), ProofStore(tmp_path)
    ).validate(
        ValidationRequest(
            snapshot_id=SNAPSHOT,
            candidate_id="candidate-1",
            command=("./harness",),
            cwd=tmp_path,
        )
    )

    assert result.reproductions == 0
    assert result.evidence.kind == "runtime_execution"


def test_backend_does_not_count_a_crash_away_from_the_requested_site(tmp_path: Path) -> None:
    elsewhere = ASAN_REPORT.replace("in parse_packet /workspace/main.c:17:5", "in helper /x.c:1")
    request = ValidationRequest(
        snapshot_id=SNAPSHOT,
        candidate_id="candidate-1",
        command=("./harness",),
        cwd=tmp_path,
        crash_site=SITE,
    )

    rejected = SanitizerValidationBackend(
        _FixedOutputRunner(1, "", log=elsewhere), ProofStore(tmp_path / "rejected")
    ).validate(request)
    accepted = SanitizerValidationBackend(
        _FixedOutputRunner(1, "", log=ASAN_REPORT), ProofStore(tmp_path / "accepted")
    ).validate(request)

    assert rejected.reproductions == 0
    assert rejected.evidence.kind == "runtime_execution"
    assert rejected.evidence.observations[0]["at_crash_site"] is False
    assert accepted.reproductions == 1
    assert accepted.evidence.kind == "sanitizer_crash"
    # The stored artifact still holds the report that was judged.
    stored = ProofStore(tmp_path / "accepted").read_artifact(accepted.evidence.artifact_digest)
    assert b"in parse_packet /workspace/main.c:17:5" in stored


def test_report_printed_by_the_target_is_not_read_as_the_sanitizer_report(tmp_path: Path) -> None:
    # The target can print anything, including text shaped like an ASan
    # report. Only the log file that ASan itself writes is judged.
    request = ValidationRequest(
        snapshot_id=SNAPSHOT,
        candidate_id="candidate-1",
        command=("./program",),
        cwd=tmp_path,
        crash_site=SITE,
    )
    runner = _FixedOutputRunner(134, ASAN_REPORT, log="")

    result = SanitizerValidationBackend(runner, ProofStore(tmp_path)).validate(request)

    assert result.reproductions == 0
    assert result.evidence.kind == "runtime_execution"
    assert result.evidence.observations[0]["sanitizer_signature"] == ""
    # The command ran with ASan sent to a file under a name made up for this run.
    run, read = runner.commands
    assert run[-1] == "./program"
    assert run[4].startswith("/scratch/clearwing-sanitizer-") and run[4] == read[4]
    assert "log_path=$1" in run[2] and "${ASAN_OPTIONS:+$ASAN_OPTIONS:}" in run[2]


def test_every_run_gets_a_new_sanitizer_log_name(tmp_path: Path) -> None:
    request = ValidationRequest(
        snapshot_id=SNAPSHOT,
        candidate_id="candidate-1",
        command=("./program",),
        cwd=tmp_path,
        repeats=3,
        crash_site=SITE,
    )
    runner = _FixedOutputRunner(1, "", log=ASAN_REPORT)

    SanitizerValidationBackend(runner, ProofStore(tmp_path)).validate(request)

    assert len({command[4] for command in runner.commands}) == 3


@pytest.mark.parametrize(
    ("report", "decisive_kind"),
    [
        (ASAN_REPORT, "sanitizer_crash"),
        ("==7==ERROR: AddressSanitizer: heap-use-after-free on address 0x1", "sanitizer_uaf"),
    ],
    ids=["overflow", "use-after-free"],
)
@pytest.mark.parametrize("record_crash_as", [DIRECT_CALL_CRASH, CONTROL_RUN_CRASH])
def test_crash_in_a_run_that_confirms_nothing_never_gets_a_decisive_kind(
    tmp_path: Path, report: str, decisive_kind: str, record_crash_as: str
) -> None:
    def kind(**options: object) -> str:
        request = ValidationRequest(
            snapshot_id=SNAPSHOT,
            candidate_id="candidate-1",
            command=("./harness",),
            cwd=tmp_path,
            **options,  # type: ignore[arg-type]
        )
        store = ProofStore(tmp_path / str(len(options)))
        return (
            SanitizerValidationBackend(_FixedOutputRunner(1, report), store)
            .validate(request)
            .evidence.kind
        )

    assert kind() == decisive_kind
    assert kind(record_crash_as=record_crash_as) == record_crash_as


def test_run_without_a_crash_keeps_its_kind_whatever_a_crash_would_be_recorded_as(
    tmp_path: Path,
) -> None:
    request = ValidationRequest(
        snapshot_id=SNAPSHOT,
        candidate_id="candidate-1",
        command=("./harness",),
        cwd=tmp_path,
        record_crash_as=DIRECT_CALL_CRASH,
    )

    backend = SanitizerValidationBackend(_FixedOutputRunner(0, "ok"), ProofStore(tmp_path))

    assert backend.validate(request).evidence.kind == "runtime_execution"


@pytest.mark.parametrize("kind", [DIRECT_CALL_CRASH, CONTROL_RUN_CRASH])
def test_nothing_reads_a_crash_that_confirms_nothing_as_a_confirmed_crash(kind: str) -> None:
    evidence = Evidence(
        snapshot_id=SNAPSHOT,
        kind=kind,
        provenance=Provenance(producer="test"),
    )

    # Certificates: not runtime evidence, and not the decisive kind of any plan.
    policy = EvidencePolicy()
    assert not policy.accepts("runtime_confirms_unsafe_memory_access", evidence)
    assert not policy.accepts("concrete_trigger_satisfies_path", evidence, runtime_only=True)
    assert all(
        kind not in plan.decisive_evidence_kinds for plan in ProofPlanRegistry().plans.values()
    )
    # Learning profiles and manifests.
    assert kind not in learning._DECISIVE_EVIDENCE_KINDS
    assert kind not in validation._DECISIVE_EVIDENCE_KINDS


@pytest.mark.parametrize("link_project", [False, True])
def test_template_harness_adds_the_project_sources_only_when_asked(
    tmp_path: Path, link_project: bool
) -> None:
    (tmp_path / "main.c").write_text("int parse_packet(const char *b, unsigned long n);\n")
    runner = _ScriptedRunner(tmp_path, missing_symbol="packet_tag")

    result = TemplateHarnessBackend(runner, ProofStore(tmp_path / "session")).prepare(
        snapshot_id=SNAPSHOT,
        candidate_id="candidate-1",
        spec=HarnessTemplateSpec(target_function="parse_packet", source_files=["main.c"]),
        repo_root=tmp_path,
        timeout_seconds=30,
        link_project=link_project,
    )

    builds = [command for command in runner.commands if command[0] == "clang"]
    assert result.succeeded is link_project
    if link_project:
        first, second = builds
        assert second[:-2] == first
        assert second[-2].endswith("/libproject.a")
    else:
        assert len(builds) == 1


# --- Deriving the experiment from the candidate ------------------------------


@pytest.mark.parametrize(
    ("function_type", "declaration"),
    [
        (
            "int (const uint8_t *, size_t)",
            "extern int parse_packet(const unsigned char *data, size_t size);",
        ),
        (
            "int (const unsigned char *, size_t)",
            "extern int parse_packet(const unsigned char *data, size_t size);",
        ),
        (
            "int (const char *, size_t)",
            "extern int parse_packet(const char *data, size_t size);",
        ),
        ("int (const char *)", "extern int parse_packet(const char *s);"),
    ],
)
def test_supported_signature_gets_a_harness_that_declares_it_exactly(
    tmp_path: Path, function_type: str, declaration: str
) -> None:
    candidate, facts = _candidate_and_facts(function_type=function_type)
    runner = _ScriptedRunner(tmp_path)

    plan = derive_witness(candidate, facts, _compile_commands(tmp_path), tmp_path, runner)
    TemplateHarnessBackend(runner, ProofStore(tmp_path / "session")).prepare(
        snapshot_id=SNAPSHOT,
        candidate_id=candidate.logical_id,
        spec=plan.harness,
        repo_root=tmp_path,
        timeout_seconds=30,
    )

    harness_source = next(iter(runner.files.values())).decode("utf-8")
    assert declaration in harness_source
    assert plan.harness.source_files == ["main.c"]
    assert plan.harness.include_dirs == ["include"]
    assert plan.crash_site == SITE


def test_file_with_main_is_also_built_as_its_own_program(tmp_path: Path) -> None:
    candidate, facts = _candidate_and_facts(with_main=True)

    plan = derive_witness(
        candidate, facts, _compile_commands(tmp_path), tmp_path, _ScriptedRunner(tmp_path)
    )

    # The harness build must not keep the target's main; the program build must.
    assert "-Dmain=clearwing_witness_target_main" in plan.harness.extra_compile_args
    assert "-DMODE=1" in plan.harness.extra_compile_args
    assert plan.program_build is not None
    assert "-fsanitize=address,undefined" in plan.program_build
    assert "-no-pie" in plan.program_build
    assert "-I/workspace/include" in plan.program_build
    assert "-DMODE=1" in plan.program_build
    assert "/workspace/main.c" in plan.program_build
    assert not any(argument.startswith("-Dmain") for argument in plan.program_build)


def test_file_without_main_has_no_program_to_confirm_through(tmp_path: Path) -> None:
    candidate, facts = _candidate_and_facts(with_main=False)

    plan = derive_witness(
        candidate, facts, _compile_commands(tmp_path), tmp_path, _ScriptedRunner(tmp_path)
    )

    assert plan.program_build is None
    assert plan.harness.extra_compile_args == ["-DMODE=1"]


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"function_type": "int (const struct packet *)"}, "not .bytes, length. or a C string"),
        ({"function_type": "int (const char *, int)"}, "not .bytes, length. or a C string"),
        ({"function_type": "int (int, const char *, size_t)"}, "not .bytes, length. or a C string"),
        ({"function_type": "int (char *, size_t)"}, "not .bytes, length. or a C string"),
        ({"function_type": "int (const char *, ...)"}, "not .bytes, length. or a C string"),
        ({"function_type": "void (const char *, size_t)"}, "returns 'void'"),
        ({"function_type": "struct result (const char *, size_t)"}, "returns 'struct result'"),
        ({"function_type": "int (void (*)(int), size_t)"}, "cannot read the function type"),
        ({"function_type": ""}, "cannot read the function type"),
        ({"file": "main.cc"}, "is not a C file"),
        ({"mechanism": "parser_extent_boundary_contrast"}, "is not supported"),
        ({"write_line": 40}, "not inside one known function"),
        ({"with_allocation": False}, "no allocation fact and write fact"),
    ],
)
def test_candidate_that_cannot_be_driven_soundly_gets_no_witness(
    tmp_path: Path, changes: dict[str, object], reason: str
) -> None:
    candidate, facts = _candidate_and_facts(**changes)

    with pytest.raises(NoWitness, match=reason):
        derive_witness(
            candidate, facts, _compile_commands(tmp_path), tmp_path, _ScriptedRunner(tmp_path)
        )


def test_two_different_definitions_of_the_function_get_no_witness(tmp_path: Path) -> None:
    candidate, facts = _candidate_and_facts()
    facts.append(
        _fact("function", "parse_packet", 2, predicate="FunctionDecl", type="int (const char *)")
    )

    with pytest.raises(NoWitness, match="not exactly one Clang type"):
        derive_witness(
            candidate, facts, _compile_commands(tmp_path), tmp_path, _ScriptedRunner(tmp_path)
        )


@pytest.mark.parametrize(
    ("arguments", "reason"),
    [
        (None, "no entry in the compilation database"),
        (["clang", "-I", "/usr/include/elsewhere", "-c", "main.c"], "outside the repository"),
    ],
)
def test_build_that_cannot_be_reproduced_in_the_sandbox_gets_no_witness(
    tmp_path: Path, arguments: list[str] | None, reason: str
) -> None:
    candidate, facts = _candidate_and_facts()
    database = _compile_commands(
        tmp_path,
        file="main.c" if arguments else "other.c",
        arguments=arguments or ["clang", "-c", "other.c"],
    )

    with pytest.raises(NoWitness, match=reason):
        derive_witness(candidate, facts, database, tmp_path, _ScriptedRunner(tmp_path))


def test_source_path_with_whitespace_gets_no_witness(tmp_path: Path) -> None:
    # A stack frame is printed as "function file:line" and read by splitting
    # at the space, so such a path could never be matched.
    candidate, facts = _candidate_and_facts(file="my parser/main.c")
    database = _compile_commands(tmp_path, file="my parser/main.c")

    with pytest.raises(NoWitness, match="path not supported"):
        derive_witness(candidate, facts, database, tmp_path, _ScriptedRunner(tmp_path))


def test_source_file_the_sandbox_cannot_see_gets_no_witness(tmp_path: Path) -> None:
    class _NothingMounted(_ScriptedRunner):
        def map_path(self, path: Path) -> str:
            raise ProofPreflightError(f"{path} is outside the mounted repository")

    candidate, facts = _candidate_and_facts()
    runner = _NothingMounted(tmp_path)

    result = run_witness(
        ProofStore(tmp_path / "session"),
        runner,
        candidate,
        facts,
        _compile_commands(tmp_path),
        tmp_path,
    )

    assert not result.proven
    assert "is outside the mounted repository" in result.reason
    assert runner.commands == []


# --- Running the experiment, with the sandbox scripted -----------------------


def test_crash_confirmed_through_main_is_proven_and_keeps_its_input(tmp_path: Path) -> None:
    candidate, facts = _candidate_and_facts()
    store = ProofStore(tmp_path / "session")
    crash_input = b"A" * 109
    runner = _ScriptedRunner(
        tmp_path, crash_input=crash_input, harness_output=ASAN_REPORT, program_output=ASAN_REPORT
    )

    result = run_witness(store, runner, candidate, facts, _compile_commands(tmp_path), tmp_path)

    assert result.proven
    crashes = [
        evidence
        for evidence in store.latest(Evidence).values()
        if evidence.kind in {"sanitizer_crash", DIRECT_CALL_CRASH}
    ]
    assert {evidence.logical_id for evidence in crashes} <= set(result.evidence_ids)
    # The harness run and the run through main are told apart by their kind.
    assert sorted(evidence.kind for evidence in crashes) == [
        DIRECT_CALL_CRASH,
        "sanitizer_crash",
    ]
    assert _funnel(store).dynamic_evidence_acquired
    digest = hashlib.sha256(crash_input).hexdigest()
    for evidence in crashes:
        assert evidence.reliability["crash_input_digest"] == digest
        assert store.read_artifact(evidence.reliability["crash_input_uri"]) == crash_input
    # The bytes replayed are the bytes in the store.
    assert runner.files[f"/scratch/clearwing-witness-{digest[:12]}"] == crash_input


def test_stored_input_is_reused_instead_of_fuzzing_again(tmp_path: Path) -> None:
    candidate, facts = _candidate_and_facts()
    store = ProofStore(tmp_path / "session")
    runner = _ScriptedRunner(tmp_path, harness_output=ASAN_REPORT, program_output=ASAN_REPORT)
    database = _compile_commands(tmp_path)

    first = run_witness(store, runner, candidate, facts, database, tmp_path)
    second = run_witness(store, runner, candidate, facts, database, tmp_path)

    assert first.proven and second.proven
    assert runner.fuzz_runs == 1


def test_crash_only_under_a_direct_call_is_recorded_but_not_proven(tmp_path: Path) -> None:
    candidate, facts = _candidate_and_facts()
    store = ProofStore(tmp_path / "session")
    runner = _ScriptedRunner(tmp_path, harness_output=ASAN_REPORT, program_output="clean exit")

    result = run_witness(store, runner, candidate, facts, _compile_commands(tmp_path), tmp_path)

    assert not result.proven
    assert "when a harness calls it directly" in result.reason
    assert "own main crashed there on that input in only 0/3 runs" in result.reason
    kinds = sorted(evidence.kind for evidence in store.latest(Evidence).values())
    # The two runs without a crash are the control and the run on the input.
    assert kinds == [DIRECT_CALL_CRASH, "harness_build", "runtime_execution", "runtime_execution"]
    # The eval funnel must not report this session as dynamically confirmed.
    assert not _funnel(store).dynamic_evidence_acquired


def test_main_that_crashes_on_an_empty_input_too_is_not_proven(tmp_path: Path) -> None:
    # A main that ignores its input and always calls the function with a bad
    # length crashes at the site whatever it is given. The stored input is
    # then not the cause, so the finding's claim about it would be false.
    candidate, facts = _candidate_and_facts()
    store = ProofStore(tmp_path / "session")
    runner = _ScriptedRunner(
        tmp_path,
        harness_output=ASAN_REPORT,
        program_output=ASAN_REPORT,
        control_output=ASAN_REPORT,
    )

    result = run_witness(store, runner, candidate, facts, _compile_commands(tmp_path), tmp_path)

    assert not result.proven
    assert "reports the write regardless of input" in result.reason
    assert "on an empty input in 3/3 runs" in result.reason
    kinds = sorted(evidence.kind for evidence in store.latest(Evidence).values())
    assert kinds == [CONTROL_RUN_CRASH, DIRECT_CALL_CRASH, "harness_build"]
    assert not _funnel(store).dynamic_evidence_acquired
    # The control was an empty file under a different name of the same length
    # as the input's, and the run on the real input was not needed.
    through_main = [command for command in runner.commands if THROUGH_MAIN in command]
    control_paths = {command[-1] for command in through_main}
    (control_path,) = control_paths
    (input_path,) = (
        path for path in runner.files if path.startswith("/scratch/clearwing-witness-")
    )
    assert runner.files[control_path] == b""
    assert control_path != input_path
    assert len(control_path) == len(input_path)


def test_control_runs_before_the_input_and_both_go_through_main(tmp_path: Path) -> None:
    candidate, facts = _candidate_and_facts()
    store = ProofStore(tmp_path / "session")
    runner = _ScriptedRunner(tmp_path, harness_output=ASAN_REPORT, program_output=ASAN_REPORT)

    result = run_witness(store, runner, candidate, facts, _compile_commands(tmp_path), tmp_path)

    assert result.proven
    assert "An empty input did not." in result.reason
    paths = [command[-1] for command in runner.commands if THROUGH_MAIN in command]
    assert len(paths) == 6
    assert all(path.startswith("/scratch/clearwing-control-") for path in paths[:3])
    assert all(path.startswith("/scratch/clearwing-witness-") for path in paths[3:])


def test_target_that_calls_into_another_file_is_linked_with_the_project(tmp_path: Path) -> None:
    candidate, facts = _candidate_and_facts()
    store = ProofStore(tmp_path / "session")
    runner = _ScriptedRunner(
        tmp_path,
        harness_output=ASAN_REPORT,
        program_output=ASAN_REPORT,
        missing_symbol="packet_tag",
    )

    result = run_witness(store, runner, candidate, facts, _compile_commands(tmp_path), tmp_path)

    assert result.proven
    harness_build, program_build = (command for command in runner.commands if command[-1] == "-lm")
    assert "-fsanitize=fuzzer,address,undefined" in harness_build
    assert "-fsanitize=address,undefined" in program_build
    libraries = [
        command
        for command in runner.commands
        if command[:2] == ["sh", "-c"] and "libproject.a" in command[2]
    ]
    # One library per build: the harness needs libFuzzer's coverage counters
    # in the other files, the plain program must not have them.
    assert "-fsanitize=fuzzer-no-link,address,undefined" in libraries[0]
    assert "-fsanitize=address,undefined" in libraries[1]
    assert harness_build[-2] != program_build[-2]


def test_library_function_without_main_is_recorded_but_not_proven(tmp_path: Path) -> None:
    candidate, facts = _candidate_and_facts(with_main=False)
    store = ProofStore(tmp_path / "session")
    runner = _ScriptedRunner(tmp_path, harness_output=ASAN_REPORT)

    result = run_witness(store, runner, candidate, facts, _compile_commands(tmp_path), tmp_path)

    assert not result.proven
    assert "has no main to confirm it through" in result.reason
    assert not _funnel(store).dynamic_evidence_acquired
    assert not any(THROUGH_MAIN in command for command in runner.commands)


def test_harness_crash_outside_the_target_function_is_not_evidence(tmp_path: Path) -> None:
    candidate, facts = _candidate_and_facts()
    store = ProofStore(tmp_path / "session")
    in_harness = ASAN_REPORT.replace(
        "in parse_packet /workspace/main.c:17:5", "in LLVMFuzzerTestOneInput /scratch/harness.c:8:5"
    )
    runner = _ScriptedRunner(tmp_path, harness_output=in_harness, program_output=ASAN_REPORT)

    result = run_witness(store, runner, candidate, facts, _compile_commands(tmp_path), tmp_path)

    assert not result.proven
    assert "in only 0/3 replays" in result.reason
    assert not any(
        evidence.kind in {"sanitizer_crash", DIRECT_CALL_CRASH}
        for evidence in store.latest(Evidence).values()
    )


def test_fuzzer_that_saves_no_input_gives_no_witness(tmp_path: Path) -> None:
    candidate, facts = _candidate_and_facts()
    store = ProofStore(tmp_path / "session")
    runner = _ScriptedRunner(tmp_path, crash_input=b"")

    result = run_witness(store, runner, candidate, facts, _compile_commands(tmp_path), tmp_path)

    assert not result.proven
    assert "saved no crashing input" in result.reason


def test_unsupported_signature_is_a_reason_not_an_exception(tmp_path: Path) -> None:
    candidate, facts = _candidate_and_facts(function_type="int (const struct packet *)")
    runner = _ScriptedRunner(tmp_path)

    result = run_witness(
        ProofStore(tmp_path / "session"),
        runner,
        candidate,
        facts,
        _compile_commands(tmp_path),
        tmp_path,
    )

    assert not result.proven
    assert result.reason.startswith("no self-witness: parse_packet has the signature")
    assert runner.commands == []


# --- The option is off unless asked for --------------------------------------


def test_self_witness_is_off_by_default(tmp_path: Path) -> None:
    parser = argparse.ArgumentParser(prog="clearwing")
    sourcehunt_command.add_parser(parser.add_subparsers(dest="command"))

    default = parser.parse_args(["sourcehunt", "test-repository"])
    enabled = parser.parse_args(["sourcehunt", "test-repository", "--proof-self-witness"])

    assert default.proof_self_witness is False
    assert enabled.proof_self_witness is True
    assert ProofRunConfig(output_dir=str(tmp_path)).self_witness is False
    runner = SourceHuntRunner(
        repo_url="test-repository",
        local_path=str(tmp_path),
        output_dir=str(tmp_path / "results"),
        enable_calibration=False,
        enable_knowledge_graph=False,
        enable_mechanism_memory=False,
    )
    assert runner._proof_self_witness is False


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [False, True])
async def test_sourcehunt_runner_passes_the_option_to_the_proof_flow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, enabled: bool
) -> None:
    class ConfigCaptured(Exception):
        pass

    captured: list[ProofRunConfig] = []

    def capture(*, config: ProofRunConfig, **_: object) -> None:
        captured.append(config)
        raise ConfigCaptured

    monkeypatch.setattr(proof_engine, "ProofFlowRunner", capture)
    runner = SourceHuntRunner(
        repo_url="test-repository",
        local_path=str(tmp_path),
        output_dir=str(tmp_path / "results"),
        flow="proof",
        proof_self_witness=enabled,
        enable_calibration=False,
        enable_knowledge_graph=False,
        enable_mechanism_memory=False,
    )

    with pytest.raises(ConfigCaptured):
        await runner._arun_proof_flow()

    assert captured[0].self_witness is enabled


# --- Helpers -----------------------------------------------------------------


class _FixedOutputRunner:
    sandboxed = True
    identity = "test-sandbox"

    def __init__(self, exit_code: int, output: str, *, log: str = ""):
        # ``output`` is what the command prints, ``log`` what ASan writes to its file.
        self.result = CommandResult(exit_code, "", output)
        self.log = log
        self.commands: list[list[str]] = []

    def map_path(self, path: Path) -> str:
        return str(path)

    def run(self, arguments: object, *, cwd: Path, timeout: int) -> CommandResult:
        del cwd, timeout
        command = [str(argument) for argument in arguments]  # type: ignore[attr-defined]
        self.commands.append(command)
        if command[:3] == ["sh", "-c", _READ_SANITIZER_LOG]:
            return CommandResult(0, self.log, "")
        return self.result


class _ScriptedRunner:
    """Stands in for the sandbox: every command gets a canned answer."""

    sandboxed = True
    identity = "test-sandbox"

    def __init__(
        self,
        root: Path,
        *,
        crash_input: bytes = b"A" * 100,
        harness_output: str = "",
        program_output: str = "",
        control_output: str = "",
        missing_symbol: str = "",
    ):
        self.root = root
        # When set, a build links only once the project library is added.
        self.missing_symbol = missing_symbol
        self.crash_input = crash_input
        # What ASan writes to its log file when the harness replays the input,
        # when main gets the input, and when main gets the empty control input.
        self.harness_output = harness_output
        self.program_output = program_output
        self.control_output = control_output
        self.logs: dict[str, str] = {}
        self.files: dict[str, bytes] = {}
        self.commands: list[list[str]] = []
        self.fuzz_runs = 0

    def map_path(self, path: Path) -> str:
        return "/workspace/" + path.resolve().relative_to(self.root.resolve()).as_posix()

    def write_file(self, path: str, content: bytes) -> None:
        self.files[path] = content

    def run(self, arguments: object, *, cwd: Path, timeout: int) -> CommandResult:
        del cwd, timeout
        command = [str(argument) for argument in arguments]  # type: ignore[attr-defined]
        self.commands.append(command)
        if command[0] == "clang":
            if self.missing_symbol and not any(a.endswith("/libproject.a") for a in command):
                return CommandResult(1, "", f"undefined reference to `{self.missing_symbol}'")
            return CommandResult(0, "", "")
        if command[:2] == ["sh", "-c"] and "libproject.a" in command[2]:
            return CommandResult(0, "compiled 1 of 1 source files", "")
        prefix = next((a for a in command if a.startswith("-artifact_prefix=")), None)
        if prefix is not None:
            self.fuzz_runs += 1
            if not self.crash_input:
                return CommandResult(0, "", "Done 1000 runs in 20 second(s)")
            saved = prefix.removeprefix("-artifact_prefix=") + "crash-" + "a" * 40
            return CommandResult(77, "", f"Test unit written to {saved}")
        if command[:2] == ["sh", "-c"] and "base64" in command[2]:
            return CommandResult(0, base64.b64encode(self.crash_input).decode("ascii"), "")
        if command[:3] == ["sh", "-c", _RUN_WITH_SANITIZER_LOG]:
            log_path, replayed = command[4], command[5:]
            if THROUGH_MAIN not in replayed:
                self.logs[log_path] = self.harness_output
            elif replayed[-1].startswith("/scratch/clearwing-control-"):
                self.logs[log_path] = self.control_output
            else:
                self.logs[log_path] = self.program_output
            return CommandResult(1, "", "")
        if command[:3] == ["sh", "-c", _READ_SANITIZER_LOG]:
            return CommandResult(0, self.logs.pop(command[4], ""), "")
        raise AssertionError(f"unexpected command: {command}")


def _funnel(store: ProofStore) -> ProofFunnel:
    return inspect_proof_session("session", store.root, GroundTruth()).funnel


def _fact(
    kind: str,
    subject: str,
    line: int,
    *,
    predicate: str = "",
    file: str = "main.c",
    **properties: object,
) -> Fact:
    return Fact(
        snapshot_id=SNAPSHOT,
        kind=kind,
        subject=subject,
        predicate=predicate,
        properties=properties,
        location=SourceLocation(file=file, line=line),
        provenance=Provenance(producer="test"),
    )


def _candidate_and_facts(
    *,
    function_type: str = "int (const char *, size_t)",
    file: str = "main.c",
    mechanism: str = WITNESS_MECHANISM,
    with_main: bool = True,
    with_allocation: bool = True,
    write_line: int = 17,
) -> tuple[Candidate, list[Fact]]:
    """Facts shaped like the ones the extractor emits for the heap-overflow fixture."""
    allocation = _fact("allocation", f"{file}:15", 15, file=file)
    write = _fact("memory_write", f"{file}:{write_line}", write_line, file=file)
    facts = [
        _fact(
            "function", "parse_packet", 14, predicate="FunctionDecl", file=file, type=function_type
        ),
        _fact("function_range", "parse_packet", 14, file=file, start_line=14, end_line=21),
        write,
    ]
    if with_allocation:
        facts.append(allocation)
    if with_main:
        facts.append(_fact("function_range", "main", 23, file=file, start_line=23, end_line=28))
    candidate = Candidate(
        snapshot_id=SNAPSHOT,
        title="Allocation and write extents for frame require a bounds proof",
        invariant_families=["spatial_safety"],
        suspected_mechanism=mechanism,
        fact_ids=[fact.id for fact in facts if fact.kind in {"allocation", "memory_write"}],
        generator="test",
    )
    return candidate, facts


def _compile_commands(
    root: Path,
    *,
    file: str = "main.c",
    arguments: list[str] | None = None,
) -> Path:
    path = root / "compile_commands.json"
    entry = {
        "directory": str(root),
        "file": file,
        "arguments": arguments or ["clang", "-Iinclude", "-DMODE=1", "-c", file],
    }
    path.write_text(json.dumps([entry]), encoding="utf-8")
    return path
