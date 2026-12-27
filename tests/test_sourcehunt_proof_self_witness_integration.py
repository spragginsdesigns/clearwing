"""Self-witness through the real proof flow, with real clang in the sandbox.

Each test runs ``ProofFlowRunner`` on a small C program with a model that
proves everything it is asked and never finds a counterexample, so only the
engine's own gates stand between a candidate and a finding.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest
from test_sourcehunt_proof_soundness import _AgreeableLLM

from clearwing.eval.proof_flow import GroundTruth, inspect_proof_session
from clearwing.sourcehunt.proof import (
    Action,
    Candidate,
    Certificate,
    CertificateKind,
    Evidence,
    Obligation,
    ObligationStatus,
    ProofFlowResult,
    ProofFlowRunner,
    ProofRunConfig,
    ProofStore,
)
from clearwing.sourcehunt.proof.validation import CONTROL_RUN_CRASH, DIRECT_CALL_CRASH
from clearwing.sourcehunt.proof.witness import WITNESS_MECHANISM

HEAP_OVERFLOW_SOURCE = (
    Path(__file__).parent / "fixtures" / "vuln_samples" / "c_heap_overflow" / "main.c"
).read_text(encoding="utf-8")
_TRIGGER = "concrete_trigger_satisfies_path"
_RUNTIME = "runtime_confirms_unsafe_memory_access"


def _docker_available() -> bool:
    try:
        result = subprocess.run(["docker", "info"], capture_output=True, timeout=10)
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


pytestmark = [
    pytest.mark.skipif(not _docker_available(), reason="Docker daemon not available"),
    pytest.mark.integration,
    pytest.mark.asyncio,
]


def _replaced(source: str, old: str, new: str) -> str:
    assert source.count(old) == 1
    return source.replace(old, new)


@pytest.mark.timeout(600)
async def test_heap_overflow_fixture_becomes_a_finding_with_a_replayable_input(
    tmp_path: Path,
) -> None:
    result, store, candidate = await _run_fixture(tmp_path, HEAP_OVERFLOW_SOURCE)

    certificate = _certificate(result, candidate)
    assert certificate.kind == CertificateKind.FINDING
    assert _obligation(store, candidate, _TRIGGER).status == ObligationStatus.PROVEN
    assert _obligation(store, candidate, _RUNTIME).status == ObligationStatus.PROVEN
    crashes = [
        evidence
        for evidence_id in certificate.evidence_ids
        if (evidence := store.get(Evidence, evidence_id)) is not None
        and evidence.kind == "sanitizer_crash"
    ]
    # One run through main answers both obligations; nothing is built or run twice.
    (through_main,) = crashes
    assert "own main" in str(through_main.reliability["entry"])
    kinds = [evidence.kind for evidence in store.latest(Evidence).values()]
    assert kinds.count("harness_build") == 1
    # The same main reported nothing on the empty control input.
    assert CONTROL_RUN_CRASH not in kinds
    assert "An empty input did not." in certificate.model_dump_json()
    for evidence in crashes:
        assert all(observation["at_crash_site"] for observation in evidence.observations)
        crash_input = store.read_artifact(evidence.reliability["crash_input_uri"])
        assert hashlib.sha256(crash_input).hexdigest() == evidence.reliability["crash_input_digest"]
        # The allocation is 64 bytes, so only a longer input can overflow it.
        assert len(crash_input) > 64
    report = store.read_artifact(through_main.artifact_uri).decode("utf-8")
    # The report that was judged is the one ASan wrote to its log file.
    log = report.split("--- sanitizer log file ---")[1]
    assert "in parse_packet /workspace/main.c:17" in log
    assert "in main /workspace/main.c:27" in log
    assert len(result.findings) == 1
    assert _dynamic_evidence_acquired(store)


@pytest.mark.timeout(600)
async def test_report_printed_by_the_target_does_not_become_a_finding(tmp_path: Path) -> None:
    # The function is safe: it never copies more than 64 bytes. On a longer
    # input it prints text shaped like an ASan report of the candidate's write
    # and aborts. The abort makes the fuzzer save the input, and the printed
    # text names the right function, file and lines.
    forging = _replaced(
        HEAP_OVERFLOW_SOURCE,
        "    memcpy(frame, buf, len);\n",
        "    if (len > 64) {\n"
        '        fprintf(stderr, "==1==ERROR: AddressSanitizer: heap-buffer-overflow on 0x1\\n");\n'
        '        fprintf(stderr, "WRITE of size 100 at 0x1 thread T0\\n");\n'
        '        fprintf(stderr, "    #0 0x1 in parse_packet /workspace/main.c:25:5\\n");\n'
        '        fprintf(stderr, "allocated by thread T0 here:\\n");\n'
        '        fprintf(stderr, "    #0 0x1 in parse_packet /workspace/main.c:15:19\\n");\n'
        "        abort();\n"
        "    }\n"
        "    memcpy(frame, buf, len);\n",
    )
    assert forging.splitlines()[24] == "    memcpy(frame, buf, len);"

    result, store, candidate = await _run_fixture(tmp_path, forging)

    assert all(certificate.kind != CertificateKind.FINDING for certificate in result.certificates)
    assert result.findings == []
    trigger = _obligation(store, candidate, _TRIGGER)
    assert trigger.status == ObligationStatus.BLOCKED
    assert "in only 0/3 replays" in str(trigger.blocked_reason)
    replays = [
        evidence
        for evidence in store.latest(Evidence).values()
        if evidence.reliability.get("self_witness_candidate")
    ]
    assert replays
    for evidence in replays:
        assert evidence.kind == "runtime_execution"
        assert not any(observation["at_crash_site"] for observation in evidence.observations)
        # The forged text was printed and kept, and was not what was judged.
        attempts = store.read_artifact(evidence.artifact_uri).decode("utf-8").split("--- attempt ")
        assert len(attempts) == 4
        for attempt in attempts[1:]:
            printed, log = attempt.split("--- sanitizer log file ---")
            assert "in parse_packet /workspace/main.c:25:5" in printed
            assert "heap-buffer-overflow" not in log
    assert not _dynamic_evidence_acquired(store)


@pytest.mark.timeout(600)
@pytest.mark.parametrize(
    ("allocation", "main_body"),
    [
        # A self-test driver: it never reads its input.
        (
            "malloc(64)",
            "    char input[1024];\n"
            "    memset(input, 'A', sizeof(input));\n"
            "    return parse_packet(input, 200);\n",
        ),
        # The data is the name of the file, not what is in it. Any name longer
        # than the allocation overflows, whatever the file holds.
        (
            "malloc(16)",
            "    if (argc < 2) return 0;\n    return parse_packet(argv[1], strlen(argv[1]));\n",
        ),
        # The same, but only names of 33 to 47 characters overflow. The input's
        # name is 39 characters, so a control under a longer name would be
        # turned away by the length check and the input would get the credit.
        (
            "malloc(32)",
            "    if (argc < 2) return 0;\n"
            "    size_t name_length = strlen(argv[1]);\n"
            "    if (name_length >= 48) return 1;\n"
            "    return parse_packet(argv[1], name_length);\n",
        ),
    ],
    ids=["ignores-its-input", "uses-the-file-name-as-data", "only-some-name-lengths-overflow"],
)
async def test_main_that_overflows_whatever_its_input_holds_stays_incomplete(
    tmp_path: Path, allocation: str, main_body: str
) -> None:
    # The overflow is real, but the stored input is not what causes it, so a
    # finding that says "this input crashes the program" would be false.
    function = HEAP_OVERFLOW_SOURCE[: HEAP_OVERFLOW_SOURCE.index("int main(void)")]
    source = (
        _replaced(function, "malloc(64)", allocation)
        + "int main(int argc, char **argv) {\n    (void)argc;\n    (void)argv;\n"
        + main_body
        + "}\n"
    )

    result, store, candidate = await _run_fixture(tmp_path, source)

    certificate = _certificate(result, candidate)
    assert certificate.kind == CertificateKind.INCOMPLETE
    assert result.findings == []
    trigger = _obligation(store, candidate, _TRIGGER)
    assert trigger.status == ObligationStatus.BLOCKED
    assert "reports the write regardless of input" in str(trigger.blocked_reason)
    assert "on an empty input in 3/3 runs" in str(trigger.blocked_reason)
    assert _obligation(store, candidate, _RUNTIME).status != ObligationStatus.PROVEN
    kinds = [evidence.kind for evidence in store.latest(Evidence).values()]
    assert kinds.count(CONTROL_RUN_CRASH) == 1
    assert "sanitizer_crash" not in kinds
    (control,) = (
        evidence
        for evidence in store.latest(Evidence).values()
        if evidence.kind == CONTROL_RUN_CRASH
    )
    assert control.logical_id not in certificate.evidence_ids
    assert not _dynamic_evidence_acquired(store)


@pytest.mark.timeout(900)
async def test_finding_carried_to_a_later_session_keeps_its_crash_input(tmp_path: Path) -> None:
    first, first_store, candidate = await _run_fixture(
        tmp_path, HEAP_OVERFLOW_SOURCE, committed=True
    )
    assert _certificate(first, candidate).kind == CertificateKind.FINDING

    second, second_store, candidate = await _run_fixture(
        tmp_path, HEAP_OVERFLOW_SOURCE, committed=True, previous_session=first_store.root
    )

    certificate = _certificate(second, candidate)
    assert certificate.kind == CertificateKind.FINDING
    assert certificate.carried_from is not None
    assert certificate.carried_from.session_id == first.session_id
    (crash,) = (
        evidence
        for evidence_id in certificate.evidence_ids
        if (evidence := second_store.get(Evidence, evidence_id)) is not None
        and evidence.kind == "sanitizer_crash"
    )
    # The input the finding points to can be read from the session that carries it.
    crash_input = second_store.read_artifact(crash.reliability["crash_input_uri"])
    assert hashlib.sha256(crash_input).hexdigest() == crash.reliability["crash_input_digest"]
    assert crash_input == first_store.read_artifact(crash.reliability["crash_input_uri"])
    # It was copied, not found again: the second session took no action at all.
    assert second_store.latest(Action) == {}


@pytest.mark.timeout(600)
async def test_target_that_calls_into_another_file_still_becomes_a_finding(
    tmp_path: Path,
) -> None:
    # main.c alone does not link: packet_tag() is in tag.c. Both the harness and
    # the program are built with the project's other files.
    caller = _replaced(
        HEAP_OVERFLOW_SOURCE,
        "int parse_packet(const char *buf, size_t len) {\n",
        "int packet_tag(const char *buf, size_t len);\n\n"
        "int parse_packet(const char *buf, size_t len) {\n"
        "    if (packet_tag(buf, len) < 0) return -1;\n",
    )
    helper = (
        "#include <stddef.h>\n\n"
        "int packet_tag(const char *buf, size_t len) {\n"
        "    (void)buf;\n"
        "    return (int)(len & 0xff);\n"
        "}\n"
    )

    result, store, candidate = await _run_fixture(tmp_path, caller, other_files={"tag.c": helper})

    certificate = _certificate(result, candidate)
    assert certificate.kind == CertificateKind.FINDING
    through_main = [
        evidence
        for evidence_id in certificate.evidence_ids
        if (evidence := store.get(Evidence, evidence_id)) is not None
        and evidence.kind == "sanitizer_crash"
    ]
    assert len(through_main) == 1
    assert "own main" in str(through_main[0].reliability["entry"])
    report = store.read_artifact(through_main[0].artifact_uri).decode("utf-8")
    assert "in parse_packet /workspace/main.c" in report
    assert "in main /workspace/main.c" in report


@pytest.mark.timeout(600)
async def test_main_in_another_file_is_not_used_to_confirm_the_crash(tmp_path: Path) -> None:
    # The same vulnerable program, split in two files. It is a real bug, and
    # the honest result is still INCOMPLETE: only a main in the function's own
    # file is taken as the program's entry point.
    function = HEAP_OVERFLOW_SOURCE[: HEAP_OVERFLOW_SOURCE.index("int main(void)")]
    program = (
        "#include <stddef.h>\n#include <unistd.h>\n\n"
        "int parse_packet(const char *buf, size_t len);\n\n"
        + HEAP_OVERFLOW_SOURCE[HEAP_OVERFLOW_SOURCE.index("int main(void)") :]
    )

    result, store, candidate = await _run_fixture(
        tmp_path, program, other_files={"packet.c": function}
    )

    certificate = _certificate(result, candidate)
    assert certificate.kind == CertificateKind.INCOMPLETE
    trigger = _obligation(store, candidate, _TRIGGER)
    assert trigger.status == ObligationStatus.BLOCKED
    assert "/workspace/packet.c has no main to confirm it through" in str(trigger.blocked_reason)
    kinds = [evidence.kind for evidence in store.latest(Evidence).values()]
    assert kinds.count(DIRECT_CALL_CRASH) == 1
    assert "sanitizer_crash" not in kinds
    assert not _dynamic_evidence_acquired(store)


@pytest.mark.timeout(600)
async def test_heap_overflow_fixture_stays_incomplete_without_the_option(tmp_path: Path) -> None:
    result, store, candidate = await _run_fixture(
        tmp_path, HEAP_OVERFLOW_SOURCE, self_witness=False
    )

    certificate = _certificate(result, candidate)
    assert certificate.kind == CertificateKind.INCOMPLETE
    assert "missing decisive evidence: memory-write-v1" in certificate.reason
    assert _obligation(store, candidate, _TRIGGER).status == ObligationStatus.UNKNOWN
    kinds = {evidence.kind for evidence in store.latest(Evidence).values()}
    assert not kinds & {"harness_build", "sanitizer_crash", "runtime_execution"}


@pytest.mark.timeout(600)
async def test_length_check_in_the_function_gives_no_crash_and_no_finding(tmp_path: Path) -> None:
    guarded = _replaced(
        HEAP_OVERFLOW_SOURCE,
        "    memcpy(frame, buf, len);\n",
        "    if (len > 64) {\n        free(frame);\n        return -1;\n    }\n"
        "    memcpy(frame, buf, len);\n",
    )

    result, store, candidate = await _run_fixture(tmp_path, guarded)

    assert all(certificate.kind != CertificateKind.FINDING for certificate in result.certificates)
    trigger = _obligation(store, candidate, _TRIGGER)
    assert trigger.status == ObligationStatus.BLOCKED
    assert "saved no crashing input" in str(trigger.blocked_reason)
    kinds = {evidence.kind for evidence in store.latest(Evidence).values()}
    assert "sanitizer_crash" not in kinds


@pytest.mark.timeout(600)
async def test_length_check_in_the_only_caller_keeps_the_candidate_incomplete(
    tmp_path: Path,
) -> None:
    # The function still overflows when called directly, but the program never
    # passes it more than 64 bytes. A direct-call crash must not become a finding.
    caller_guarded = _replaced(
        HEAP_OVERFLOW_SOURCE, "    if (n <= 0) return 0;\n", "    if (n <= 0 || n > 64) return 0;\n"
    )

    result, store, candidate = await _run_fixture(tmp_path, caller_guarded)

    certificate = _certificate(result, candidate)
    assert certificate.kind == CertificateKind.INCOMPLETE
    trigger = _obligation(store, candidate, _TRIGGER)
    assert trigger.status == ObligationStatus.BLOCKED
    assert "when a harness calls it directly" in str(trigger.blocked_reason)
    assert "own main crashed there on that input in only 0/3 runs" in str(trigger.blocked_reason)
    assert trigger.logical_id in certificate.blocked_obligation_ids
    # The direct-call crash is kept as evidence, with its input, but no
    # certificate cites it.
    kinds = [evidence.kind for evidence in store.latest(Evidence).values()]
    assert "sanitizer_crash" not in kinds
    direct = [
        evidence
        for evidence in store.latest(Evidence).values()
        if evidence.kind == DIRECT_CALL_CRASH
    ]
    assert len(direct) == 1
    assert "calls the function directly" in str(direct[0].reliability["entry"])
    assert len(store.read_artifact(direct[0].reliability["crash_input_uri"])) > 64
    assert direct[0].logical_id not in certificate.evidence_ids
    # An eval of this session must not count it as dynamically confirmed.
    assert not _dynamic_evidence_acquired(store)


@pytest.mark.timeout(600)
async def test_function_without_a_main_keeps_its_crash_evidence_but_stays_incomplete(
    tmp_path: Path,
) -> None:
    library = HEAP_OVERFLOW_SOURCE[: HEAP_OVERFLOW_SOURCE.index("int main(void)")]

    result, store, candidate = await _run_fixture(tmp_path, library)

    certificate = _certificate(result, candidate)
    assert certificate.kind == CertificateKind.INCOMPLETE
    assert "mandatory obligations remain unresolved" in certificate.reason
    trigger = _obligation(store, candidate, _TRIGGER)
    assert trigger.status == ObligationStatus.BLOCKED
    assert "has no main to confirm it through" in str(trigger.blocked_reason)
    kinds = [evidence.kind for evidence in store.latest(Evidence).values()]
    assert kinds.count(DIRECT_CALL_CRASH) == 1
    assert "sanitizer_crash" not in kinds
    assert not _dynamic_evidence_acquired(store)


@pytest.mark.timeout(600)
async def test_crash_in_another_function_is_rejected_as_evidence(tmp_path: Path) -> None:
    # checksum() reads one byte past its input. Under the harness that is a heap
    # overflow, but it is not the candidate's write and not its allocation.
    elsewhere = _replaced(
        HEAP_OVERFLOW_SOURCE,
        "int parse_packet(const char *buf, size_t len) {\n",
        "int checksum(const char *buf, size_t len) {\n"
        "    int total = 0;\n"
        "    for (size_t i = 0; i <= len; i++) total += buf[i];\n"
        "    return total;\n"
        "}\n\n"
        "int parse_packet(const char *buf, size_t len) {\n"
        "    int total = checksum(buf, len);\n",
    )
    elsewhere = _replaced(
        elsewhere,
        "    memcpy(frame, buf, len);\n",
        "    memcpy(frame, buf, len < 64 ? len : 64);\n    frame[0] += total;\n",
    )

    result, store, candidate = await _run_fixture(tmp_path, elsewhere)

    assert all(certificate.kind != CertificateKind.FINDING for certificate in result.certificates)
    trigger = _obligation(store, candidate, _TRIGGER)
    assert trigger.status == ObligationStatus.BLOCKED
    assert "crashed the harness" in str(trigger.blocked_reason)
    assert "in only 0/3 replays" in str(trigger.blocked_reason)
    kinds = {evidence.kind for evidence in store.latest(Evidence).values()}
    assert not {"sanitizer_crash", DIRECT_CALL_CRASH} & kinds
    assert "runtime_execution" in kinds


@pytest.mark.timeout(600)
async def test_unsupported_signature_stays_incomplete_with_a_clear_reason(tmp_path: Path) -> None:
    unsupported = _replaced(
        HEAP_OVERFLOW_SOURCE,
        "int parse_packet(const char *buf, size_t len) {",
        "int parse_packet(const char *buf, long len) {",
    )

    result, store, candidate = await _run_fixture(tmp_path, unsupported)

    assert result.errors == []
    assert _certificate(result, candidate).kind == CertificateKind.INCOMPLETE
    trigger = _obligation(store, candidate, _TRIGGER)
    assert trigger.status == ObligationStatus.BLOCKED
    assert "no self-witness: parse_packet has the signature" in str(trigger.blocked_reason)
    kinds = {evidence.kind for evidence in store.latest(Evidence).values()}
    assert not kinds & {"harness_build", "sanitizer_crash", "runtime_execution"}


async def _run_fixture(
    tmp_path: Path,
    source: str,
    *,
    self_witness: bool = True,
    other_files: dict[str, str] | None = None,
    committed: bool = False,
    previous_session: Path | None = None,
) -> tuple[ProofFlowResult, ProofStore, Candidate]:
    """Run the proof flow on a small C program and return its heap-write candidate.

    ``source`` is main.c; ``other_files`` maps further file names to their text.
    A second run in the same ``tmp_path`` can name the first as ``previous_session``;
    both must then be ``committed``, because certificates are reused by Git commit.
    """
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    files = {"main.c": source, **(other_files or {})}
    for name, text in files.items():
        (repo / name).write_text(text, encoding="utf-8")
    (repo / "compile_commands.json").write_text(
        json.dumps(
            [
                {"directory": str(repo), "file": name, "arguments": ["clang", "-c", name]}
                for name in files
            ]
        ),
        encoding="utf-8",
    )
    if committed and not (repo / ".git").exists():
        identity = ["-c", "user.name=Test", "-c", "user.email=test@example.com"]
        for arguments in (
            ["init", "-q", "-b", "main"],
            ["add", "--all"],
            [*identity, "commit", "-q", "-m", "fixture"],
        ):
            subprocess.run(["git", "-C", str(repo), *arguments], check=True, capture_output=True)
    output = tmp_path / "results"
    llm = _AgreeableLLM()
    result = await ProofFlowRunner(
        repo_url=str(repo),
        config=ProofRunConfig(
            output_dir=str(output),
            max_actions=400,
            max_model_calls=200,
            exploration_fraction=0.0,
            self_witness=self_witness,
            previous_session=str(previous_session) if previous_session else None,
        ),
        model_client_factory=lambda route: llm,
    ).arun()
    candidates = [
        candidate
        for candidate in result.candidates
        if candidate.suspected_mechanism == WITNESS_MECHANISM
    ]
    assert len(candidates) == 1
    return result, ProofStore(output / result.session_id), candidates[0]


def _dynamic_evidence_acquired(store: ProofStore) -> bool:
    """Return what the eval funnel reports for this session."""
    return inspect_proof_session(
        "session", store.root, GroundTruth()
    ).funnel.dynamic_evidence_acquired


def _certificate(result: ProofFlowResult, candidate: Candidate) -> Certificate:
    return next(
        certificate
        for certificate in result.certificates
        if certificate.candidate_id == candidate.logical_id
    )


def _obligation(store: ProofStore, candidate: Candidate, predicate: str) -> Obligation:
    return next(
        obligation
        for obligation in store.latest(Obligation).values()
        if obligation.candidate_id == candidate.logical_id and obligation.predicate == predicate
    )
