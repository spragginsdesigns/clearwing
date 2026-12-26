"""Context expansion runs once, on evidence, before any frontier escalation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from clearwing.sourcehunt.proof import (
    Action,
    ActionStatus,
    BoundedModelResolver,
    Candidate,
    CandidatePipeline,
    CertificateCompiler,
    CertificateKind,
    CompletenessManifest,
    ContextPacket,
    ContextPacketBuilder,
    Evidence,
    ExtractionConfig,
    Fact,
    FactExtractor,
    Obligation,
    ObligationStatus,
    ProofFlowRunner,
    ProofGraph,
    ProofRunConfig,
    ProofStore,
    SchedulerCalibrationCompiler,
    SourceIndex,
    capture_snapshot,
)
from clearwing.sourcehunt.proof.extractors import CommandResult
from clearwing.sourcehunt.proof.resolvers import apply_resolution

_DECODER = (
    "def decode_slice(slice_num, index, neighbor):\n"
    "    state_table = [0xFFFF] * 8\n"
    "    slice_num += 1\n"
    "    state_table[index] = slice_num\n"
    "    return state_table[neighbor]\n"
)
_GUARDED_CALLER = (
    "from decoder import decode_slice\n"
    "\n"
    "\n"
    "def handle_packet(count, index, neighbor):\n"
    "    if count >= 0xFFFE:\n"
    "        return None\n"
    "    return decode_slice(count, index, neighbor)\n"
)
_OPEN_CALLER = (
    "from decoder import decode_slice\n"
    "\n"
    "\n"
    "def replay(count, index, neighbor):\n"
    "    return decode_slice(count, index, neighbor)\n"
)


class _RoutedLLM:
    """Answers each packet through a callback and records which route asked."""

    model_name = "routed-test-model"
    provider_name = "test"

    def __init__(self, route: str, calls: list[tuple[str, dict]], answer) -> None:
        self.route = route
        self.calls = calls
        self.answer = answer

    async def aask_text(self, **kwargs):
        packet = json.loads(kwargs["user"])
        self.calls.append((self.route, packet))
        payload = self.answer(self.route, packet)
        return type("Response", (), {"first_text": json.dumps(payload), "texts": []})()


def _blocked(*missing: str) -> dict[str, object]:
    return {"status": "blocked", "conclusion": "More context.", "missing_context": list(missing)}


def _proven(packet: dict) -> dict[str, object]:
    return {
        "status": "proven",
        "conclusion": "Supported by the cited fact.",
        "cited_fact_ids": packet["fact_ids"][:1],
    }


def _slices(packet: dict, role: str) -> list[dict]:
    return [item for item in packet.get("source_slices", []) if item["role"] == role]


async def _investigate(tmp_path: Path, files: dict[str, str], answer, **config):
    repo = tmp_path / "repo"
    repo.mkdir()
    for name, text in files.items():
        (repo / name).write_text(text)
    calls: list[tuple[str, dict]] = []
    output = tmp_path / "results"
    settings = {"max_actions": 200, "max_model_calls": 100, "falsify": False, **config}
    result = await ProofFlowRunner(
        repo_url=str(repo),
        config=ProofRunConfig(output_dir=str(output), exploration_fraction=0.0, **settings),
        model_client_factory=lambda route: _RoutedLLM(route, calls, answer),
    ).arun()
    return result, ProofStore(output / result.session_id), calls


def _judgment_sequences(store: ProofStore) -> dict[str, list[tuple[str, str | None]]]:
    """Return the expansion and judgment steps of every obligation, in order."""

    sequences: dict[str, list[tuple[str, str | None]]] = {}
    actions = sorted(store.latest(Action).values(), key=lambda action: action.created_at)
    for action in actions:
        if action.template in {"expand_context_packet", "bounded_model_judgment"}:
            step = (action.template, action.model_route)
            sequences.setdefault(action.obligation_ids[0], []).append(step)
    return sequences


_LOCAL = ("bounded_model_judgment", "proof_local")
_FRONTIER = ("bounded_model_judgment", "proof_frontier")
_EXPAND = ("expand_context_packet", None)


@pytest.mark.asyncio
async def test_missing_caller_slice_is_expanded_and_resolved_without_the_frontier(
    tmp_path,
) -> None:
    def answer(route, packet):
        del route
        return _proven(packet) if _slices(packet, "caller") else _blocked("caller_slice")

    _result, store, calls = await _investigate(
        tmp_path,
        {"decoder.py": _DECODER, "entry.py": _GUARDED_CALLER},
        answer,
    )

    sequences = _judgment_sequences(store)
    assert sequences
    assert all(steps == [_LOCAL, _EXPAND, _LOCAL] for steps in sequences.values())
    assert [route for route, _packet in calls if route == "proof_frontier"] == []

    first, retry = calls[0][1], calls[1][1]
    assert _slices(first, "candidate_function")[0]["text"].startswith("1: def decode_slice")
    caller = _slices(retry, "caller")[0]
    assert "5:     if count >= 0xFFFE:" in caller["text"]
    facts = {fact.id: fact for fact in store.read_all(Fact)}
    assert caller["fact_id"] in facts
    assert set(retry["fact_ids"]) <= set(facts)
    guards = [facts[item] for item in retry["fact_ids"] if facts[item].kind == "guard"]
    assert [guard.location.file for guard in guards] == ["entry.py"]

    # The blocked attempt adds no evidence, so the retry has one claim to show.
    for obligation in store.latest(Obligation).values():
        if obligation.logical_id in sequences:
            assert obligation.status == ObligationStatus.PROVEN
            assert len(obligation.supporting_claim_ids) == 1


@pytest.mark.asyncio
async def test_expansion_that_finds_nothing_escalates_without_a_second_local_call(
    tmp_path,
) -> None:
    _result, store, _calls = await _investigate(
        tmp_path,
        {"decoder.py": _DECODER},
        lambda route, packet: _blocked("caller_slice"),
    )

    sequences = _judgment_sequences(store)
    assert sequences
    assert all(steps == [_LOCAL, _EXPAND, _FRONTIER] for steps in sequences.values())
    expansions = [
        action
        for action in store.latest(Action).values()
        if action.template == "expand_context_packet"
    ]
    assert {action.status for action in expansions} == {ActionStatus.FAILED}


@pytest.mark.asyncio
async def test_second_block_after_expansion_escalates_with_the_expanded_packet(tmp_path) -> None:
    _result, store, calls = await _investigate(
        tmp_path,
        {"decoder.py": _DECODER, "entry.py": _GUARDED_CALLER},
        lambda route, packet: _blocked("caller_slice"),
    )

    sequences = _judgment_sequences(store)
    assert sequences
    assert all(steps == [_LOCAL, _EXPAND, _LOCAL, _FRONTIER] for steps in sequences.values())
    frontier_packets = [packet for route, packet in calls if route == "proof_frontier"]
    assert frontier_packets
    assert all(_slices(packet, "caller") for packet in frontier_packets)


@pytest.mark.asyncio
async def test_unknown_judgment_escalates_without_expansion(tmp_path) -> None:
    _result, store, _calls = await _investigate(
        tmp_path,
        {"decoder.py": _DECODER, "entry.py": _GUARDED_CALLER},
        lambda route, packet: {"status": "unknown", "conclusion": "Unclear."},
    )

    sequences = _judgment_sequences(store)
    assert sequences
    assert all(steps == [_LOCAL, _FRONTIER] for steps in sequences.values())


@pytest.mark.asyncio
@pytest.mark.parametrize("max_model_calls", [1, 2, 3])
async def test_expansion_respects_the_model_call_budget(tmp_path, max_model_calls) -> None:
    _result, store, calls = await _investigate(
        tmp_path,
        {"decoder.py": _DECODER, "entry.py": _GUARDED_CALLER},
        lambda route, packet: _blocked("caller_slice"),
        max_model_calls=max_model_calls,
    )

    assert len(calls) == max_model_calls
    expansions = [steps for steps in _judgment_sequences(store).values() if _EXPAND in steps]
    # With one call left to spend there is nothing for an expansion to feed.
    assert bool(expansions) == (max_model_calls > 1)


def _extract(tmp_path: Path, files: dict[str, str]):
    repo = tmp_path / "repo"
    repo.mkdir()
    for name, text in files.items():
        (repo / name).write_text(text)
    snapshot = capture_snapshot(repo)
    extraction = FactExtractor(repo, snapshot.id).extract()
    candidate = next(
        item
        for item in CandidatePipeline().generate(snapshot.id, extraction.facts).candidates
        if item.suspected_mechanism == "live_identifier_aliases_reserved_sentinel"
    )
    obligation = Obligation(
        snapshot_id=snapshot.id,
        candidate_id=candidate.logical_id,
        proof_plan_id="representation-domain-collision-v1",
        predicate="no_effective_upper_bound_guard",
        description="No dominating guard prevents the reserved value.",
        decisive_rejection=True,
    )
    return repo, extraction, candidate, obligation


def _packet(
    builder: ContextPacketBuilder,
    candidate: Candidate,
    obligation: Obligation,
    facts: list[Fact],
    completeness: CompletenessManifest,
) -> ContextPacket:
    return builder.build(candidate, obligation, facts, [], [], completeness, expand=True)


def test_slice_caps_truncate_and_are_recorded_in_the_manifest(tmp_path) -> None:
    padding = "".join(f"    step_{number} = count\n" for number in range(200))
    long_caller = _GUARDED_CALLER.replace("    return decode", f"{padding}    return decode")
    files = {"decoder.py": _DECODER, "a_entry.py": long_caller}
    files.update({f"entry{number}.py": _OPEN_CALLER for number in range(6)})
    repo, extraction, candidate, obligation = _extract(tmp_path, files)
    builder = ContextPacketBuilder(
        source=SourceIndex(extraction.facts, repo),
        max_source_tokens=1000,
        max_slice_lines=40,
    )

    packet = _packet(builder, candidate, obligation, extraction.facts, extraction.completeness)

    assert packet == _packet(
        builder, candidate, obligation, extraction.facts, extraction.completeness
    ).model_copy(update={"created_at": packet.created_at})
    truncated = [item for item in packet.source_slices if item["truncated"]]
    assert [item["file"] for item in truncated] == ["a_entry.py"]
    assert len(truncated[0]["text"].splitlines()) == 40
    assert "return decode_slice" in truncated[0]["text"]
    coverage = packet.completeness.items["source_slices"]
    assert coverage.status == "partial"
    assert "caller handle_packet" in coverage.scope
    assert any("a_entry.py" in item and "truncated" in item for item in coverage.unresolved)
    assert any("source budget" in item for item in coverage.unresolved)
    assert packet.token_count <= builder.max_tokens + builder.max_source_tokens


def test_source_changed_since_extraction_is_not_shown(tmp_path) -> None:
    repo, extraction, candidate, _obligation = _extract(
        tmp_path, {"decoder.py": _DECODER, "entry.py": _GUARDED_CALLER}
    )
    (repo / "entry.py").write_text(_OPEN_CALLER)

    builder = ContextPacketBuilder(source=SourceIndex(extraction.facts, repo))

    assert builder.can_expand(candidate, extraction.facts) is False


def test_reading_stops_once_the_source_budget_is_spent(tmp_path, monkeypatch) -> None:
    files = {"decoder.py": _DECODER}
    files.update({f"entry{number}.py": _OPEN_CALLER for number in range(9)})
    repo, extraction, candidate, _obligation = _extract(tmp_path, files)
    source = SourceIndex(extraction.facts, repo)
    reads: list[str] = []
    read_lines = source.read_lines
    monkeypatch.setattr(
        source, "read_lines", lambda file, *span: reads.append(file) or read_lines(file, *span)
    )

    builder = ContextPacketBuilder(source=source, max_source_tokens=700)
    assert builder.can_expand(candidate, extraction.facts)
    # The slice that overflows the budget is the last one read.
    assert 2 <= len(reads) < len(files)


@pytest.mark.asyncio
async def test_a_caller_slice_lets_the_local_model_prove_reachability(tmp_path) -> None:
    predicate = "attacker_controls_identifier_progression"

    def answer(route, packet):
        del route
        if predicate not in packet["question"]:
            return _proven(packet)
        callers = _slices(packet, "caller")
        if not callers:
            return _blocked("caller_slice")
        return {
            "status": "proven",
            "conclusion": "replay passes its own count straight through.",
            "cited_fact_ids": [callers[0]["fact_id"]],
        }

    result, store, calls = await _investigate(
        tmp_path, {"decoder.py": _DECODER, "replay.py": _OPEN_CALLER}, answer
    )

    obligation = next(
        item for item in store.latest(Obligation).values() if item.predicate == predicate
    )
    assert _judgment_sequences(store)[obligation.logical_id] == [_LOCAL, _EXPAND, _LOCAL]
    assert obligation.status == ObligationStatus.PROVEN
    assert not [route for route, _packet in calls if route == "proof_frontier"]
    # The conclusion rests on the caller, so a change to that file must stale it.
    assert result.certificates[0].dependency_files == ["decoder.py", "replay.py"]

    # Expansion yields no claim of its own and must not be scored as a failure.
    calibration = SchedulerCalibrationCompiler().compile([store.root])
    assert calibration.get("bounded_model_judgment", "proof_local") is not None
    assert calibration.get("expand_context_packet", None) is None


def _refute_with_every_guard(predicate: str):
    """Answer that cites each guard in the packet against one obligation."""

    def answer(route, packet):
        del route
        if predicate not in packet["question"]:
            return _proven(packet)
        guards = [item["fact_id"] for item in packet["excerpts"] if item["kind"] == "guard"]
        if not guards:
            return _blocked("caller_slice")
        return {
            "status": "disproven",
            "conclusion": "A guard rejects the value.",
            "cited_fact_ids": guards,
        }

    return answer


_NO_GUARD = "no_effective_upper_bound_guard"
_SENTINEL = "live_identifier_aliases_reserved_sentinel"
_BRACES_BODY = (
    "    slice_num += 1;\n"
    "    if (slice_num >= 0xFFFE) { return; }\n"
    "    slice_table[index] = slice_num;\n"
)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("file", "text", "mechanism", "predicate"),
    [
        (
            "decoder.py",
            _DECODER.replace(
                "    state_table[index]",
                "    if slice_num >= 0xFFFE:\n        return None\n    state_table[index]",
            ),
            _SENTINEL,
            _NO_GUARD,
        ),
        # Here the suspected operation is itself a call.
        (
            "evaluate.py",
            "def evaluate(user_input):\n"
            "    if not user_input.isdigit():\n"
            "        return None\n"
            "    return eval(user_input)\n",
            "untrusted_data_reaches_interpreter_boundary",
            "required_structural_encoding_is_absent",
        ),
    ],
    ids=["python", "injection_call"],
)
async def test_a_guard_the_generator_attached_still_refutes(
    tmp_path, file, text, mechanism, predicate
) -> None:
    result, store, _calls = await _investigate(
        tmp_path, {file: text}, _refute_with_every_guard(predicate)
    )

    candidate = next(item for item in result.candidates if item.suspected_mechanism == mechanism)
    certificate = next(
        item for item in result.certificates if item.candidate_id == candidate.logical_id
    )
    assert certificate.kind == CertificateKind.REJECTION
    assert predicate in certificate.reason
    # The scripted model made this decision, not one of the mechanical rules.
    judgments = [item for item in store.read_all(Evidence) if item.kind == "bounded_model_judgment"]
    assert any(item.contradicts for item in judgments)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("file", "text"),
    [
        (
            "decoder.ts",
            "function decode(slice_num: number, index: number) {\n"
            "    let slice_table = [0xFFFF];\n" + _BRACES_BODY + "}\n",
        ),
        (
            "Decoder.java",
            "class Decoder {\n  void decode(int slice_num, int index) {\n"
            "    slice_table[0] = 0xFFFF;\n" + _BRACES_BODY + "  }\n}\n",
        ),
    ],
    ids=["typescript", "java"],
)
async def test_a_guard_in_a_language_without_a_grammar_cannot_refute(tmp_path, file, text) -> None:
    # This guard is correct. Without a syntax tree nothing shows that it is.
    result, _store_, _calls = await _investigate(
        tmp_path, {file: text}, _refute_with_every_guard(_NO_GUARD)
    )

    assert {item.kind for item in result.certificates} == {CertificateKind.INCOMPLETE}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("files", "place"),
    [
        ({"decoder.py": _DECODER, "entry.py": _GUARDED_CALLER}, "entry.py:5"),
        # `limit` hides this guard from the generator, which matches by name.
        (
            {
                "decoder.py": _DECODER.replace(
                    "    state_table[index]",
                    "    limit = slice_num\n"
                    "    if limit >= 0xFFFE:\n"
                    "        return None\n"
                    "    state_table[index]",
                )
            },
            "decoder.py:5",
        ),
    ],
    ids=["caller", "same_function"],
)
async def test_a_guard_only_a_slice_surfaced_cannot_refute(tmp_path, files, place) -> None:
    result, store, _calls = await _investigate(tmp_path, files, _refute_with_every_guard(_NO_GUARD))

    assert [item.kind for item in result.certificates] == [CertificateKind.INCOMPLETE]
    obligation = next(
        item for item in store.latest(Obligation).values() if item.predicate == _NO_GUARD
    )
    assert obligation.status == ObligationStatus.BLOCKED
    assert "outside the candidate's own facts" in (obligation.blocked_reason or "")
    assert place in (obligation.blocked_reason or "")


def _store(name: str, guard: str = "", indent: str = "") -> str:
    """Return a function that stores a live identifier, guarded or not."""

    body = (
        f"def {name}(slice_num, index):\n"
        "    slice_num += 1\n"
        f"{guard}"
        "    state_table[index] = slice_num\n"
    )
    return "".join(f"{indent}{line}\n" for line in body.splitlines())


_TABLE = "state_table = [0xFFFF] * 8\n"
_REJECT = "    if slice_num >= 0xFFFE:\n        return None\n"
_NAMED_CALLER = _GUARDED_CALLER.replace("count", "slice_num")
_EVALUATE = "def {name}(user_input):\n{guard}    return eval(user_input)\n"
_DIGITS_ONLY = "    if not user_input.isdigit():\n        return None\n"
_NO_ENCODING = "required_structural_encoding_is_absent"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("files", "predicate"),
    [
        (
            {"decoder.py": _DECODER, "entry.py": _NAMED_CALLER, "replay.py": _OPEN_CALLER},
            _NO_GUARD,
        ),
        ({"store.py": _TABLE + _store("checked", _REJECT) + _store("unchecked")}, _NO_GUARD),
        # 0xFFFF is the value the mechanical guard rule recognises.
        (
            {
                "store.py": _TABLE
                + _store("checked", _REJECT.replace("0xFFFE", "0xFFFF"))
                + _store("unchecked")
            },
            _NO_GUARD,
        ),
        # Another live identifier reaches the same table with no guard at all.
        (
            {
                "store.py": _TABLE
                + _store("checked", _REJECT)
                + _store("unchecked").replace("slice_num", "total")
            },
            _NO_GUARD,
        ),
        (
            {
                "store.py": _TABLE
                + _store("checked", _REJECT.replace("0xFFFE", "0xFFFF"))
                + _store("unchecked").replace("slice_num", "total")
            },
            _NO_GUARD,
        ),
        # Both writers have a guard, but the second does not reject the sentinel.
        (
            {
                "store.py": _TABLE
                + _store("checked", _REJECT)
                + _store("unchecked", _REJECT.replace(">= 0xFFFE", "< 0"))
            },
            _NO_GUARD,
        ),
        (
            {
                "store.py": _TABLE
                + _store("checked", _REJECT.replace("0xFFFE", "0xFFFF"))
                + _store("unchecked", _REJECT.replace(">= 0xFFFE", "< 0"))
            },
            _NO_GUARD,
        ),
        # The table holds -1, so the facts do not spell out the reserved value.
        (
            {
                "store.py": _TABLE.replace("0xFFFF", "-1")
                + _store("checked", _REJECT)
                + _store("unchecked", _REJECT.replace(">= 0xFFFE", "== 0"))
            },
            _NO_GUARD,
        ),
        # A comparison with no limit, or with one whose value is anyone's guess.
        *[
            (
                {
                    "store.py": _TABLE
                    + _store("checked", _REJECT.replace("0xFFFE", "0xFFFF"))
                    + _store("unchecked", _REJECT.replace(">= 0xFFFE", condition))
                },
                _NO_GUARD,
            )
            for condition in ("== None", "== index", ">= index", "== MAX_SLICES")
        ],
        (
            {
                "store.py": _TABLE
                + "class Checked:\n"
                + _store("put", _REJECT, "    ")
                + "class Unchecked:\n"
                + _store("put", indent="    ")
            },
            _NO_GUARD,
        ),
        ({"store.py": _TABLE + _store("put") + "if slice_num >= 0xFFFE:\n    exit()\n"}, _NO_GUARD),
        # Both calls look the same, so the pipeline merges them into one candidate.
        (
            {
                "checked.py": _EVALUATE.format(name="checked", guard=_DIGITS_ONLY),
                "unchecked.py": _EVALUATE.format(name="unchecked", guard=""),
            },
            _NO_ENCODING,
        ),
        # The second function has a guard too, but not one about this input.
        (
            {
                "checked.py": _EVALUATE.format(name="checked", guard=_DIGITS_ONLY),
                "unchecked.py": _EVALUATE.format(
                    name="unchecked", guard="    if DEBUG:\n        log()\n"
                ),
            },
            _NO_ENCODING,
        ),
        (
            {
                "evaluate.py": "if user_input is None:\n    exit()\n"
                + _EVALUATE.format(name="evaluate", guard="")
            },
            _NO_ENCODING,
        ),
    ],
    ids=[
        "one_of_two_callers",
        "one_of_two_writers",
        "one_of_two_writers_mechanical",
        "writer_of_another_identifier",
        "writer_of_another_identifier_mechanical",
        "second_guard_is_irrelevant",
        "second_guard_is_irrelevant_mechanical",
        "second_guard_is_irrelevant_unspelled_sentinel",
        "second_guard_equals_none",
        "second_guard_equals_a_variable",
        "second_guard_is_limited_by_a_variable",
        "second_guard_equals_a_limit",
        "same_method_name",
        "module_level_after_function",
        "merged_candidates",
        "merged_candidates_with_another_guard",
        "module_level_before_function",
    ],
)
async def test_a_guard_in_another_function_cannot_refute(tmp_path, files, predicate) -> None:
    result, store, _calls = await _investigate(tmp_path, files, _refute_with_every_guard(predicate))

    assert result.certificates
    assert CertificateKind.REJECTION not in {item.kind for item in result.certificates}
    obligations = [
        item for item in store.latest(Obligation).values() if item.predicate == predicate
    ]
    assert obligations
    assert ObligationStatus.DISPROVEN not in {item.status for item in obligations}


@pytest.mark.asyncio
@pytest.mark.parametrize("guarded", [True, False], ids=["same_function", "caller"])
async def test_the_falsifier_can_only_cite_a_guard_beside_the_operation(tmp_path, guarded) -> None:
    def answer(route, packet):
        if route != "proof_falsifier":
            return {"status": "unknown", "conclusion": "Unclear."}
        guards = [item["id"] for item in packet["facts"] if item["kind"] == "guard"]
        target = next(item for item in packet["obligations"] if item["predicate"] == _NO_GUARD)
        if not guards:
            return {"status": "no_counterexample", "conclusion": "No guard was supplied."}
        return {
            "status": "counterexample_found",
            "conclusion": "A guard rejects the value.",
            "contradicted_obligation_id": target["id"],
            "cited_fact_ids": guards,
        }

    decoder = _DECODER
    if guarded:
        decoder = decoder.replace("    state_table[index]", f"{_REJECT}    state_table[index]")
    files = {"decoder.py": decoder, "entry.py": _NAMED_CALLER, "replay.py": _OPEN_CALLER}
    result, _store_, calls = await _investigate(tmp_path, files, answer, falsify=True)

    assert any(route == "proof_falsifier" for route, _packet in calls)
    kinds = [item.kind for item in result.certificates]
    assert kinds == [CertificateKind.REJECTION if guarded else CertificateKind.INCOMPLETE]


@pytest.mark.asyncio
async def test_a_guard_beside_every_operation_still_refutes(tmp_path) -> None:
    files = {"store.py": _TABLE + _store("first", _REJECT) + _store("second", _REJECT)}
    result, _store_, _calls = await _investigate(
        tmp_path, files, _refute_with_every_guard(_NO_GUARD)
    )

    assert [item.kind for item in result.certificates] == [CertificateKind.REJECTION]


@pytest.mark.asyncio
@pytest.mark.parametrize("condition", [">= MAX_SLICES", "== INVALID_SLICE"])
@pytest.mark.parametrize("model_refutes", [True, False], ids=["model", "mechanical"])
async def test_only_a_model_may_trust_a_named_constant(tmp_path, condition, model_refutes) -> None:
    text = (
        "function put(slice_num, index) {\n"
        "  slice_table[0] = 0xFFFF;\n"
        "  slice_num += 1;\n"
        f"  if (slice_num {condition}) return; // 0xFFFF\n"
        "  slice_table[index] = slice_num;\n"
        "}\n"
    )
    refute = _refute_with_every_guard(_NO_GUARD)

    def answer(route, packet):
        if model_refutes:
            return refute(route, packet)
        return {"status": "unknown", "conclusion": "Unclear."}

    result, _store_, _calls = await _investigate(tmp_path, {"store.js": text}, answer)

    candidates = {
        item.logical_id for item in result.candidates if item.suspected_mechanism == _SENTINEL
    }
    kinds = [item.kind for item in result.certificates if item.candidate_id in candidates]
    assert kinds == [CertificateKind.REJECTION if model_refutes else CertificateKind.INCOMPLETE]


@pytest.mark.asyncio
async def test_a_guard_in_a_function_expression_still_refutes(tmp_path) -> None:
    text = (
        "function other() { return 1; }\n"
        "exports.run = function (user_input) {\n"
        "  if (!allowed.has(user_input)) { return; }\n"
        "  return eval(user_input);\n"
        "};\n"
    )
    result, _store_, _calls = await _investigate(
        tmp_path, {"run.js": text}, _refute_with_every_guard(_NO_ENCODING)
    )

    assert [item.kind for item in result.certificates] == [CertificateKind.REJECTION]


@pytest.mark.asyncio
async def test_a_call_that_is_given_the_input_ends_its_guard(tmp_path) -> None:
    # Nothing here shows that the first `eval` leaves `user_input` as it was.
    evaluate = _EVALUATE.format(name="evaluate", guard=_DIGITS_ONLY + "    eval(user_input)\n")
    result, _store_, _calls = await _investigate(
        tmp_path, {"evaluate.py": evaluate}, _refute_with_every_guard(_NO_ENCODING)
    )

    assert {item.kind for item in result.certificates} == {CertificateKind.INCOMPLETE}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("file", "text"),
    [
        (
            "reader.ts",
            "class Reader {\n"
            "  read(offset: number) {\n"
            "    if (offset >= this.n) { return 0; }\n"
            "    return this.data[offset];\n"
            "  }\n"
            "}\n",
        ),
        (
            "reader.py",
            "offset = int(input())\nif offset >= 8:\n    raise SystemExit\nprint(data[offset])\n",
        ),
        (
            "reader.js",
            "const read = function (offset) {\n"
            "  if (offset >= n) { return 0; }\n"
            "  return data[offset];\n"
            "};\n"
            "function other() { return 1; }\n",
        ),
    ],
    ids=["typescript_method", "module_script", "function_expression"],
)
async def test_an_access_with_a_guard_of_unknown_scope_is_still_a_candidate(
    tmp_path, file, text
) -> None:
    result, _store_, _calls = await _investigate(
        tmp_path, {file: text}, lambda route, packet: _blocked("caller_slice")
    )

    parsers = {
        item.logical_id
        for item in result.candidates
        if item.suspected_mechanism == "parser_extent_boundary_contrast"
    }
    assert len(parsers) == 1
    kinds = [item.kind for item in result.certificates if item.candidate_id in parsers]
    assert kinds == [CertificateKind.INCOMPLETE]


@pytest.mark.asyncio
@pytest.mark.parametrize("falsify", [False, True], ids=["resolver", "falsifier"])
@pytest.mark.parametrize("cite_all", [False, True], ids=["one_guard", "both_guards"])
async def test_a_refutation_must_cite_a_guard_for_every_store(tmp_path, falsify, cite_all) -> None:
    refute = _refute_with_every_guard(_NO_GUARD)

    def answer(route, packet):
        if route == "proof_falsifier":
            guards = [item["id"] for item in packet["facts"] if item["kind"] == "guard"]
            target = next(item for item in packet["obligations"] if item["predicate"] == _NO_GUARD)
            return {
                "status": "counterexample_found",
                "conclusion": "A guard rejects the value.",
                "contradicted_obligation_id": target["id"],
                "cited_fact_ids": guards if cite_all else guards[:1],
            }
        if falsify:
            return {"status": "unknown", "conclusion": "Unclear."}
        judgment = refute(route, packet)
        if judgment["status"] == "disproven" and not cite_all:
            judgment["cited_fact_ids"] = judgment["cited_fact_ids"][:1]
        return judgment

    files = {"store.py": _TABLE + _store("first", _REJECT) + _store("second", _REJECT)}
    result, _store_, _calls = await _investigate(tmp_path, files, answer, falsify=falsify)

    kinds = [item.kind for item in result.certificates]
    assert kinds == [CertificateKind.REJECTION if cite_all else CertificateKind.INCOMPLETE]


@pytest.mark.asyncio
@pytest.mark.parametrize("cite", ["claim", "evidence"])
@pytest.mark.parametrize("pass_records", [True, False])
async def test_a_claim_that_rests_on_a_slice_cannot_refute(tmp_path, cite, pass_records) -> None:
    repo, extraction, candidate, guard_question = _extract(
        tmp_path, {"decoder.py": _DECODER, "entry.py": _GUARDED_CALLER}
    )
    reach_question = Obligation(
        snapshot_id=candidate.snapshot_id,
        candidate_id=candidate.logical_id,
        proof_plan_id=guard_question.proof_plan_id,
        predicate="caller_checks_the_count",
    )
    store = ProofStore(tmp_path / "session")
    graph = ProofGraph(store, candidate.snapshot_id)
    graph.add_candidate(candidate)
    for obligation in (guard_question, reach_question):
        graph.add_obligation(obligation)
    builder = ContextPacketBuilder(source=SourceIndex(extraction.facts, repo))
    guard = next(fact for fact in extraction.facts if fact.kind == "guard")

    async def judge(obligation, payload):
        evidence, claims = list(graph.evidence.values()), list(graph.claims.values())
        packet = builder.build(
            candidate,
            obligation,
            extraction.facts,
            evidence,
            claims,
            extraction.completeness,
            expand=True,
        )
        records = {"evidence_records": evidence, "claim_records": claims} if pass_records else {}
        model = _RoutedLLM("proof_local", [], lambda route, packet: payload)
        resolution = await BoundedModelResolver(model).resolve(
            candidate, obligation, packet, facts=extraction.facts, **records
        )
        apply_resolution(graph, store, obligation, resolution)
        return resolution

    proven = await judge(
        reach_question,
        {"status": "proven", "conclusion": "entry checks count", "cited_fact_ids": [guard.id]},
    )
    assert proven.status == ObligationStatus.PROVEN
    cited = (
        {"cited_claim_ids": [proven.claims[0].id]}
        if cite == "claim"
        else {"cited_evidence_ids": [proven.evidence[0].id]}
    )
    refuted = await judge(
        guard_question, {"status": "disproven", "conclusion": "entry checks count", **cited}
    )

    assert refuted.status == ObligationStatus.BLOCKED
    # Without the records the citation cannot be followed, so it is refused too.
    named = guard.id if pass_records else next(iter(cited.values()))[0]
    assert named in (refuted.blocked_reason or "")
    certificate = CertificateCompiler(store, graph).compile(
        candidate, threat_model=None, facts=extraction.facts
    )
    assert certificate.kind == CertificateKind.INCOMPLETE


@pytest.mark.parametrize("reference", ["../secret.py", "{root}/secret.py", "notes.txt", "entry.py"])
def test_only_unchanged_snapshot_files_inside_the_repository_are_read(tmp_path, reference) -> None:
    repo, extraction, _candidate, _obligation = _extract(
        tmp_path, {"decoder.py": _DECODER, "entry.py": _OPEN_CALLER}
    )
    secret = tmp_path / "secret.py"
    secret.write_text(_OPEN_CALLER)
    (repo / "notes.txt").write_text("not a source file\n")
    # A known file replaced by a link to an outside file with the same digest.
    (repo / "entry.py").unlink()
    (repo / "entry.py").symlink_to(secret)
    source = SourceIndex(extraction.facts, repo)

    assert source.read_lines("decoder.py", 1, 1)
    assert source.read_lines(reference.format(root=tmp_path), 1, 5) is None


def test_a_file_is_read_once_and_never_when_it_is_over_the_size_limit(
    tmp_path, monkeypatch
) -> None:
    repo, extraction, _candidate, _obligation = _extract(
        tmp_path, {"decoder.py": _DECODER, "entry.py": _OPEN_CALLER}
    )
    (repo / "entry.py").write_text("#" * 2_000_001)
    source = SourceIndex(extraction.facts, repo)
    reads: list[str] = []
    read_text = Path.read_text

    def counted(path: Path, *args, **kwargs) -> str:
        reads.append(path.name)
        return read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", counted)

    assert source.read_lines("decoder.py", 1, 1)
    assert source.read_lines("decoder.py", 2, 3)
    assert source.read_lines("entry.py", 1, 1) is None
    assert reads == ["decoder.py"]


class _EmptyAstRunner:
    """Satisfies the C preflight so the syntax and call-graph facts can be used."""

    sandboxed = True
    identity = "test-sandbox"

    def map_path(self, path: Path) -> str:
        return str(path)

    def run(self, arguments, *, cwd: Path, timeout: int) -> CommandResult:
        del cwd, timeout
        if "--version" in arguments:
            return CommandResult(0, "clang version 22.1.0\n", "")
        return CommandResult(0, json.dumps({"kind": "TranslationUnitDecl", "inner": []}), "")


def test_c_packet_shows_the_struct_and_skips_the_prototype(tmp_path) -> None:
    (tmp_path / "table.h").write_text(
        "struct table {\n"
        "    unsigned int cap;\n"
        "    unsigned int used;\n"
        "};\n"
        "int store_item(struct table *t, char *src, unsigned int n);\n"
    )
    (tmp_path / "table.c").write_text(
        "int store_item(struct table *t, char *src, unsigned int n)\n"
        "{\n"
        "    char *buf = malloc(t->cap - t->used);\n"
        "    memcpy(buf, src, n);\n"
        "    return 0;\n"
        "}\n"
    )
    (tmp_path / "request.c").write_text(
        "int handle_request(struct table *t, char *src, unsigned int n)\n"
        "{\n"
        "    if (n > t->cap)\n"
        "        return -1;\n"
        "    return store_item(t, src, n);\n"
        "}\n"
    )
    database = tmp_path / "compile_commands.json"
    database.write_text(
        json.dumps(
            [
                {
                    "directory": str(tmp_path),
                    "file": str(tmp_path / name),
                    "arguments": ["cc", "-c", name],
                }
                for name in ("table.c", "request.c")
            ]
        )
    )
    extraction = FactExtractor(
        tmp_path,
        "snapshot-1",
        config=ExtractionConfig(compile_commands=database),
        command_runner=_EmptyAstRunner(),
    ).extract()
    (candidate,) = CandidatePipeline().generate("snapshot-1", extraction.facts).candidates
    obligation = Obligation(
        snapshot_id="snapshot-1",
        candidate_id=candidate.logical_id,
        proof_plan_id="memory-write-v1",
        predicate="access_exceeds_live_object_bounds",
    )

    packet = _packet(
        ContextPacketBuilder(source=SourceIndex(extraction.facts, tmp_path)),
        candidate,
        obligation,
        extraction.facts,
        extraction.completeness,
    )

    shown = [(item["role"], item["file"]) for item in packet.source_slices]
    assert shown == [
        ("candidate_function", "table.c"),
        ("caller", "request.c"),
        ("declaration", "table.h"),
    ]
    assert "1: struct table {" in packet.source_slices[-1]["text"]
