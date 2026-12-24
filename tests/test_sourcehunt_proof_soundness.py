"""Fail-closed regression tests for falsification and evidence gating."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

from clearwing.sourcehunt.proof import (
    Action,
    ActionScheduler,
    ActionStatus,
    BoundedModelResolver,
    Candidate,
    CertificateCompiler,
    CertificateKind,
    Claim,
    CompletenessManifest,
    ContextPacketBuilder,
    Evidence,
    Obligation,
    ObligationStatus,
    ProofFlowResult,
    ProofFlowRunner,
    ProofGraph,
    ProofRunConfig,
    ProofStore,
    Provenance,
)
from clearwing.sourcehunt.proof.extractors import CommandResult

_TRIGGER = "concrete_trigger_satisfies_path"
_RUNTIME = "runtime_confirms_unsafe_memory_access"
_DYNAMIC_ONLY_ACTIONS = {
    _TRIGGER: ["harness", "fuzz", "symbolic_execution"],
    _RUNTIME: ["sanitizer_run", "integration_test"],
}


class _AgreeableLLM:
    """Proves every obligation it is asked about and never finds a counterexample.

    This is the worst case for a fail-closed engine: nothing the model says
    stands between a candidate and a finding, so only the engine's own gates do.
    """

    model_name = "agreeable-test-model"
    provider_name = "test"

    def __init__(self) -> None:
        self.calls: Counter[str] = Counter()

    async def aask_text(self, **kwargs):
        schema = kwargs["response_schema_name"]
        self.calls[schema] += 1
        if schema == "FalsificationJudgment":
            payload = {
                "status": "no_counterexample",
                "conclusion": "No counterexample found.",
            }
        else:
            packet = json.loads(kwargs["user"])
            payload = {
                "status": "proven",
                "conclusion": "Supported by the cited fact.",
                "cited_fact_ids": packet["fact_ids"][:1],
            }
        return type("Response", (), {"first_text": json.dumps(payload), "texts": []})()


class _JudgmentLLM:
    model_name = "test-model"
    provider_name = "test"

    def __init__(self, payload: dict[str, object]) -> None:
        self.payload = payload

    async def aask_text(self, **kwargs):
        del kwargs
        return type("Response", (), {"first_text": json.dumps(self.payload), "texts": []})()


class _SanitizerRunner:
    sandboxed = True
    identity = "test-sandbox"

    def map_path(self, path: Path) -> str:
        return str(path)

    def run(self, arguments, *, cwd: Path, timeout: int) -> CommandResult:
        del arguments, cwd, timeout
        return CommandResult(
            1,
            "",
            "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1",
        )


def _write_sentinel_module(repo: Path, index: int) -> None:
    (repo / f"decoder{index}.py").write_text(
        f"def decode_slice{index}(slice_num, index, neighbor):\n"
        f"    state_table{index} = [0xFFFF] * 8\n"
        "    slice_num += 1\n"
        f"    state_table{index}[index] = slice_num\n"
        f"    return state_table{index}[neighbor]\n"
    )


def _write_validation_manifest(path: Path) -> None:
    def command(name: str, template: str, predicate: str, **extra: str) -> dict[str, object]:
        return {
            "name": name,
            "action_template": template,
            "obligation_predicate": predicate,
            "command": ["./decoder", "trigger.bin"],
            "success_condition": "sanitizer",
            **extra,
        }

    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "commands": [
                    command("trigger", "harness", _TRIGGER, evidence_kind="sanitizer_crash"),
                    command(
                        "configuration",
                        "integration_test",
                        "behavior_occurs_in_realistic_configuration",
                        evidence_kind="sanitizer_crash",
                    ),
                    command("asan", "sanitizer_run", _RUNTIME),
                ],
            }
        )
    )


async def _run_proof_flow(
    tmp_path: Path,
    name: str,
    llm: _AgreeableLLM,
    *,
    candidates: int = 1,
    max_model_calls: int = 100,
    with_validation: bool = True,
) -> tuple[ProofFlowResult, ProofStore]:
    root = tmp_path / name
    repo = root / "repo"
    repo.mkdir(parents=True)
    for index in range(candidates):
        _write_sentinel_module(repo, index)
    manifest_path = root / "validation.json"
    _write_validation_manifest(manifest_path)
    output = root / "results"
    result = await ProofFlowRunner(
        repo_url=str(repo),
        config=ProofRunConfig(
            output_dir=str(output),
            max_actions=400,
            max_model_calls=max_model_calls,
            exploration_fraction=0.0,
            validation_manifest=str(manifest_path) if with_validation else None,
        ),
        command_runner=_SanitizerRunner() if with_validation else None,
        model_client_factory=lambda route: llm,
    ).arun()
    return result, ProofStore(output / result.session_id)


def _falsification_actions(store: ProofStore) -> list[Action]:
    return [
        action for action in store.latest(Action).values() if action.template.startswith("falsify:")
    ]


@pytest.mark.asyncio
async def test_truncated_falsification_never_certifies_a_finding(tmp_path) -> None:
    baseline_llm = _AgreeableLLM()
    baseline, baseline_store = await _run_proof_flow(tmp_path, "baseline", baseline_llm)

    # With room for the whole falsification plan the candidate is a finding, so
    # anything weaker below is caused by the budget alone.
    assert [certificate.kind for certificate in baseline.certificates] == [CertificateKind.FINDING]
    planned_tasks = len(_falsification_actions(baseline_store))
    assert planned_tasks >= 5

    llm = _AgreeableLLM()
    result, store = await _run_proof_flow(
        tmp_path,
        "truncated",
        llm,
        max_model_calls=baseline_llm.calls["BoundedProofJudgment"] + 1,
    )

    assert llm.calls["FalsificationJudgment"] == 1
    assert [certificate.kind for certificate in result.certificates] == [CertificateKind.INCOMPLETE]
    assert "finite falsification plan is incomplete" in result.certificates[0].reason
    assert result.findings == []
    assert result.status == "incomplete"

    statuses = Counter(action.status for action in _falsification_actions(store))
    assert statuses == {
        ActionStatus.COMPLETED: 1,
        ActionStatus.BUDGET_EXHAUSTED: planned_tasks - 1,
    }
    assert len(result.certificates[0].falsification_action_ids) == planned_tasks
    plan = json.loads(
        (store.root / "falsification" / f"{result.candidates[0].logical_id}.json").read_text()
    )
    assert plan["complete"] is False
    assert plan["outcome"] == "incomplete"


@pytest.mark.asyncio
async def test_identical_no_counterexample_answers_do_not_collide_across_candidates(
    tmp_path,
) -> None:
    result, store = await _run_proof_flow(tmp_path, "pair", _AgreeableLLM(), candidates=2)

    assert len(result.candidates) == 2
    failures = [
        (action.template, action.error)
        for action in _falsification_actions(store)
        if action.status != ActionStatus.COMPLETED
    ]
    assert failures == []
    assert [certificate.kind for certificate in result.certificates] == [
        CertificateKind.FINDING,
        CertificateKind.FINDING,
    ]


@pytest.mark.asyncio
async def test_model_cannot_prove_a_concrete_trigger_without_validation(tmp_path) -> None:
    result, store = await _run_proof_flow(
        tmp_path,
        "no-validation",
        _AgreeableLLM(),
        with_validation=False,
    )

    obligations = {
        obligation.logical_id: obligation for obligation in store.latest(Obligation).values()
    }
    statuses = {obligation.predicate: obligation.status for obligation in obligations.values()}
    assert statuses[_TRIGGER] == ObligationStatus.UNKNOWN
    assert statuses[_RUNTIME] == ObligationStatus.UNKNOWN
    model_actions_on_dynamic_gates = [
        (obligations[action.obligation_ids[0]].predicate, action.template)
        for action in store.latest(Action).values()
        if action.model_route
        and action.obligation_ids
        and obligations[action.obligation_ids[0]].predicate in _DYNAMIC_ONLY_ACTIONS
        and not action.template.startswith("falsify:")
    ]
    assert model_actions_on_dynamic_gates == []
    assert [certificate.kind for certificate in result.certificates] == [CertificateKind.INCOMPLETE]


def _dynamic_gate_graph(tmp_path, predicate: str, available_actions: list[str]):
    store = ProofStore(tmp_path / "session")
    graph = ProofGraph(store, "snapshot-1")
    candidate = Candidate(
        snapshot_id="snapshot-1",
        title="memory write",
        invariant_families=["spatial_safety"],
        suspected_mechanism="allocation_access_extent_contrast",
        generator="test",
        proof_plan_ids=["memory-write-v1"],
    )
    graph.add_candidate(candidate)
    obligation = Obligation(
        snapshot_id="snapshot-1",
        candidate_id=candidate.logical_id,
        proof_plan_id="memory-write-v1",
        predicate=predicate,
        available_actions=available_actions,
    )
    graph.add_obligation(obligation)
    return store, graph, candidate, obligation


@pytest.mark.parametrize("predicate", [_TRIGGER, _RUNTIME])
def test_scheduler_spends_no_model_calls_on_dynamic_only_obligations(tmp_path, predicate) -> None:
    store, graph, candidate, _obligation = _dynamic_gate_graph(
        tmp_path,
        predicate,
        _DYNAMIC_ONLY_ACTIONS[predicate],
    )
    scheduler = ActionScheduler(store, graph)

    scheduled: list[Action] = []
    while (action := scheduler.next_action(candidate)) is not None:
        scheduled.append(action)
        # What the engine records when no validation manifest matches.
        scheduler.complete(action, status=ActionStatus.FAILED, error="no validation command")

    assert [action.template for action in scheduled] == _DYNAMIC_ONLY_ACTIONS[predicate]
    assert all(action.model_route is None for action in scheduled)
    assert scheduler.state().model_calls == 0


def _certify_proven_obligation(tmp_path, available_actions: list[str], evidence_kind: str):
    store, graph, candidate, obligation = _dynamic_gate_graph(
        tmp_path,
        _TRIGGER,
        available_actions,
    )
    evidence = Evidence(
        snapshot_id="snapshot-1",
        kind=evidence_kind,
        observations=[{"conclusion": "The trigger satisfies the path."}],
        provenance=Provenance(producer="test"),
    )
    graph.add_evidence(evidence)
    claim = Claim(
        snapshot_id="snapshot-1",
        predicate=_TRIGGER,
        subject=candidate.logical_id,
        object="The trigger satisfies the path.",
        status=ObligationStatus.PROVEN,
        supporting_evidence_ids=[evidence.logical_id],
    )
    graph.add_claim(claim)
    graph.resolve_obligation(
        obligation.logical_id,
        ObligationStatus.PROVEN,
        supporting_claim_ids=[claim.logical_id],
    )
    certificate = CertificateCompiler(store, graph).compile(
        candidate,
        threat_model=None,
        facts=[],
    )
    return certificate, obligation, claim


def test_model_judgment_cannot_certify_a_dynamic_only_obligation(tmp_path) -> None:
    certificate, obligation, claim = _certify_proven_obligation(
        tmp_path,
        _DYNAMIC_ONLY_ACTIONS[_TRIGGER],
        "bounded_model_judgment",
    )

    assert obligation.logical_id in certificate.unresolved_obligation_ids
    assert claim.logical_id not in certificate.claim_ids
    assert certificate.report_claims == []


def test_runtime_evidence_still_certifies_a_dynamic_only_obligation(tmp_path) -> None:
    certificate, obligation, claim = _certify_proven_obligation(
        tmp_path,
        _DYNAMIC_ONLY_ACTIONS[_TRIGGER],
        "sanitizer_crash",
    )

    assert obligation.logical_id not in certificate.unresolved_obligation_ids
    assert certificate.claim_ids == [claim.logical_id]


def test_model_judgment_still_certifies_an_obligation_that_permits_it(tmp_path) -> None:
    certificate, obligation, claim = _certify_proven_obligation(
        tmp_path,
        ["symbolic_execution", "bounded_model_judgment"],
        "bounded_model_judgment",
    )

    assert obligation.logical_id not in certificate.unresolved_obligation_ids
    assert certificate.claim_ids == [claim.logical_id]


@pytest.mark.asyncio
async def test_conflicting_evidence_judgment_writes_no_proven_claim(tmp_path) -> None:
    _store, _graph, candidate, obligation = _dynamic_gate_graph(
        tmp_path,
        "unsafe_access_crosses_security_boundary",
        ["threat_model_query", "bounded_model_judgment"],
    )
    packet = ContextPacketBuilder().build(
        candidate,
        obligation,
        [],
        [],
        [],
        CompletenessManifest(snapshot_id="snapshot-1", items={}),
    )

    resolution = await BoundedModelResolver(
        _JudgmentLLM(
            {
                "status": "conflicting_evidence",
                "conclusion": "The supplied facts disagree about the boundary.",
            }
        )
    ).resolve(candidate, obligation, packet)

    assert resolution.status == ObligationStatus.CONFLICTING_EVIDENCE
    assert resolution.claims == []
    assert resolution.evidence == []
    assert resolution.blocked_reason == "The supplied facts disagree about the boundary."
