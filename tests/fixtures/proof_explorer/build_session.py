"""Build the proof-explorer demo session with the real proof-engine parts.

The session under ``session/`` is the output of this script, so every record
in it was produced and validated by the classes in
``clearwing.sourcehunt.proof``. Nothing in it is typed by hand.

What is real: fact extraction over ``repo/decoder.py``, the completeness
manifest, proof plans and their obligation graph, threat models and
assumptions, the mechanical resolver, context packets, the bounded model
resolver, the falsification plan, dependency invalidation, and the certificate
compiler that decides finding / rejection / incomplete.

What is scripted, so the demo costs nothing and never changes: which three
candidates are investigated, and the text each model route replies with. The
replies still go through the real resolvers, which reject any citation that is
not in the context packet. Scripted routes report a ``scripted-*`` model name.

Usage::

    python tests/fixtures/proof_explorer/build_session.py [output_dir]
"""

from __future__ import annotations

import asyncio
import json
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

from clearwing.sourcehunt.proof import (
    Action,
    ActionScheduler,
    ActionStatus,
    AssumptionBuilder,
    BoundedFalsifier,
    BoundedModelResolver,
    Candidate,
    Certificate,
    CertificateCompiler,
    CertificateKind,
    CompletenessManifest,
    ContextPacketBuilder,
    Fact,
    FactExtractor,
    FalsificationPlanner,
    MechanicalResolver,
    ModelRoutePolicy,
    Obligation,
    ObligationStatus,
    ProofGraph,
    ProofPlanRegistry,
    ProofStore,
    RepositorySnapshot,
    Resolution,
    ThreatModel,
    ThreatModelBuilder,
    apply_resolution,
    is_dynamic_action,
)

FIXTURE_DIR = Path(__file__).resolve().parent
REPO_DIR = FIXTURE_DIR / "repo"
SESSION_DIR = FIXTURE_DIR / "session"
SESSION_ID = "proof-demo"

_SETTLED = {ObligationStatus.PROVEN, ObligationStatus.DISPROVEN}
_PREDICATE_MARKER = "Resolve only this predicate: "


@dataclass(frozen=True)
class Reply:
    """One scripted model answer. ``cite`` names the fact kinds it cites."""

    status: str
    conclusion: str
    cite: tuple[str, ...] = ()
    missing_context: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    contradicts: str = ""


@dataclass(frozen=True)
class Scenario:
    """A candidate to investigate and what each model route says about it."""

    function: str
    draft: dict[str, object]
    local: dict[str, Reply]
    frontier: dict[str, Reply]
    falsifier: dict[str, Reply]


class ScriptedModel:
    """Stands in for one LLM route: it answers from a table, offline."""

    provider_name = "fixture"

    def __init__(self, route: str, replies: dict[str, Reply]):
        self.model_name = f"scripted-{route.removeprefix('proof_')}-model"
        self.replies = replies

    async def aask_text(self, *, user: str, response_schema_name: str, **_: object):
        packet = json.loads(user)
        if response_schema_name == "FalsificationJudgment":
            body = self._falsification(packet)
        else:
            body = self._judgment(packet)
        return SimpleNamespace(first_text=json.dumps(body), texts=[])

    def _judgment(self, packet: dict) -> dict:
        predicate = packet["question"].split(_PREDICATE_MARKER, 1)[1]
        reply = self.replies[predicate]
        return {
            "status": reply.status,
            "conclusion": reply.conclusion,
            "cited_fact_ids": [
                excerpt["fact_id"]
                for excerpt in packet["excerpts"]
                if excerpt["kind"] in reply.cite
            ],
            "missing_context": list(reply.missing_context),
            "limitations": list(reply.limitations),
        }

    def _falsification(self, packet: dict) -> dict:
        objective = packet["objective"]
        reply = next(
            (reply for phrase, reply in self.replies.items() if phrase in objective),
            Reply(
                "no_counterexample",
                "Re-reading the cited assignments produced no counterexample for this objective.",
                cite=("assignment",),
            ),
        )
        contradicted = next(
            (
                obligation["id"]
                for obligation in packet["obligations"]
                if obligation["predicate"] == reply.contradicts
            ),
            None,
        )
        return {
            "status": reply.status,
            "conclusion": reply.conclusion,
            "contradicted_obligation_id": contradicted,
            "cited_fact_ids": [
                fact["id"] for fact in packet["facts"] if fact["kind"] in reply.cite
            ],
        }


SCENARIOS = (
    Scenario(
        function="decode_slice",
        draft={
            "title": "Live slice number may alias the reserved sentinel in state_table",
            "invariant_families": ["representation_domain_safety", "state_machine_safety"],
            "suspected_mechanism": "live_identifier_aliases_reserved_sentinel",
            "source_symbols": ["slice_num"],
            "transformations": ["slice_num is stored in state_table"],
            "state_sinks": ["state_table"],
            "suspected_invariants": [
                "valid identifier domain does not intersect reserved sentinel domain",
            ],
        },
        local={
            "attacker_controls_identifier_progression": Reply(
                "proven",
                "slice_num is a parameter of decode_slice and is incremented once per call, "
                "so the caller chooses how far it advances.",
                cite=("parameter", "counter_update"),
            ),
            "no_effective_upper_bound_guard": Reply(
                "proven",
                "No comparison of slice_num against 0xFFFF precedes the write to state_table.",
                cite=("assignment", "counter_update"),
                limitations=("Only guards inside decode_slice were visible.",),
            ),
            "consumer_cannot_distinguish_live_id_from_sentinel": Reply(
                "unknown",
                "The packet does not show how readers of state_table interpret 0xFFFF.",
                missing_context=("readers of state_table",),
            ),
            "collision_changes_security_relevant_state": Reply(
                "proven",
                "A slot holding a live slice number equal to 0xFFFF is read back as unowned, "
                "which changes which neighbour the decoder trusts.",
                cite=("sentinel_use", "memory_access"),
            ),
        },
        frontier={
            "consumer_cannot_distinguish_live_id_from_sentinel": Reply(
                "proven",
                "state_table is initialised to 0xFFFF and the same slots store live slice "
                "numbers; the read at the return statement carries no separate ownership flag.",
                cite=("sentinel_use", "assignment", "memory_access"),
            ),
        },
        falsifier={},
    ),
    Scenario(
        function="decode_slice_checked",
        draft={
            "title": "Live slice number may alias the reserved sentinel in checked_table",
            "invariant_families": ["representation_domain_safety", "state_machine_safety"],
            "suspected_mechanism": "live_identifier_aliases_reserved_sentinel",
            "source_symbols": ["slice_id"],
            "transformations": ["slice_id is stored in checked_table"],
            "state_sinks": ["checked_table"],
            "suspected_invariants": [
                "valid identifier domain does not intersect reserved sentinel domain",
            ],
        },
        local={
            "attacker_controls_identifier_progression": Reply(
                "proven",
                "slice_id is a parameter of decode_slice_checked and is incremented once per call.",
                cite=("parameter", "counter_update"),
            ),
        },
        frontier={},
        falsifier={},
    ),
    Scenario(
        function="copy_block",
        draft={
            "title": "Packet copy may exceed the 64-byte block in copy_block",
            "invariant_families": ["spatial_safety"],
            "suspected_mechanism": "allocation_access_extent_contrast",
            "source_symbols": ["length"],
            "transformations": ["length selects the extent written into block"],
            "state_sinks": ["block"],
            "suspected_invariants": ["every write stays inside the live allocation"],
        },
        local={
            "attacker_reaches_memory_operation": Reply(
                "proven",
                "packet and length are parameters of copy_block and both reach the slice write.",
                cite=("parameter", "memory_access"),
            ),
            "object_bounds_established": Reply(
                "proven",
                "block is allocated with a constant extent of 64 bytes.",
                cite=("allocation",),
            ),
            "behavior_occurs_in_realistic_configuration": Reply(
                "blocked",
                "No build or deployment configuration is in the packet.",
                missing_context=("build and deployment configuration",),
            ),
            "incorrect_state_reaches_memory_access": Reply(
                "unknown",
                "The packet does not show whether length is constrained before the write.",
                missing_context=("callers of copy_block",),
            ),
            "access_exceeds_live_object_bounds": Reply(
                "proven",
                "length is not compared with the 64-byte extent before the slice write.",
                cite=("allocation", "memory_access"),
            ),
        },
        frontier={
            "behavior_occurs_in_realistic_configuration": Reply(
                "blocked",
                "The deployment configuration is still missing after escalation.",
                missing_context=("build and deployment configuration",),
            ),
            "incorrect_state_reaches_memory_access": Reply(
                "proven",
                "length flows unchanged from the parameter into the slice bounds of the write.",
                cite=("parameter", "memory_access"),
            ),
        },
        falsifier={
            "padding, allocation, or alias semantics": Reply(
                "counterexample_found",
                "grow_block extends block to length bytes before the write, so the 64-byte "
                "extent recorded at allocation is not the extent of the live object.",
                cite=("call", "assignment"),
                contradicts="object_bounds_established",
            ),
        },
    ),
)


class DemoInvestigation:
    """Drives the engine parts in the order the proof flow runs them."""

    def __init__(self, store: ProofStore, snapshot: RepositorySnapshot):
        extraction = FactExtractor(REPO_DIR, snapshot.id, store=store).extract()
        self.store = store
        self.facts: list[Fact] = extraction.facts
        self.completeness: CompletenessManifest = extraction.completeness
        self.graph = ProofGraph(store, snapshot.id)
        self.scheduler = ActionScheduler(store, self.graph)
        self.plans = ProofPlanRegistry()
        self.routes = ModelRoutePolicy()

    async def run(self, scenario: Scenario) -> Certificate:
        candidate, threat = self._register(scenario)
        await self._resolve_obligations(candidate, threat, scenario)
        self.graph.materialize(candidate.logical_id)
        rejected = any(
            obligation.decisive_rejection and obligation.status == ObligationStatus.DISPROVEN
            for obligation in self.graph.candidate_obligations(candidate.logical_id)
        )
        falsification_ids = (
            [] if rejected else await self._falsify(candidate, threat, scenario.falsifier)
        )
        return CertificateCompiler(self.store, self.graph, plan_registry=self.plans).compile(
            candidate,
            threat_model=threat,
            facts=self.facts,
            falsification_action_ids=falsification_ids,
        )

    def _register(self, scenario: Scenario) -> tuple[Candidate, ThreatModel]:
        """Attach the threat model, assumptions and proof-plan obligations."""
        draft = Candidate(
            snapshot_id=self.graph.snapshot_id,
            fact_ids=[
                fact.id
                for fact in self.facts
                if fact.location is not None and fact.location.function == scenario.function
            ],
            generator="proof-explorer-fixture",
            **scenario.draft,
        )
        threat = ThreatModelBuilder().build(draft, self.facts)
        assumptions = AssumptionBuilder().build(draft, threat)
        plans = self.plans.select(draft)
        obligations = self.plans.instantiate(draft, plans)
        candidate = Candidate.model_validate(
            {
                **draft.model_dump(mode="python"),
                "id": "",
                "threat_model_id": threat.logical_id,
                "assumption_ids": [assumption.logical_id for assumption in assumptions],
                "proof_plan_ids": [plan.id for plan in plans],
                "obligation_ids": [obligation.logical_id for obligation in obligations],
            }
        )
        self.store.append(threat)
        self.graph.add_candidate(candidate)
        for assumption in assumptions:
            self.graph.add_assumption(assumption)
        for obligation in obligations:
            self.graph.add_obligation(obligation)
        return candidate, threat

    async def _resolve_obligations(
        self, candidate: Candidate, threat: ThreatModel, scenario: Scenario
    ) -> None:
        """Work through obligations as their dependencies become satisfied."""
        attempted: set[str] = set()
        while True:
            ready = [
                obligation
                for obligation in self.graph.ready_obligations(candidate.logical_id)
                if obligation.logical_id not in attempted
            ]
            if not ready:
                return
            for obligation in ready:
                attempted.add(obligation.logical_id)
                await self._resolve(candidate, threat, obligation, scenario)

    async def _resolve(
        self, candidate: Candidate, threat: ThreatModel, obligation: Obligation, scenario: Scenario
    ) -> None:
        """Deterministic rule first, then the local model, then the frontier model."""
        template = obligation.available_actions[0]
        mechanical = (
            None
            if is_dynamic_action(template)
            else MechanicalResolver().resolve(candidate, obligation, self.facts, self.completeness)
        )
        self._record(candidate, obligation, template, None, mechanical)

        replies = {"proof_local": scenario.local, "proof_frontier": scenario.frontier}
        for prior_attempts in (0, 1):
            if self.graph.obligations[obligation.logical_id].status in _SETTLED:
                return
            route = self.routes.route("bounded_model_judgment", prior_attempts=prior_attempts)
            if obligation.predicate not in replies[route]:
                return
            packet = ContextPacketBuilder().build(
                candidate,
                obligation,
                self.facts,
                list(self.graph.evidence.values()),
                list(self.graph.claims.values()),
                self.completeness,
                threat_model=threat,
                assumptions=list(self.graph.assumptions.values()),
            )
            self.store.append(packet)
            model = ScriptedModel(route, replies[route])
            judgment = await BoundedModelResolver(model).resolve(candidate, obligation, packet)
            self._record(candidate, obligation, "bounded_model_judgment", route, judgment)

    def _record(
        self,
        candidate: Candidate,
        obligation: Obligation,
        template: str,
        route: str | None,
        resolution: Resolution | None,
    ) -> None:
        """Log one action attempt and apply whatever it concluded."""
        action = Action(
            snapshot_id=candidate.snapshot_id,
            candidate_id=candidate.logical_id,
            obligation_ids=[obligation.logical_id],
            template=template,
            model_route=route,
        )
        self.store.append(action)
        running = self.scheduler.complete(action, status=ActionStatus.RUNNING)
        if resolution is None:
            self.scheduler.complete(
                running,
                status=ActionStatus.FAILED,
                error="mechanical action produced no conclusive evidence",
            )
            return
        apply_resolution(self.graph, self.store, obligation, resolution)
        self.scheduler.complete(
            running,
            status=ActionStatus.COMPLETED,
            evidence_ids=[evidence.logical_id for evidence in resolution.evidence],
            claim_ids=[claim.logical_id for claim in resolution.claims],
        )

    async def _falsify(
        self, candidate: Candidate, threat: ThreatModel, replies: dict[str, Reply]
    ) -> list[str]:
        """Run the finite falsification plan with an independent model route."""
        planner = FalsificationPlanner()
        actions = planner.plan(
            self.store,
            candidate,
            self.graph.candidate_obligations(candidate.logical_id),
            list(self.graph.claims.values()),
        )
        falsifier = BoundedFalsifier(ScriptedModel("proof_falsifier", replies))
        for action in actions:
            running = self.scheduler.complete(action, status=ActionStatus.RUNNING)
            execution = await falsifier.execute(
                running,
                candidate,
                self.graph.candidate_obligations(candidate.logical_id),
                self.facts,
                self.completeness,
                threat_model=threat,
                assumptions=list(self.graph.assumptions.values()),
            )
            if execution.resolution is not None:
                contradicted = execution.resolution.evidence[0].contradicts[0]
                apply_resolution(
                    self.graph,
                    self.store,
                    self.graph.obligations[contradicted],
                    execution.resolution,
                )
            else:
                for evidence in execution.evidence:
                    self.graph.add_evidence(evidence)
            self.scheduler.complete(
                running,
                status=ActionStatus.COMPLETED if execution.completed else ActionStatus.FAILED,
                evidence_ids=[evidence.logical_id for evidence in execution.evidence],
                claim_ids=[
                    claim.logical_id
                    for claim in (execution.resolution.claims if execution.resolution else [])
                ],
                error=execution.error,
            )
        planner.materialize(self.store, candidate)
        return [action.logical_id for action in actions]


def build_session(session_dir: str | Path = SESSION_DIR) -> Path:
    """Write a fresh demo session to ``session_dir`` and return its path."""
    session_dir = Path(session_dir)
    if session_dir.exists():
        shutil.rmtree(session_dir)
    store = ProofStore(session_dir)
    snapshot = RepositorySnapshot(
        repo_path="tests/fixtures/proof_explorer/repo",
        feature_flags={"flow": "proof", "falsification": True},
        tool_versions={"command_runner": "not_required", "models": "scripted"},
    )
    store.append(snapshot)
    for source in sorted(REPO_DIR.glob("*.py")):
        store.store_artifact(
            source.read_bytes(),
            media_type="text/x-python",
            name=source.name,
            metadata={"role": "analysed_source"},
        )

    investigation = DemoInvestigation(store, snapshot)
    certificates = [asyncio.run(investigation.run(scenario)) for scenario in SCENARIOS]
    incomplete = any(certificate.kind == CertificateKind.INCOMPLETE for certificate in certificates)
    store.write_manifest(
        {
            "schema_version": 1,
            "engine": "proof",
            "session_id": SESSION_ID,
            "status": "incomplete" if incomplete else "completed",
            "snapshot_id": snapshot.id,
            "repository": {"path": snapshot.repo_path, "url": "", "commit": ""},
            "languages": {"python": 1},
            "candidate_count": len(certificates),
            "certificate_counts": {
                kind.value: sum(certificate.kind == kind for certificate in certificates)
                for kind in CertificateKind
            },
        }
    )
    # The store also writes per-record JSON views of the JSONL collections. The
    # explorer never reads them and they would triple the size of the fixture.
    for view in (
        "proof-graphs",
        "falsification",
        "certificates/findings",
        "certificates/rejections",
        "certificates/incomplete",
    ):
        shutil.rmtree(store.root / view)
    (store.root / "facts" / "extraction-coverage.json").unlink(missing_ok=True)
    return store.root


if __name__ == "__main__":
    print(build_session(*sys.argv[1:2]))
