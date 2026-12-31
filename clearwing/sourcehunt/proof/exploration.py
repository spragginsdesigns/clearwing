"""Bounded exploratory lane that can only emit structured candidates."""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Any

from pydantic import Field

from clearwing.llm.native import StructuredReplyError, check_structured_reply

from .models import Candidate, CompletenessManifest, Fact, StrictModel

# The only family names a proposal may use. The model is told these names twice:
# in the system prompt and in the reply schema. Sorted so both read the same way.
INVARIANT_FAMILIES = (
    "authority_safety",
    "concurrency_safety",
    "cryptographic_safety",
    "injection_safety",
    "parser_safety",
    "representation_domain_safety",
    "resource_safety",
    "spatial_safety",
    "state_machine_safety",
    "temporal_safety",
)


class ExploratoryProposal(StrictModel):
    title: str
    suspected_mechanism: str
    # The schema sent to the model lists the accepted names, so a provider that
    # enforces schemas can only return those. The field itself stays a plain
    # string list: a provider that does not enforce the schema may still send
    # another name, and that must cost one proposal, not the whole reply.
    invariant_families: list[str] = Field(
        json_schema_extra={"items": {"type": "string", "enum": list(INVARIANT_FAMILIES)}}
    )
    cited_fact_ids: list[str]
    source_symbols: list[str] = Field(default_factory=list)
    transformations: list[str] = Field(default_factory=list)
    state_sinks: list[str] = Field(default_factory=list)
    impact_sinks: list[str] = Field(default_factory=list)
    suspected_invariants: list[str] = Field(default_factory=list)
    unresolved_questions: list[str] = Field(default_factory=list)


class ExplorationOutput(StrictModel):
    proposals: list[ExploratoryProposal]
    ignored_areas: list[str] = Field(default_factory=list)
    proposed_new_invariant_families: list[str] = Field(default_factory=list)


class ExploratoryLane:
    SYSTEM_PROMPT = f"""You are the bounded exploratory lane of a vulnerability
hunt. Look for architectural trust transitions and interactions not already
captured by common source/sink patterns. You may propose hypotheses only.
Every proposal must cite supplied fact IDs and name unresolved questions.
Never claim a vulnerability, reachability, or impact.

Each proposal must name at least one of these invariant families, spelled
exactly: {", ".join(INVARIANT_FAMILIES)}.
A proposal that names none of them is discarded. If you think a family is
missing, also list your name for it in proposed_new_invariant_families."""

    def __init__(self, llm: Any, *, max_facts: int = 240):
        self.llm = llm
        self.max_facts = max_facts

    async def explore(
        self,
        snapshot_id: str,
        facts: list[Fact],
        completeness: CompletenessManifest,
        *,
        rejections: list[dict[str, int | str]] | None = None,
    ) -> tuple[list[Candidate], ExplorationOutput, dict[str, Any]]:
        selected = self._select_facts(facts)
        packet = {
            "snapshot_id": snapshot_id,
            "facts": [
                {
                    "id": fact.id,
                    "kind": fact.kind,
                    "subject": fact.subject,
                    "location": (fact.location.model_dump(mode="json") if fact.location else None),
                    "properties": fact.properties,
                }
                for fact in selected
            ],
            "completeness": completeness.model_dump(mode="json"),
            "permitted_result": "candidate proposals only",
        }
        # Ollama validates inside aask_text. Other clients may return raw text.
        try:
            response = await self.llm.aask_text(
                system=self.SYSTEM_PROMPT,
                user=json.dumps(packet, indent=2, default=str),
                response_schema=ExplorationOutput,
                response_schema_name="ExploratoryCandidateProposals",
            )
            output = check_structured_reply(response, ExplorationOutput)
        except StructuredReplyError as exc:
            if exc.missing_field == "proposals":
                raise StructuredReplyError("missing_proposals") from None
            raise
        allowed = {fact.id for fact in selected}
        candidates: list[Candidate] = []
        # Keep diagnostics out of the model payload. Index the original list so
        # duplicate proposals remain distinguishable without logging their text.
        if rejections is None:
            rejections = []
        # A candidate's identity covers its families, mechanism and symbols, not its
        # title or citations, so two proposals can describe the same candidate. The
        # proof graph refuses a second copy, so only the first one is kept.
        seen: set[str] = set()
        for index, proposal in enumerate(output.proposals):
            if not proposal.cited_fact_ids:
                rejections.append({"proposal_index": index, "reason": "missing_citations"})
                continue
            if not set(proposal.cited_fact_ids) <= allowed:
                rejections.append({"proposal_index": index, "reason": "unknown_citation"})
                continue
            invariant_families = [
                family for family in proposal.invariant_families if family in INVARIANT_FAMILIES
            ]
            if not invariant_families:
                rejections.append({"proposal_index": index, "reason": "unrecognized_family"})
                continue
            candidate = Candidate(
                snapshot_id=snapshot_id,
                title=proposal.title,
                invariant_families=invariant_families,
                suspected_mechanism=proposal.suspected_mechanism,
                source_symbols=proposal.source_symbols,
                transformations=proposal.transformations,
                state_sinks=proposal.state_sinks,
                impact_sinks=proposal.impact_sinks,
                suspected_invariants=proposal.suspected_invariants,
                fact_ids=proposal.cited_fact_ids,
                generator="bounded-exploratory-lane",
                generator_version="1",
                experimental=True,
            )
            if candidate.logical_id in seen:
                rejections.append({"proposal_index": index, "reason": "duplicate_proposal"})
                continue
            seen.add(candidate.logical_id)
            candidates.append(candidate)
        return candidates, output, packet

    def _select_facts(self, facts: list[Fact]) -> list[Fact]:
        by_kind: dict[str, list[Fact]] = defaultdict(list)
        for fact in facts:
            by_kind[fact.kind].append(fact)
        selected: list[Fact] = []
        kinds = sorted(by_kind)
        while len(selected) < self.max_facts and kinds:
            remaining: list[str] = []
            for kind in kinds:
                bucket = by_kind[kind]
                if bucket:
                    selected.append(bucket.pop(0))
                    if len(selected) >= self.max_facts:
                        break
                if bucket:
                    remaining.append(kind)
            kinds = remaining
        return selected
