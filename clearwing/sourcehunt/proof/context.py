"""Deterministic, bounded context packets for atomic model judgments."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from .models import (
    Assumption,
    Candidate,
    Claim,
    CompletenessItem,
    CompletenessManifest,
    CompletenessStatus,
    ContextPacket,
    Evidence,
    Fact,
    Obligation,
    ThreatModel,
)
from .source_index import SourceIndex, names_in

_CANDIDATE_ROLE = "candidate_function"
# Words in a model's `missing_context` that move a kind of slice to the front of
# the source budget. They only change the order; every kind is still offered.
_ROLE_WORDS = {
    "caller": ("caller", "entry", "reach"),
    "callee": ("callee", "helper"),
    "declaration": ("type", "struct", "declar", "field"),
}
_MAX_FUNCTIONS = 3
_MAX_DECLARATIONS = 6
_MAX_SLICES = 12
_MAX_LISTED_OMISSIONS = 20
_DECLARATION_MARGIN = 8


@dataclass(frozen=True)
class SliceRequest:
    """A source window worth showing, before any budget is applied."""

    role: str
    fact: Fact
    start: int
    end: int
    focus: int

    @property
    def label(self) -> str:
        return f"{self.role} {self.fact.subject} {_path(self.fact)}:{self.start}-{self.end}"


class ContextPacketBuilder:
    """Pack stored facts, and optionally their source, into one bounded packet.

    Source slices have their own budget on top of `max_tokens`, so adding them
    never pushes a fact out of a packet.
    """

    def __init__(
        self,
        *,
        max_tokens: int = 6000,
        max_excerpt_chars: int = 1200,
        source: SourceIndex | None = None,
        max_source_tokens: int = 4000,
        max_slice_lines: int = 80,
    ):
        self.max_tokens = max_tokens
        self.max_excerpt_chars = max_excerpt_chars
        self.source = source
        self.max_source_tokens = max_source_tokens
        self.max_slice_lines = max_slice_lines

    def build(
        self,
        candidate: Candidate,
        obligation: Obligation,
        facts: list[Fact],
        evidence: list[Evidence],
        claims: list[Claim],
        completeness: CompletenessManifest,
        threat_model: ThreatModel | None = None,
        assumptions: list[Assumption] | None = None,
        evaluation_hints: dict[str, object] | None = None,
        *,
        expand: bool = False,
        requested_context: list[str] | None = None,
    ) -> ContextPacket:
        candidate_fact_ids = set(candidate.fact_ids)
        relevant_facts = [fact for fact in facts if fact.id in candidate_fact_ids]
        relevant_facts.sort(
            key=lambda fact: (
                -self._relevance(fact, obligation),
                fact.location.file if fact.location else "",
                fact.location.line if fact.location else 0,
                fact.id,
            )
        )
        threat_payload = threat_model.model_dump(mode="json") if threat_model is not None else None
        assumption_aliases = set(candidate.assumption_ids)
        candidate_aliases = {candidate.id, candidate.logical_id}
        relevant_assumptions = sorted(
            (
                assumption
                for assumption in assumptions or []
                if assumption.id in assumption_aliases
                or assumption.logical_id in assumption_aliases
                or candidate_aliases.intersection(assumption.required_by)
            ),
            key=lambda assumption: assumption.logical_id,
        )
        assumption_summaries = [
            {
                "assumption_id": assumption.id,
                "logical_id": assumption.logical_id,
                "kind": assumption.kind,
                "statement": assumption.statement,
                "status": assumption.status,
                "scope": assumption.scope,
                "evidence_ids": assumption.evidence_ids,
            }
            for assumption in relevant_assumptions
        ]
        excerpts: list[dict[str, object]] = []
        selected_fact_ids: list[str] = []
        token_count = self._estimate_tokens(
            json.dumps(
                {
                    "question": obligation.description + obligation.predicate,
                    "threat_model": threat_payload,
                    "assumptions": assumption_summaries,
                    "evaluation_hints": evaluation_hints or {},
                    "completeness": completeness.model_dump(mode="json"),
                    "permitted_outputs": [
                        "proven",
                        "disproven",
                        "unknown",
                        "blocked",
                        "conflicting_evidence",
                    ],
                },
                sort_keys=True,
                default=str,
            )
        )
        if token_count > self.max_tokens:
            raise ValueError(
                "Context packet budget is too small for its mandatory threat "
                "model and completeness manifest"
            )
        relevant_claims = sorted(
            (claim for claim in claims if claim.subject in candidate_aliases),
            key=lambda claim: (
                -self._text_relevance(
                    f"{claim.predicate} {claim.object}",
                    obligation,
                ),
                claim.id,
            ),
        )
        evidence_by_id = {
            identifier: item for item in evidence for identifier in (item.id, item.logical_id)
        }
        claim_ids: list[str] = []
        evidence_ids: list[str] = []
        claim_summaries: list[dict[str, object]] = []
        evidence_summaries: list[dict[str, object]] = []
        selected_evidence: set[str] = set()
        for claim in relevant_claims:
            summary: dict[str, object] = {
                "claim_id": claim.id,
                "predicate": claim.predicate,
                "object": claim.object,
                "status": claim.status,
                "supporting_evidence_ids": claim.supporting_evidence_ids,
                "contradicting_evidence_ids": claim.contradicting_evidence_ids,
            }
            summary_tokens = self._estimate_tokens(json.dumps(summary, sort_keys=True, default=str))
            if token_count + summary_tokens > self.max_tokens:
                continue
            claim_ids.append(claim.id)
            claim_summaries.append(summary)
            token_count += summary_tokens
            for evidence_id in [
                *claim.supporting_evidence_ids,
                *claim.contradicting_evidence_ids,
            ]:
                item = evidence_by_id.get(evidence_id)
                if item is None or item.id in selected_evidence:
                    continue
                evidence_summary = self._evidence_summary(item)
                evidence_tokens = self._estimate_tokens(
                    json.dumps(evidence_summary, sort_keys=True, default=str)
                )
                if token_count + evidence_tokens > self.max_tokens:
                    continue
                selected_evidence.add(item.id)
                evidence_ids.append(item.id)
                evidence_summaries.append(evidence_summary)
                token_count += evidence_tokens
        for fact in relevant_facts:
            excerpt = self._fact_excerpt(fact)
            excerpt_tokens = self._estimate_tokens(json.dumps(excerpt, sort_keys=True, default=str))
            if token_count + excerpt_tokens > self.max_tokens:
                continue
            excerpts.append(excerpt)
            selected_fact_ids.append(fact.id)
            token_count += excerpt_tokens

        source_slices: list[dict[str, object]] = []
        if self.source is not None:
            source_slices, slice_facts, coverage = self._source_slices(
                candidate, facts, expand=expand, requested_context=requested_context or []
            )
            # A model can cite only fact IDs, so facts visible in a slice have
            # to be listed with the rest.
            for fact in slice_facts:
                if fact.id not in selected_fact_ids:
                    selected_fact_ids.append(fact.id)
                    excerpts.append(self._fact_excerpt(fact))
            token_count += self._slice_tokens(source_slices, slice_facts)
            completeness = CompletenessManifest(
                snapshot_id=completeness.snapshot_id,
                items={**completeness.items, "source_slices": coverage},
            )

        return ContextPacket(
            snapshot_id=candidate.snapshot_id,
            candidate_id=candidate.logical_id,
            obligation_id=obligation.logical_id,
            question=(
                f"{obligation.description}\nResolve only this predicate: {obligation.predicate}"
            ),
            fact_ids=selected_fact_ids,
            evidence_ids=evidence_ids,
            claim_ids=claim_ids,
            assumption_ids=[assumption.id for assumption in relevant_assumptions],
            evidence_summaries=evidence_summaries,
            claim_summaries=claim_summaries,
            assumption_summaries=assumption_summaries,
            evaluation_hints=evaluation_hints or {},
            threat_model=threat_payload,
            excerpts=excerpts,
            source_slices=source_slices,
            permitted_outputs=[
                "proven",
                "disproven",
                "unknown",
                "blocked",
                "conflicting_evidence",
            ],
            token_count=token_count,
            completeness=completeness,
        )

    def can_expand(
        self,
        candidate: Candidate,
        facts: list[Fact],
        requested_context: list[str] | None = None,
    ) -> bool:
        """Return whether expansion would show source the first packet did not."""

        if self.source is None:
            return False
        slices, _facts, _coverage = self._source_slices(
            candidate, facts, expand=True, requested_context=requested_context or []
        )
        return any(item["role"] != _CANDIDATE_ROLE for item in slices)

    def _source_slices(
        self,
        candidate: Candidate,
        facts: list[Fact],
        *,
        expand: bool,
        requested_context: list[str],
    ) -> tuple[list[dict[str, object]], list[Fact], CompletenessItem]:
        """Read the requested windows until a cap is hit, recording what is left out."""

        requests, dropped = self._slice_requests(candidate, facts, expand, requested_context)
        slices: list[dict[str, object]] = []
        slice_facts: list[Fact] = []
        included: list[str] = []
        token_count = 0
        budget_spent = False
        for request in requests:
            if budget_spent or len(slices) >= _MAX_SLICES:
                dropped.append(f"{request.label} (source budget)")
                continue
            # Members of one struct share a window, so show it only once.
            if request.role == "declaration" and any(
                item["file"] == _path(request.fact)
                and f"\n{request.focus}: " in f"\n{item['text']}"
                for item in slices
            ):
                slice_facts.append(request.fact)
                token_count += self._slice_tokens([], [request.fact])
                continue
            item, visible = self._read_slice(request)
            if item is None:
                dropped.append(f"{request.label} (source unavailable)")
                continue
            tokens = self._slice_tokens([item], visible)
            if token_count + tokens > self.max_source_tokens:
                # Stop here instead of reading every remaining file to look for
                # a slice small enough to fit.
                budget_spent = True
                dropped.append(f"{request.label} (source budget)")
                continue
            token_count += tokens
            slices.append(item)
            slice_facts.extend(visible)
            included.append(f"{request.role} {request.fact.subject}")
            if item["truncated"]:
                dropped.append(f"{request.label} (truncated)")
        if len(dropped) > _MAX_LISTED_OMISSIONS:
            hidden = len(dropped) - _MAX_LISTED_OMISSIONS
            dropped = [*dropped[:_MAX_LISTED_OMISSIONS], f"{hidden} more"]
        # Never COMPLETE: callers that go through a pointer or a macro leave no
        # `call_edge` fact, so their absence here proves nothing.
        coverage = CompletenessItem(
            status=CompletenessStatus.PARTIAL if slices else CompletenessStatus.NOT_AVAILABLE,
            basis="function_range, call_edge, call and declaration facts",
            scope="; ".join(included),
            limitations=["indirect and macro-expanded calls are not listed"],
            unresolved=dropped,
        )
        return slices, slice_facts, coverage

    def _slice_requests(
        self,
        candidate: Candidate,
        facts: list[Fact],
        expand: bool,
        requested_context: list[str],
    ) -> tuple[list[SliceRequest], list[str]]:
        assert self.source is not None
        candidate_ids = set(candidate.fact_ids)
        candidate_facts = [fact for fact in facts if fact.id in candidate_ids]
        functions = self.source.candidate_functions(candidate, facts)
        dropped = [
            f"{_CANDIDATE_ROLE} {function.subject} (function limit)"
            for function in functions[_MAX_FUNCTIONS:]
        ]
        functions = functions[:_MAX_FUNCTIONS]
        requests: list[SliceRequest] = []
        related: list[SliceRequest] = []
        for function in functions:
            start, end = _span(function)
            focus = max(
                (
                    fact.location.line
                    for fact in candidate_facts
                    if fact.location is not None
                    and fact.location.file == _path(function)
                    and start <= fact.location.line <= end
                ),
                default=start,
            )
            requests.append(SliceRequest(_CANDIDATE_ROLE, function, start, end, focus))
            if not expand:
                continue
            sites, unlocated = self.source.callers(function)
            dropped.extend(f"caller in {file} (call not located)" for file in unlocated)
            for site in sites:
                call_line = _span(site.call)[0]
                if site.caller is not None:
                    start, end = _span(site.caller)
                    related.append(SliceRequest("caller", site.caller, start, end, call_line))
                else:
                    start = max(1, call_line - _DECLARATION_MARGIN)
                    related.append(SliceRequest("caller", site.call, start, call_line, call_line))
            for callee in self.source.callees(function):
                start, end = _span(callee)
                related.append(SliceRequest("callee", callee, start, end, start))
        if expand:
            names = {*candidate.source_symbols, *candidate.state_sinks, *names_in(candidate_facts)}
            declarations = [
                fact
                for name in sorted(names)
                for fact in self.source.declarations(name)
                if not self.source.in_function(fact)
            ]
            for fact in declarations[:_MAX_DECLARATIONS]:
                line = _span(fact)[0]
                start = max(1, line - _DECLARATION_MARGIN)
                end = line + _DECLARATION_MARGIN
                related.append(SliceRequest("declaration", fact, start, end, line))
            dropped.extend(
                f"declaration {fact.subject} (declaration limit)"
                for fact in declarations[_MAX_DECLARATIONS:]
            )
        wanted = " ".join(requested_context).lower()
        related.sort(key=lambda item: not any(word in wanted for word in _ROLE_WORDS[item.role]))
        # A function that calls the candidate twice is one window, not two.
        unique: dict[tuple[str, int, int], SliceRequest] = {}
        for request in [*requests, *related]:
            unique.setdefault((_path(request.fact), *self._window(request)), request)
        return list(unique.values()), dropped

    def _window(self, request: SliceRequest) -> tuple[int, int]:
        """Clip a long function to the line cap.

        Three quarters of the window sits before the focus line, because guards
        and setup come before the operation they affect.
        """

        if request.end - request.start + 1 <= self.max_slice_lines:
            return request.start, request.end
        start = max(request.start, request.focus - self.max_slice_lines * 3 // 4)
        start = min(start, request.end - self.max_slice_lines + 1)
        return start, start + self.max_slice_lines - 1

    def _read_slice(self, request: SliceRequest) -> tuple[dict[str, object] | None, list[Fact]]:
        assert self.source is not None
        start, end = self._window(request)
        file = _path(request.fact)
        lines = self.source.read_lines(file, start, end)
        if not lines:
            return None, []
        item: dict[str, object] = {
            "role": request.role,
            "fact_id": request.fact.id,
            "file": file,
            "start_line": lines[0][0],
            "end_line": lines[-1][0],
            "truncated": start > request.start or end < request.end,
            "text": "\n".join(f"{number}: {text}" for number, text in lines),
        }
        return item, [request.fact, *self.source.guards_between(file, start, end)]

    def _slice_tokens(self, slices: list[dict[str, object]], facts: list[Fact]) -> int:
        payload = [*slices, *(self._fact_excerpt(fact) for fact in facts)]
        return sum(self._estimate_tokens(json.dumps(item, default=str)) for item in payload)

    def _relevance(self, fact: Fact, obligation: Obligation) -> int:
        terms = {
            term
            for term in re.findall(
                r"[a-z][a-z0-9_]+",
                f"{obligation.predicate} {obligation.description}".lower(),
            )
            if len(term) >= 4
        }
        haystack = " ".join(
            [
                fact.kind,
                fact.subject,
                fact.predicate,
                json.dumps(fact.properties, default=str),
            ]
        ).lower()
        score = sum(1 for term in terms if term in haystack)
        kind_boosts = {
            "guard": {"guard", "bound", "prevent"},
            "sentinel_use": {"sentinel", "reserved", "domain"},
            "assignment": {"domain", "identifier", "reach"},
            "memory_access": {"memory", "access", "object"},
            "memory_write": {"memory", "write", "object"},
            "call": {"reach", "call", "path"},
            "variable": {"type", "domain", "bound"},
            "field": {"type", "domain", "bound"},
        }
        score += len(kind_boosts.get(fact.kind, set()) & terms) * 3
        return score

    @staticmethod
    def _text_relevance(text: str, obligation: Obligation) -> int:
        terms = set(
            re.findall(
                r"[a-z][a-z0-9_]+",
                f"{obligation.predicate} {obligation.description}".lower(),
            )
        )
        lowered = text.lower()
        return sum(term in lowered for term in terms if len(term) >= 4)

    def _fact_excerpt(self, fact: Fact) -> dict[str, object]:
        properties = json.dumps(
            fact.properties,
            sort_keys=True,
            default=str,
        )
        if len(properties) > self.max_excerpt_chars:
            properties = properties[: self.max_excerpt_chars] + "…"
        return {
            "fact_id": fact.id,
            "kind": fact.kind,
            "subject": fact.subject,
            "predicate": fact.predicate,
            "location": (fact.location.model_dump(mode="json") if fact.location else None),
            "properties": properties,
            "provenance": fact.provenance.producer,
        }

    def _evidence_summary(self, evidence: Evidence) -> dict[str, object]:
        observations = json.dumps(
            evidence.observations,
            sort_keys=True,
            default=str,
        )
        if len(observations) > self.max_excerpt_chars:
            observations = observations[: self.max_excerpt_chars] + "…"
        return {
            "evidence_id": evidence.id,
            "kind": evidence.kind,
            "observations": observations,
            "artifact_uri": evidence.artifact_uri,
            "artifact_digest": evidence.artifact_digest,
            "reliability": evidence.reliability,
            "provenance": evidence.provenance.producer,
        }

    @staticmethod
    def _estimate_tokens(text: str) -> int:
        return max(1, (len(text) + 3) // 4)


def _path(fact: Fact) -> str:
    return fact.location.file if fact.location else ""


def _span(fact: Fact) -> tuple[int, int]:
    if fact.location is None:
        return 1, 1
    return fact.location.line, fact.location.end_line or fact.location.line
