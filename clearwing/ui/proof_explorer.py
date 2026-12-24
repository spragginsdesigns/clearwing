"""Read-only view of a proof session for the proof explorer.

A proof session is the directory ``ProofStore`` writes: append-only JSONL
collections of facts, candidates, obligations, actions, claims, evidence,
derivations and context packets, plus certificates and content-addressed
artifacts. This module turns one session into a single JSON document (the
obligation graph of every candidate with everything needed to explain each
node) and renders that document into one self-contained HTML page.

Session content is untrusted: it holds text copied from scanned repositories
and text written by models. Nothing here executes or interprets it.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from collections import defaultdict
from graphlib import TopologicalSorter
from pathlib import Path
from typing import Any

from clearwing.core.config import default_results_dir
from clearwing.sourcehunt.proof.models import (
    Action,
    Assumption,
    Candidate,
    Certificate,
    Claim,
    ContextPacket,
    Derivation,
    Evidence,
    Fact,
    Obligation,
    RepositorySnapshot,
    ThreatModel,
    VersionedRecord,
)
from clearwing.sourcehunt.proof.store import ProofStore
from clearwing.ui.html_embed import json_for_script

SESSIONS_DIR_ENV = "CLEARWING_PROOF_SESSIONS_DIR"

_SESSION_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_TEMPLATE = Path(__file__).parent / "web" / "static" / "proof_explorer.html"

# Who did the work behind an action, keyed by the model route it ran on.
# Mechanical and dynamic actions have no route.
_ORIGIN_BY_ROUTE = {
    None: "deterministic",
    "proof_local": "local_model",
    "proof_frontier": "frontier_model",
    "proof_falsifier": "falsifier_model",
}


class ProofSessionError(ValueError):
    """The requested directory is not a readable proof session."""


class ReadOnlyProofStore(ProofStore):
    """A proof store for looking only: opening it creates no directories.

    ``ProofStore`` lays out its sub-directories on construction. Doing that
    here would write into a session that is still running or was archived
    read-only.
    """

    def _create_layout(self) -> None:
        pass


def sessions_root() -> Path:
    """Directory whose sub-directories the web API may serve as sessions."""
    return Path(os.environ.get(SESSIONS_DIR_ENV) or default_results_dir("sourcehunt"))


def open_session(session_dir: str | Path) -> Path:
    """Return the resolved session directory, or refuse it.

    A directory qualifies only if its manifest says the proof engine wrote
    it. Sessions containing symbolic links are refused, so every later read
    stays inside the directory.
    """
    root = Path(session_dir).expanduser().resolve()
    _read_manifest(root)
    for path in root.rglob("*"):
        if path.is_symlink():
            raise ProofSessionError(f"Proof session contains a symbolic link: {path}")
    return root


def resolve_session(root: str | Path, session_id: str) -> Path:
    """Map a session id from a request onto a directory directly under ``root``."""
    if not _SESSION_ID.fullmatch(session_id):
        raise ProofSessionError("Invalid proof session id")
    base = Path(root).expanduser().resolve()
    candidate = (base / session_id).resolve()
    if candidate.parent != base:
        raise ProofSessionError("Invalid proof session id")
    return candidate


def list_sessions(root: str | Path) -> list[dict[str, Any]]:
    """Summarize every proof session directly under ``root``."""
    base = Path(root).expanduser()
    if not base.is_dir():
        return []
    sessions = []
    for entry in sorted(base.iterdir()):
        try:
            manifest = _read_manifest(resolve_session(base, entry.name))
        except ProofSessionError:
            continue
        sessions.append(
            {
                "session_id": entry.name,
                "status": manifest.get("status"),
                "repository": manifest.get("repository"),
                "candidate_count": manifest.get("candidate_count"),
                "certificate_counts": manifest.get("certificate_counts"),
            }
        )
    return sessions


def build_graph(session_dir: str | Path) -> dict[str, Any]:
    """Load a session and return the explorer document."""
    root = open_session(session_dir)
    try:
        return _SessionView(root).document()
    except (OSError, ValueError, RecursionError) as exc:
        raise ProofSessionError(f"Proof session could not be read: {exc}") from exc


def render_html(document: dict[str, Any]) -> str:
    """Render the explorer document into one self-contained HTML page.

    The page allows no network access at all, and its Content-Security-Policy
    names the exact script and style it ships with by hash. Even if session
    data somehow produced markup, the browser would refuse to run it.
    """
    template = _TEMPLATE.read_text(encoding="utf-8")
    style = template.split("<style>", 1)[1].split("</style>", 1)[0]
    script = template.split("<script>", 1)[1].split("</script>", 1)[0]
    return (
        template.replace("__STYLE_HASH__", _csp_hash(style), 1)
        .replace("__SCRIPT_HASH__", _csp_hash(script), 1)
        .replace("__PROOF_DATA__", json_for_script(document), 1)
    )


def _csp_hash(text: str) -> str:
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    return "sha256-" + base64.b64encode(digest).decode("ascii")


def _read_manifest(root: Path) -> dict[str, Any]:
    """Return the manifest of a proof session; anything else is refused."""
    path = root / "manifest.json"
    if path.is_symlink() or not path.is_file():
        raise ProofSessionError(f"Not a proof session (no manifest.json): {root}")
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise ProofSessionError(f"Unreadable proof session manifest: {root}") from exc
    if not isinstance(manifest, dict) or manifest.get("engine") != "proof":
        raise ProofSessionError(f"Not a proof session (manifest engine is not 'proof'): {root}")
    return manifest


def _origin(route: str | None) -> str:
    return _ORIGIN_BY_ROUTE.get(route, "model")


class _SessionView:
    """Latest state of one session, with every reference resolved.

    Records refer to each other sometimes by revision id and sometimes by
    logical id. ``_alias`` maps both spellings to ``(collection, logical_id)``
    so the document only ever uses logical ids.
    """

    def __init__(self, root: Path):
        self.root = root
        self.manifest = _read_manifest(root)
        self.store = ReadOnlyProofStore(root)
        snapshots = self.store.read_all(RepositorySnapshot)
        self.snapshot = snapshots[-1] if snapshots else None
        self._alias: dict[str, tuple[str, str]] = {}

        self.facts = self._load("fact", Fact)
        self.evidence = self._load("evidence", Evidence)
        self.claims = self._load("claim", Claim)
        self.assumptions = self._load("assumption", Assumption)
        self.threats = self._load("threat", ThreatModel)
        self.candidates = self._load("candidate", Candidate)
        # Every status an obligation has had, oldest first.
        self.status_history: dict[str, list[str]] = defaultdict(list)
        self.obligations = self._load("obligation", Obligation)
        packets = self._load("packet", ContextPacket)
        certificates = self._load("certificate", Certificate)
        derivations = self._load("derivation", Derivation)
        actions = sorted(
            self._load("action", Action).values(),
            key=lambda action: (action.created_at, action.logical_id),
        )
        self.packets = packets

        # Indexes, built once every alias is known, so that explaining a node
        # does not scan the whole session again.
        self.obligations_by_candidate: dict[str, list[Obligation]] = defaultdict(list)
        for obligation in sorted(self.obligations.values(), key=lambda item: item.logical_id):
            self.obligations_by_candidate[self._logical(obligation.candidate_id)].append(obligation)
        self.packets_by_obligation: dict[str, list[str]] = defaultdict(list)
        for packet in packets.values():
            self.packets_by_obligation[self._logical(packet.obligation_id)].append(
                packet.logical_id
            )
        # A re-issued certificate with another outcome is a new logical record,
        # so a candidate can have several. The newest one is the verdict.
        self.certificate_by_candidate = {
            self._logical(certificate.candidate_id): certificate
            for certificate in sorted(certificates.values(), key=lambda item: item.created_at)
        }
        self.derivation_by_claim = {
            claim_id: derivation
            for derivation in derivations.values()
            for claim_id in self._logicals(derivation.conclusion_claim_ids)
        }
        self.attempts_by_obligation: dict[str, list[Action]] = defaultdict(list)
        self.falsification_by_candidate: dict[str, list[Action]] = defaultdict(list)
        self.action_by_claim: dict[str, Action] = {}
        for action in actions:
            for claim_id in self._logicals(action.output_claim_ids):
                self.action_by_claim[claim_id] = action
            if action.template.startswith("falsify:"):
                self.falsification_by_candidate[self._logical(action.candidate_id)].append(action)
            else:
                for obligation_id in self._logicals(action.obligation_ids):
                    self.attempts_by_obligation[obligation_id].append(action)

    def _load(self, collection: str, model_type: type[VersionedRecord]) -> dict[str, Any]:
        """Read one collection and keep the highest revision of every record."""
        latest: dict[str, Any] = {}
        for record in sorted(self.store.read_all(model_type), key=lambda item: item.revision):
            self._alias[record.id] = (collection, record.logical_id)
            self._alias[record.logical_id] = (collection, record.logical_id)
            latest[record.logical_id] = record
            if isinstance(record, Obligation):
                self.status_history[record.logical_id].append(record.status.value)
        return latest

    def _logical(self, identifier: str) -> str:
        return self._alias[identifier][1] if identifier in self._alias else identifier

    def _logicals(self, identifiers: list[str]) -> list[str]:
        return [self._logical(identifier) for identifier in identifiers]

    def _references(self, identifiers: list[str]) -> list[dict[str, str]]:
        """Typed references, for lists that mix facts, evidence and claims."""
        return [
            {"type": self._alias[identifier][0], "id": self._alias[identifier][1]}
            if identifier in self._alias
            else {"type": "unknown", "id": identifier}
            for identifier in identifiers
        ]

    def document(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "session": self._session(),
            "candidates": [
                self._candidate(candidate)
                for candidate in sorted(self.candidates.values(), key=lambda item: item.created_at)
            ],
            "claims": {key: self._claim(claim) for key, claim in self.claims.items()},
            "evidence": {key: self._evidence(item) for key, item in self.evidence.items()},
            "facts": {key: self._fact(fact) for key, fact in self.facts.items()},
            "packets": {key: self._packet(packet) for key, packet in self.packets.items()},
            "artifacts": self._artifacts(),
        }

    def _session(self) -> dict[str, Any]:
        snapshot = self.snapshot
        counts = self.manifest.get("certificate_counts")
        return {
            "id": self.manifest.get("session_id") or self.root.name,
            "status": self.manifest.get("status"),
            "repository": {
                "path": snapshot.repo_path if snapshot else "",
                "url": snapshot.repo_url if snapshot else "",
                "commit": snapshot.commit if snapshot else "",
            },
            "snapshot_id": snapshot.id if snapshot else None,
            "certificate_counts": counts if isinstance(counts, dict) else {},
        }

    def _candidate(self, candidate: Candidate) -> dict[str, Any]:
        obligations = self.obligations_by_candidate[candidate.logical_id]
        own_ids = {obligation.logical_id for obligation in obligations}
        depths = self._depths(obligations)
        certificate = self.certificate_by_candidate.get(candidate.logical_id)
        threat = self.threats.get(self._logical(candidate.threat_model_id or ""))
        assumption_ids = self._logicals(candidate.assumption_ids)
        return {
            "id": candidate.logical_id,
            "title": candidate.title,
            "mechanism": candidate.suspected_mechanism,
            "invariant_families": candidate.invariant_families,
            "proof_plan_ids": candidate.proof_plan_ids,
            "source_symbols": candidate.source_symbols,
            "state_sinks": candidate.state_sinks,
            "impact_sinks": candidate.impact_sinks,
            "generator": candidate.generator,
            "certificate": certificate.model_dump(mode="json") if certificate else None,
            "threat_model": threat.model_dump(mode="json") if threat else None,
            "assumptions": [
                {
                    "kind": assumption.kind,
                    "statement": assumption.statement,
                    "status": assumption.status.value,
                }
                for assumption in self.assumptions.values()
                if assumption.logical_id in assumption_ids
            ],
            "nodes": [
                self._node(obligation, depths[obligation.logical_id]) for obligation in obligations
            ],
            "edges": [
                {"from": self._logical(dependency), "to": obligation.logical_id}
                for obligation in obligations
                for dependency in obligation.dependencies
                if self._logical(dependency) in own_ids
            ],
            "falsification": [
                self._falsification_attempt(action)
                for action in self.falsification_by_candidate[candidate.logical_id]
            ],
        }

    def _depths(self, obligations: list[Obligation]) -> dict[str, int]:
        """Layer of each obligation: one more than its deepest dependency.

        A dependency that was never written (the run stopped half-way) is
        left out here and reported on the node instead. A cycle raises
        ``CycleError``, a ``ValueError``, so a damaged session is refused
        rather than looped over.
        """
        own_ids = {obligation.logical_id for obligation in obligations}
        dependencies = {
            obligation.logical_id: own_ids.intersection(self._logicals(obligation.dependencies))
            for obligation in obligations
        }
        depths: dict[str, int] = {}
        for logical_id in TopologicalSorter(dependencies).static_order():
            depths[logical_id] = 1 + max(
                (depths[dependency] for dependency in dependencies[logical_id]), default=-1
            )
        return depths

    def _node(self, obligation: Obligation, depth: int) -> dict[str, Any]:
        claim_ids = self._logicals(
            [*obligation.supporting_claim_ids, *obligation.contradicting_claim_ids]
        )
        return {
            "id": obligation.logical_id,
            "predicate": obligation.predicate,
            "description": obligation.description,
            "proof_plan_id": obligation.proof_plan_id,
            "status": obligation.status.value,
            "mandatory": obligation.mandatory,
            "decisive_rejection": obligation.decisive_rejection,
            "blocked_reason": obligation.blocked_reason,
            "depth": depth,
            "missing_dependency_ids": [
                dependency
                for dependency in self._logicals(obligation.dependencies)
                if dependency not in self.obligations
            ],
            "origin": self._claims_origin(claim_ids),
            "claim_ids": claim_ids,
            "status_history": self.status_history[obligation.logical_id],
            "attempts": [
                {
                    "template": action.template,
                    "origin": _origin(action.model_route),
                    "status": action.status.value,
                    "error": action.error,
                    "claim_ids": self._logicals(action.output_claim_ids),
                }
                for action in self.attempts_by_obligation[obligation.logical_id]
            ],
            "packet_ids": self.packets_by_obligation[obligation.logical_id],
        }

    def _claims_origin(self, claim_ids: list[str]) -> str:
        """Who produced the claims that currently settle an obligation."""
        origins = {self._claim_origin(claim_id) for claim_id in claim_ids}
        if not origins:
            return "unresolved"
        return origins.pop() if len(origins) == 1 else "mixed"

    def _claim_origin(self, claim_id: str) -> str:
        derivation = self.derivation_by_claim.get(claim_id)
        if derivation is not None and derivation.validator != "model":
            return derivation.validator
        action = self.action_by_claim.get(claim_id)
        if action is not None:
            return _origin(action.model_route)
        return "model" if derivation is not None else "unresolved"

    def _falsification_attempt(self, action: Action) -> dict[str, Any]:
        return {
            "template": action.template,
            "objective": str(action.inputs.get("objective", "")),
            "status": action.status.value,
            "error": action.error,
            "evidence_ids": self._logicals(action.output_evidence_ids),
            "counterclaim_ids": self._logicals(action.output_claim_ids),
        }

    def _claim(self, claim: Claim) -> dict[str, Any]:
        derivation = self.derivation_by_claim.get(claim.logical_id)
        return {
            "predicate": claim.predicate,
            "statement": claim.object,
            "status": claim.status.value,
            "obligation_id": self._logical(str(claim.scope.get("obligation_id", ""))),
            "origin": self._claim_origin(claim.logical_id),
            "evidence_ids": self._logicals(
                [*claim.supporting_evidence_ids, *claim.contradicting_evidence_ids]
            ),
            "derivation": {
                "rule": derivation.rule,
                "validator": derivation.validator,
                "premises": self._references(derivation.premise_ids),
                "limitations": derivation.limitations,
                "packet_id": self._logical(derivation.context_packet_id or ""),
            }
            if derivation
            else None,
        }

    def _evidence(self, evidence: Evidence) -> dict[str, Any]:
        return {
            "kind": evidence.kind,
            "observations": evidence.observations,
            "producer": evidence.provenance.producer,
            "model": evidence.provenance.model,
            "provider": evidence.provenance.provider,
            "reliability": evidence.reliability,
            "artifact_digest": evidence.artifact_digest,
        }

    def _fact(self, fact: Fact) -> dict[str, Any]:
        location = fact.location
        return {
            "kind": fact.kind,
            "subject": fact.subject,
            "file": location.file if location else "",
            "line": location.line if location else None,
            "function": location.function if location else "",
            "text": str(fact.properties.get("expression") or fact.properties.get("excerpt") or ""),
        }

    def _packet(self, packet: ContextPacket) -> dict[str, Any]:
        return {
            "obligation_id": self._logical(packet.obligation_id),
            "question": packet.question,
            "token_count": packet.token_count,
            "fact_count": len(packet.fact_ids),
            "evidence_count": len(packet.evidence_ids),
            "claim_count": len(packet.claim_ids),
            "has_unknowns": packet.completeness.has_unknowns,
            "completeness": {
                name: item.model_dump(mode="json")
                for name, item in packet.completeness.items.items()
            },
        }

    def _artifacts(self) -> list[dict[str, Any]]:
        """Stored artifacts, each re-hashed to confirm it still matches its name."""
        index = self.root / "artifacts" / "index.jsonl"
        if not index.is_file():
            return []
        artifacts: dict[str, dict[str, Any]] = {}
        lines = index.read_text(encoding="utf-8").splitlines()
        for number, line in enumerate(lines, start=1):
            try:
                entry = json.loads(line)
            except ValueError:
                if number == len(lines):
                    break  # Being written right now, or cut off by a crash.
                raise
            if not isinstance(entry, dict):
                raise ValueError("artifact index entry is not an object")
            digest = str(entry.get("digest", ""))
            try:
                self.store.read_artifact(digest)
                verified = True
            except (OSError, ValueError):
                verified = False
            artifacts[digest] = {
                "digest": digest,
                "name": str(entry.get("name", "")),
                "media_type": str(entry.get("media_type", "")),
                "bytes": entry.get("bytes"),
                "verified": verified,
            }
        return list(artifacts.values())
