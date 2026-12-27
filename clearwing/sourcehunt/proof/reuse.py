"""Carry certificates from an earlier proof session of the same repository.

A certificate is carried only if the files on disk are byte-for-byte those of the
earlier session. After any change, everything is investigated again: text does not
show every way in which one file can affect another, so this module does not try to
find out which certificates a change leaves alone. `docs/cli.md` describes the rule
for users.

Every id in a proof session depends on the snapshot, so records of two sessions
are matched by content.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .extractors import ExtractionResult, ProofPreflightError
from .graph import ProofGraph, revise
from .models import (
    Assumption,
    Candidate,
    CarriedFrom,
    Certificate,
    CertificateKind,
    Claim,
    Derivation,
    Evidence,
    Fact,
    Obligation,
    RepositorySnapshot,
    ThreatModel,
    VersionedRecord,
    stable_id,
)
from .snapshot import SnapshotError, _git, disk_digest
from .store import ProofStore

_IDENTITY_FILE = "reuse/identity.json"
_SEAL_FILE = "reuse/seal.json"
_COVERAGE_FILE = "facts/extraction-coverage.json"

MODEL_ROUTES = ("proof_local", "proof_frontier", "proof_falsifier", "proof_exploration")
_CLIENT_SETTINGS = (
    "base_url",
    "reasoning_effort",
    "default_temperature",
    "default_max_tokens",
    "default_top_p",
    "extra_body",
)
# A run that stops early still has every certificate it wrote before that.
_FINISHED = {"completed", "incomplete", "budget_exhausted"}
# Code outside this package that makes facts, writes the test harness, passes the
# prompts and answers of the model, or runs a validation command and reads its result.
_SHARED_FILES = (
    "sourcehunt/callgraph.py",
    "sourcehunt/taint.py",
    "sourcehunt/source_lines.py",
    "sourcehunt/paths.py",
    "agent/tools/hunt/analysis.py",
    "llm/native.py",
    "sandbox/container.py",
)


# -- what a finished session records --------------------------------------------


def run_identity(
    *,
    settings: dict[str, Any],
    tool_versions: dict[str, str],
    model_client: Callable[[str], Any | None],
) -> dict[str, Any]:
    """Describe everything except the source that can change a conclusion."""

    return {
        "schema_version": 1,
        "engine_source": _engine_source_digest(),
        "tool_versions": tool_versions,
        "parsers": {
            distribution.metadata["Name"]: distribution.version
            for distribution in importlib.metadata.distributions()
            if str(distribution.metadata["Name"]).lower().startswith("tree-sitter")
        },
        "models": {route: _client_identity(model_client(route)) for route in MODEL_ROUTES},
        "settings": settings,
    }


def _engine_source_digest() -> str:
    """Hash the engine itself: extractors, generators, plans, prompts, and schema.

    Their version strings are only as good as the habit of bumping them. The
    source cannot be forgotten.
    """

    package = Path(__file__).parent
    clearwing = package.parent.parent
    paths = [*sorted(package.glob("*.py")), *(clearwing / name for name in _SHARED_FILES)]
    digest = hashlib.sha256()
    for path in paths:
        digest.update(path.name.encode("utf-8") + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def _client_identity(client: Any | None) -> dict[str, str] | None:
    if client is None:
        return None
    settings = {name: getattr(client, name, None) for name in _CLIENT_SETTINGS}
    return {
        "model": str(getattr(client, "model_name", "")),
        "provider": str(getattr(client, "provider_name", "")),
        # A base URL can contain a credential, so only its hash is stored.
        "settings": stable_id("settings", settings),
    }


def files_on_disk(repo: Path) -> str | None:
    """Return the digest of the files, or None if one of them cannot be read."""

    try:
        return disk_digest(repo)
    except SnapshotError:
        # The run itself is fine, but nothing can be carried from it.
        return None


def seal_session(
    store: ProofStore,
    identity: dict[str, Any],
    session_id: str,
    repo: Path,
    files_at_start: str | None,
) -> str | None:
    """Write the identity and record digests, or return why the run gets no seal.

    Different parts of a run read the files at different times. If the files changed
    in between, the certificates do not all describe the same files.
    """

    if files_on_disk(repo) != files_at_start:
        return (
            "files in the repository changed while the run was in progress (an output "
            "directory inside the repository also counts, unless Git ignores it)"
        )
    store.write_json(_IDENTITY_FILE, {**identity, "files_on_disk": files_at_start})
    store.write_json(_SEAL_FILE, _session_seal(store.root, session_id))
    return None


def _session_seal(root: Path, session_id: str) -> dict[str, Any]:
    paths = [*ProofStore.collection_paths(), Path(_COVERAGE_FILE), Path(_IDENTITY_FILE)]
    return {
        # Carried certificates name this session as their source. The rest of
        # manifest.json is written again after the seal, with the spend.
        "session_id": session_id,
        "files": {
            path.as_posix(): hashlib.sha256((root / path).read_bytes()).hexdigest()
            for path in paths
            if (root / path).is_file()
        },
    }


# -- opening an earlier session -------------------------------------------------


@dataclass(frozen=True)
class PreviousSession:
    session_id: str
    snapshot: RepositorySnapshot
    identity: dict[str, Any]
    # None if that run could not read every file.
    files_on_disk: str | None
    coverage: dict[str, Any]
    store: ProofStore
    # By id: two calls on one source line are two facts with one logical id, and
    # `latest` would keep only one of them.
    facts: dict[str, Fact]
    _records: dict[Any, dict[str, Any]] = field(default_factory=dict)

    def latest(self, model_type: Any) -> dict[str, Any]:
        """Return the newest revision of every record, reading each file once."""

        if model_type not in self._records:
            self._records[model_type] = self.store.latest(model_type)
        return self._records[model_type]

    @classmethod
    def open(cls, path: str, repo: Path) -> PreviousSession:
        """Load a session, or refuse it before the run has cost anything."""

        root = Path(path).expanduser().resolve()
        manifest = _read_json(root / "manifest.json")
        if manifest is None or manifest.get("engine") != "proof":
            raise _refusal(f"{root} is not a proof session")
        # The seal cannot cover the status: it is final only once the spend is known.
        if manifest.get("status") not in _FINISHED:
            raise _refusal(f"{root} did not finish (status {manifest.get('status')})")
        if reason := manifest.get("not_reusable_because"):
            raise _refusal(f"{root} did not finish in a reusable state: {reason}")
        seal = _read_json(root / _SEAL_FILE)
        if seal is None:
            raise _refusal(f"{root} did not finish, or was written before sessions could be reused")
        session_id = str(manifest.get("session_id"))
        if seal != _session_seal(root, session_id):
            raise _refusal(f"{root} was modified after it finished (digest mismatch)")

        store = ProofStore(root)
        for evidence in store.latest(Evidence).values():
            if evidence.artifact_digest:
                try:
                    store.read_artifact(evidence.artifact_digest)
                except (OSError, ValueError) as exc:
                    raise _refusal(f"an artifact of {root} is missing or altered: {exc}") from exc
        snapshot = store.read_all(RepositorySnapshot)[-1]
        if snapshot.dirty_tree_digest:
            raise _refusal(
                f"{root} analyzed uncommitted or untracked files on top of commit "
                f"{snapshot.commit[:12]}, so there is no commit to compare with. (An output "
                "directory inside the repository also counts, unless Git ignores it)"
            )
        _require_comparable(repo, snapshot.commit)
        identity = _read_json(root / _IDENTITY_FILE) or {}
        return cls(
            session_id=session_id,
            snapshot=snapshot,
            files_on_disk=identity.pop("files_on_disk", None),
            identity=identity,
            coverage=_read_json(root / _COVERAGE_FILE) or {},
            store=store,
            facts={fact.id: fact for fact in store.read_all(Fact)},
        )


def _require_comparable(repo: Path, previous: str) -> None:
    """Refuse if Git cannot tell whether the files are those of commit `previous`."""

    try:
        prefix = _git(repo, "rev-parse", "--show-prefix", required=True)
        entries = _listed(repo, "ls-files", "-v", "-z")
    except SnapshotError as exc:
        raise _refusal(f"the repository cannot be read: {exc}") from exc
    if str(prefix).strip():
        raise _refusal("the target must be the top directory of its Git repository")
    # Each entry is a letter, a space, and the path. The letter is S for
    # skip-worktree and lower case for assume-unchanged.
    hidden = [entry[2:] for entry in entries if entry[0] == "S" or entry[0].islower()]
    if hidden:
        raise _refusal(
            "Git was told not to report changes of some files (assume-unchanged or "
            f"skip-worktree): {len(hidden)}, first {hidden[0]!r}"
        )
    try:
        # A commit id identifies its whole history, so finding it here also
        # proves that both sessions are about the same repository.
        _git(repo, "cat-file", "-e", f"{previous}^{{commit}}", required=True)
    except SnapshotError as exc:
        raise _refusal(
            f"commit {previous[:12]} does not exist in this repository. The session is for a "
            "different repository, or this clone is shallow"
        ) from exc


def _refusal(reason: str) -> ProofPreflightError:
    return ProofPreflightError(
        f"Cannot reuse the previous session: {reason}. Run without --previous-session to "
        "investigate everything.",
        missing=("reusable_previous_session",),
    )


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


# -- what changed in the repository ---------------------------------------------


def _repository_change(
    repo: Path, previous: PreviousSession, extraction: ExtractionResult
) -> str | None:
    """Return how the files differ from those `previous` analyzed, or None.

    None means that the bytes on disk are the same, not only that Git says so.
    A new commit id does not matter if it has the same tree, for example after the
    commit message was amended.
    """

    commit = previous.snapshot.commit
    exact = ("-z", "--no-renames", "--ignore-submodules=none")
    try:
        committed = _listed(repo, "diff", "--name-only", *exact, commit, "HEAD")
        uncommitted = _listed(repo, "status", "--porcelain=v1", "--untracked-files=all", *exact)
        tracked = _listed(repo, "ls-files", "-z")
    except SnapshotError as exc:
        return f"the changes since {commit[:12]} cannot be determined: {exc}"
    # A status entry is two letters, a space, and the path.
    changed = {*committed, *(entry[3:] for entry in uncommitted)}
    # The analysis also reads source files that Git ignores. Only the digests that
    # both sessions recorded can compare those.
    old, new = _source_digests(previous.facts.values()), _source_digests(extraction.facts)
    changed |= {path for path in old.keys() | new.keys() if old.get(path) != new.get(path)}
    if changed:
        first = min(changed)
        return f"files that differ from commit {commit[:12]}: {len(changed)}, first {first!r}"
    for error in extraction.errors:
        path = str(error.get("file"))
        if error.get("stage") == "source_read" and path not in tracked:
            return f"{path!r} could not be analyzed, and Git does not track its changes"
    # Git was asked first only because it can name the file.
    if previous.files_on_disk is None:
        return "the earlier session could not read every file in the repository"
    try:
        current = disk_digest(repo)
    except SnapshotError as exc:
        return f"the files on disk cannot be compared: {exc}"
    if current != previous.files_on_disk:
        return "files on disk differ from the earlier session although Git reports no change"
    return None


def _listed(repo: Path, *arguments: str) -> list[str]:
    # As bytes, because a file name does not have to be valid UTF-8.
    output = _git(repo, *arguments, required=True, text=False)
    assert isinstance(output, bytes)
    return [os.fsdecode(item) for item in output.split(b"\0") if item]


# -- the decision ----------------------------------------------------------------


@dataclass(frozen=True)
class ReusableProof:
    certificate: Certificate
    obligations: dict[tuple[str, str], Obligation]


@dataclass
class ReusePlan:
    previous: PreviousSession
    proofs: dict[str, ReusableProof] = field(default_factory=dict)
    invalidated: list[dict[str, str]] = field(default_factory=list)
    # Set when no certificate can be carried, whatever it says.
    nothing_carried_because: str | None = None
    # REJECTIONs that were not even considered, because nobody asked for them.
    rejections_not_requested: int = 0

    def summary(self) -> dict[str, Any]:
        kinds = [proof.certificate.kind for proof in self.proofs.values()]
        return {
            "previous_session": self.previous.session_id,
            "previous_commit": self.previous.snapshot.commit,
            "carried_forward": len(kinds),
            "carried_rejections": kinds.count(CertificateKind.REJECTION),
            "rejections_not_requested": self.rejections_not_requested,
            "nothing_carried_because": self.nothing_carried_because,
            "invalidated": self.invalidated,
        }


def describe_reuse(summary: dict[str, Any]) -> str:
    """Say what `ReusePlan.summary` counted, for people to read."""

    text = (
        f"Certificates carried forward from session {summary['previous_session']}: "
        f"{summary['carried_forward']}, of which rejections: {summary['carried_rejections']}. "
        "Rejections investigated again because --reuse-rejections was not given: "
        f"{summary['rejections_not_requested']}."
    )
    if reason := summary["nothing_carried_because"]:
        text += f" Nothing was carried forward: {reason}."
    return text


def plan_reuse(
    previous: PreviousSession,
    *,
    repo: Path,
    identity: dict[str, Any],
    extraction: ExtractionResult,
    graph: ProofGraph,
    threats: dict[str, ThreatModel],
    reuse_rejections: bool,
) -> ReusePlan:
    """Decide which certificates of `previous` still hold for the current tree.

    A FINDING that is wrongly kept gets read by a person. A REJECTION that is
    wrongly kept hides a bug, and Git does not see everything that a program
    depends on, such as its environment. So REJECTIONs are reused only on request.
    """

    plan = ReusePlan(previous)
    old_candidates = previous.latest(Candidate)
    certificates = [
        certificate
        for certificate in previous.latest(Certificate).values()
        if certificate.kind != CertificateKind.INCOMPLETE and certificate.validity == "current"
    ]
    # No two candidates share a key: the generator merges those with equal content.
    current_by_content = {_candidate_key(item): item for item in graph.candidates.values()}

    plan.nothing_carried_because = (
        _identity_difference(previous.identity, identity)
        or _coverage_difference(previous.coverage, extraction)
        or _repository_change(repo, previous, extraction)
    )
    judge = _CertificateJudge(previous, extraction, graph, threats)
    for certificate in certificates:
        old_candidate = old_candidates[certificate.candidate_id]
        current = current_by_content.get(_candidate_key(old_candidate))
        verdict: ReusableProof | str
        if plan.nothing_carried_because:
            verdict = plan.nothing_carried_because
        elif current is None:
            verdict = "the candidate is no longer generated in the same form"
        elif certificate.kind == CertificateKind.REJECTION and not reuse_rejections:
            plan.rejections_not_requested += 1
            verdict = "rejections are reused only with --reuse-rejections"
        else:
            verdict = judge.check(certificate, old_candidate, current)
        if isinstance(verdict, ReusableProof) and current is not None:
            plan.proofs[current.logical_id] = verdict
            continue
        plan.invalidated.append(
            {
                "certificate_id": certificate.id,
                "candidate": old_candidate.title,
                "kind": certificate.kind.value,
                "reason": str(verdict),
            }
        )
    return plan


class _CertificateJudge:
    """Check that a certificate still answers the question this run would ask."""

    def __init__(
        self,
        previous: PreviousSession,
        extraction: ExtractionResult,
        graph: ProofGraph,
        threats: dict[str, ThreatModel],
    ):
        self.graph = graph
        self.threats = threats
        self.facts = {fact.id: fact for fact in extraction.facts}
        self.old_facts = previous.facts
        self.old_threats = previous.latest(ThreatModel)
        self.old_assumptions = previous.latest(Assumption)
        self.old_obligations = previous.latest(Obligation)
        self.evidence = previous.latest(Evidence)
        self.claims = previous.latest(Claim)

    def check(
        self, certificate: Certificate, old: Candidate, current: Candidate
    ) -> ReusableProof | str:
        """Return the reusable proof, or the reason it has to be derived again."""

        facts = [self.facts[fact_id] for fact_id in current.fact_ids]
        old_facts = [self.old_facts.get(fact_id) for fact_id in old.fact_ids]
        if Counter(map(_fact_digest, facts)) != Counter(map(_fact_digest, old_facts)):
            return "the facts behind the candidate changed"
        if self._premises(old, self.old_threats, self.old_assumptions) != self._premises(
            current, self.threats, self.graph.assumptions
        ):
            return "the threat model or its assumptions changed"
        obligations = {
            _obligation_key(item): item
            for item in self.old_obligations.values()
            if item.candidate_id == old.logical_id
        }
        if obligations.keys() != {
            _obligation_key(item) for item in self.graph.candidate_obligations(current.logical_id)
        }:
            return "the proof plan changed"
        if not set(certificate.claim_ids) <= self.claims.keys():
            return "a claim behind the certificate is missing"
        if not set(certificate.evidence_ids) <= self.evidence.keys():
            return "evidence behind the certificate is missing"
        return ReusableProof(certificate, obligations)

    def _premises(
        self,
        candidate: Candidate,
        threats: dict[str, ThreatModel],
        assumptions: dict[str, Assumption],
    ) -> Any:
        threat = threats.get(candidate.threat_model_id or "")
        return (
            _content(threat) if threat else None,
            sorted(
                (item.kind, item.statement, item.status.value)
                for item in map(assumptions.get, candidate.assumption_ids)
                if item is not None
            ),
        )


def _candidate_key(candidate: Candidate) -> str:
    """Identify a candidate by content, without the snapshot or record ids."""

    return stable_id("candidate", _content(candidate))


def _content(record: VersionedRecord) -> dict[str, Any]:
    payload: dict[str, Any] = record.model_dump(mode="json")
    record_fields = {"id", "logical_id", "revision", "supersedes", "snapshot_id", "created_at"}
    return {
        key: value
        for key, value in payload.items()
        if key not in record_fields
        and key != "threat_model_id"
        # Other records' ids; what they point at is compared separately.
        and not (key.endswith("_ids") and key != "proof_plan_ids")
    }


def _fact_digest(fact: Fact | None) -> str:
    if fact is None:
        return "missing"
    payload = _content(fact)
    payload["properties"] = {
        key: value for key, value in fact.properties.items() if not key.endswith("fact_ids")
    }
    return stable_id("fact", payload)


def _obligation_key(obligation: Obligation) -> tuple[str, str]:
    return obligation.proof_plan_id, obligation.predicate


def _source_digests(facts: Iterable[Fact]) -> dict[str, str]:
    return {
        fact.subject: str(fact.properties.get("digest"))
        for fact in facts
        if fact.kind == "source_file"
    }


def _identity_difference(old: dict[str, Any], new: dict[str, Any]) -> str | None:
    old, new = _flat(old), _flat(new)
    changed = sorted(key for key in old.keys() | new.keys() if old.get(key) != new.get(key))
    return f"the run configuration changed: {', '.join(changed)}" if changed else None


def _flat(identity: dict[str, Any]) -> dict[str, Any]:
    """Name each setting on its own, as in `settings.sandbox_image`."""

    flat: dict[str, Any] = {}
    for section, content in identity.items():
        if isinstance(content, dict):
            flat.update({f"{section}.{name}": value for name, value in content.items()})
        else:
            flat[section] = content
    return flat


def _coverage_difference(old: dict[str, Any], extraction: ExtractionResult) -> str | None:
    if old.get("items") != extraction.completeness.model_dump(mode="json")["items"]:
        return "analysis coverage changed"
    if any(
        error.get("stage") != "source_read"
        for error in [*old.get("errors", []), *extraction.errors]
    ):
        return "source analysis reported errors, so callers may be missing"
    return None


# -- writing the carried certificate ---------------------------------------------


def carry_forward(
    plan: ReusePlan, proof: ReusableProof, candidate: Candidate, graph: ProofGraph
) -> Certificate:
    """Re-issue a certificate for the current snapshot, with its evidence.

    Evidence and claims are copied unchanged, so they keep the snapshot id of
    the session that produced them. Actions are not copied: this run did not
    perform them.
    """

    source = plan.previous
    old = proof.certificate
    for record in _supporting_records(source, proof):
        if isinstance(record, Evidence):
            # The report, and the crashing input a self-witness run points to.
            # Without the input a carried finding could not be replayed.
            crash_input = record.reliability.get("crash_input_uri")
            for artifact in (record.artifact_digest, crash_input):
                if artifact:
                    graph.store.store_artifact(
                        source.store.read_artifact(str(artifact)),
                        name=f"carried-{record.logical_id}",
                        metadata={"carried_from_session": source.session_id},
                    )
        graph.store.append(record)
    for obligation in graph.candidate_obligations(candidate.logical_id):
        settled = proof.obligations[_obligation_key(obligation)]
        successor = revise(
            obligation,
            status=settled.status,
            supporting_claim_ids=settled.supporting_claim_ids,
            contradicting_claim_ids=settled.contradicting_claim_ids,
            blocked_reason=settled.blocked_reason,
        )
        graph.store.append(successor)
        graph.obligations[successor.logical_id] = successor
    origin = old.carried_from
    payload = old.model_dump(mode="python")
    payload.update(
        {
            "id": "",
            "logical_id": "",
            "revision": 1,
            "supersedes": None,
            "snapshot_id": candidate.snapshot_id,
            "candidate_id": candidate.logical_id,
            "threat_model_id": candidate.threat_model_id,
            "assumption_ids": sorted(candidate.assumption_ids),
            # A chain of reuse still names the session that did the work.
            "carried_from": CarriedFrom(
                session_id=origin.session_id if origin else source.session_id,
                commit=origin.commit if origin else source.snapshot.commit,
                certificate_id=origin.certificate_id if origin else old.id,
            ),
        }
    )
    payload.pop("created_at")
    return Certificate.model_validate(payload)


def _supporting_records(
    previous: PreviousSession, proof: ReusableProof
) -> Iterator[VersionedRecord]:
    """Yield the evidence, claims, derivations, and facts a certificate cites."""

    claim_ids = {
        claim_id
        for obligation in proof.obligations.values()
        for claim_id in [*obligation.supporting_claim_ids, *obligation.contradicting_claim_ids]
    }
    claims = [item for key, item in previous.latest(Claim).items() if key in claim_ids]
    derivations = [
        item
        for item in previous.latest(Derivation).values()
        if claim_ids.intersection(item.conclusion_claim_ids)
    ]
    # The compiler lists the evidence of every one of these claims in the certificate.
    evidence = [
        item
        for key, item in previous.latest(Evidence).items()
        if key in proof.certificate.evidence_ids
    ]
    # Resolvers cite facts under several observation keys, so look for the ids.
    citations = [[item.observations for item in evidence], [d.premise_ids for d in derivations]]
    fact_ids = set(re.findall(r"\bfact-[0-9a-f]+", json.dumps(citations)))
    yield from (fact for fact in previous.facts.values() if fact.id in fact_ids)
    yield from evidence
    yield from claims
    yield from derivations
