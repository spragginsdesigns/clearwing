"""An absent or unusable response cannot count as a negative assessment."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from clearwing.sourcehunt.proof import (
    Action,
    CompletenessManifest,
    ExplorationOutput,
    ExploratoryLane,
    ProofFlowRunner,
    ProofRunConfig,
    ProofStore,
)


def test_exploration_requires_an_explicit_list():
    with pytest.raises(ValidationError) as exc:
        ExplorationOutput.model_validate_json("{}")
    assert exc.value.errors()[0]["loc"] == ("proposals",)
    assert ExplorationOutput.model_validate_json('{"proposals":[]}').proposals == []


# Written out here, not imported, so the test fails if the list changes by accident.
RECOGNIZED_FAMILIES = [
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
]


class Recorder:
    """A model client that keeps what it was sent and answers with an empty list."""

    def __init__(self):
        self.sent = {}

    async def aask_text(self, **kwargs):
        self.sent = kwargs
        return SimpleNamespace(first_text='{"proposals":[]}')


@pytest.mark.asyncio
async def test_model_is_told_which_family_names_are_accepted():
    client = Recorder()
    await ExploratoryLane(client).explore(
        "quiz", [], CompletenessManifest(snapshot_id="quiz", items={})
    )
    for name in RECOGNIZED_FAMILIES:
        assert name in client.sent["system"]
    schema = client.sent["response_schema"].model_json_schema()
    families = schema["$defs"]["ExploratoryProposal"]["properties"]["invariant_families"]
    assert families["items"] == {"type": "string", "enum": RECOGNIZED_FAMILIES}


def test_a_name_outside_the_list_still_parses():
    # One unknown name must cost one proposal, not the whole reply.
    item = {
        "title": "Puzzle rule",
        "suspected_mechanism": "turn",
        "invariant_families": ["Control Flow Integrity"],
        "cited_fact_ids": [],
    }
    output = ExplorationOutput.model_validate({"proposals": [item]})
    assert output.proposals[0].invariant_families == ["Control Flow Integrity"]


class Reply:
    def __init__(self, text, **metadata):
        self.response = SimpleNamespace(first_text=text, texts=[text], **metadata)
        self.calls = 0

    async def aask_text(self, **kwargs):
        self.calls += 1
        return self.response


async def run_case(tmp_path, client):
    source = tmp_path / "puzzle"
    source.mkdir()
    (source / "piece.py").write_text("def turn(n):\n    return n + 1\n")
    result = await ProofFlowRunner(
        repo_url=str(source),
        config=ProofRunConfig(output_dir=str(tmp_path / "runs")),
        model_client_factory=lambda role: client if role == "proof_exploration" else None,
    ).arun()
    session = tmp_path / "runs" / result.session_id
    manifest = json.loads((session / "manifest.json").read_text())
    actions = list(ProofStore(session).latest(Action).values())
    return result, manifest, actions, session


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("text", "metadata", "expected"),
    [
        ("{}", {}, "missing_proposals"),
        ('{"ignored_areas":[]}', {}, "missing_proposals"),
        ('{"unexpected":"Private example"}', {}, "invalid_schema"),
        ('{"proposals":null}', {}, "invalid_schema"),
        ('{"proposals":[{}]}', {}, "invalid_schema"),
        ("", {}, "empty_response"),
        ("I cannot answer. Private example.", {}, "invalid_json"),
        ('{"proposals":[]}', {"refusal": "Private example"}, "refused"),
        ('{"proposals":[]}', {"finish_reason": "length"}, "truncated"),
    ],
)
async def test_unusable_reply_is_incomplete(tmp_path, text, metadata, expected, caplog):
    client = Reply(text, **metadata)
    result, manifest, actions, session = await run_case(tmp_path, client)
    assert client.calls == 1
    assert result.status == manifest["status"] == "incomplete"
    assert result.errors == manifest["errors"] == [{"stage": "exploration", "reason": expected}]
    assert manifest["exploration"]["outcome"] == expected
    assert len(actions) == 1 and actions[0].status == "failed"
    assert actions[0].error == expected
    assert "Assessment incomplete" in (session / "report.md").read_text(encoding="utf-8")
    assert not (session / "exploration/result.json").exists()
    assert "Private example" not in caplog.text + json.dumps(manifest)


@pytest.mark.asyncio
@pytest.mark.parametrize("rejected", [False, True])
async def test_explicit_empty_and_filtered_proposals_remain_distinct(tmp_path, rejected):
    item = {
        "title": "Puzzle rule",
        "suspected_mechanism": "turn",
        "invariant_families": ["unknown"],
        "cited_fact_ids": [],
    }
    client = Reply(json.dumps({"proposals": [item] if rejected else []}))
    result, manifest, actions, session = await run_case(tmp_path, client)
    report = (session / "report.md").read_text(encoding="utf-8")
    assert ("All exploration proposals were filtered" in report) is rejected
    assert ("explicit empty proposal list" in report) is not rejected
    assert result.status == "completed" and not result.errors
    assert actions[0].status == "completed"
    assert manifest["exploration"] == {
        "outcome": "filtered" if rejected else "explicit_empty",
        "proposed": int(rejected),
        "accepted": 0,
        "rejections": [{"proposal_index": 0, "reason": "missing_citations"}] if rejected else [],
    }
    saved = json.loads((session / "exploration/result.json").read_text())
    assert saved["accepted_candidate_ids"] == []


@pytest.mark.asyncio
async def test_rejection_audit_preserves_indexes_and_first_reason(tmp_path):
    class MixedReply:
        async def aask_text(self, *, user, **kwargs):
            fact = json.loads(user)["facts"][0]["id"]
            item = {
                "title": "Private example",
                "suspected_mechanism": "turn",
                "invariant_families": ["unknown"],
            }
            proposals = [
                {**item, "cited_fact_ids": ids}
                for ids in ([], [fact, "Private example"], [fact], [fact])
            ]
            return SimpleNamespace(first_text=json.dumps({"proposals": proposals}))

    _, manifest, _, session = await run_case(tmp_path, MixedReply())
    saved = json.loads((session / "exploration/result.json").read_text())
    assert (
        manifest["exploration"]["rejections"]
        == saved["rejections"]
        == [
            {"proposal_index": 0, "reason": "missing_citations"},
            {"proposal_index": 1, "reason": "unknown_citation"},
            {"proposal_index": 2, "reason": "unrecognized_family"},
            {"proposal_index": 3, "reason": "unrecognized_family"},
        ]
    )
    assert "Private example" not in json.dumps(manifest)
    assert saved["accepted_candidate_ids"] == []


@pytest.mark.asyncio
async def test_two_proposals_for_the_same_candidate_keep_one(tmp_path):
    # A candidate is identified by its families, mechanism and symbols, not by its
    # title or citations. Two proposals that agree on those are one candidate, and
    # the proof graph refuses to add the same candidate twice.
    class TwiceReply:
        async def aask_text(self, *, user, **kwargs):
            fact = json.loads(user)["facts"][0]["id"]
            item = {
                "suspected_mechanism": "turn",
                "invariant_families": ["authority_safety"],
                "cited_fact_ids": [fact],
            }
            proposals = [{**item, "title": "First"}, {**item, "title": "Second"}]
            return SimpleNamespace(first_text=json.dumps({"proposals": proposals}))

    result, manifest, _, session = await run_case(tmp_path, TwiceReply())
    saved = json.loads((session / "exploration/result.json").read_text())
    assert manifest["exploration"] == {
        "outcome": "accepted",
        "proposed": 2,
        "accepted": 1,
        "rejections": [{"proposal_index": 1, "reason": "duplicate_proposal"}],
    }
    assert len(saved["accepted_candidate_ids"]) == 1
    lane = [c for c in result.candidates if c.generator == "bounded-exploratory-lane"]
    assert [c.title for c in lane] == ["First"]


@pytest.mark.asyncio
async def test_no_model_is_not_a_failed_model_call(tmp_path):
    result, manifest, actions, _ = await run_case(tmp_path, None)
    assert result.status == "completed" and not result.errors and not actions
    assert "exploration" not in manifest


@pytest.mark.asyncio
async def test_exploration_factory_failure_is_not_disabled(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "piece.py").write_text("def turn(n):\n    return n + 1\n")

    def broken(role):
        raise RuntimeError("Private example")

    result = await ProofFlowRunner(
        repo_url=str(repo),
        config=ProofRunConfig(output_dir=str(tmp_path / "output")),
        model_client_factory=broken,
    ).arun()
    assert result.incomplete
    assert result.errors == [{"stage": "exploration", "reason": "client_unavailable"}]
