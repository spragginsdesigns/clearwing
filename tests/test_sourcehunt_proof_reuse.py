"""Certificates carried from an earlier session by `--previous-session`.

Every test drives the real `ProofFlowRunner` on a temporary Git repository. The
scripted model counts its calls, so "reused" means "no question was asked".
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest

import clearwing
from clearwing.sandbox.container import SandboxConfig
from clearwing.sourcehunt.proof import (
    Action,
    Certificate,
    CertificateKind,
    Claim,
    Derivation,
    Evidence,
    Fact,
    Obligation,
    ProofFlowResult,
    ProofFlowRunner,
    ProofRunConfig,
    ProofStore,
)
from clearwing.sourcehunt.proof.candidates import ReservedSentinelGenerator
from clearwing.sourcehunt.proof.extractors import CommandResult
from clearwing.sourcehunt.proof.reuse import run_identity, seal_session
from clearwing.sourcehunt.proof.snapshot import SnapshotError, disk_digest
from clearwing.sourcehunt.runner import SourceHuntRunner
from clearwing.ui.commands.sourcehunt import add_parser, handle
from clearwing.ui.proof_explorer import build_graph

FINDING, REJECTION = CertificateKind.FINDING, CertificateKind.REJECTION

# No guard: every obligation can be proven, so this becomes a FINDING.
DECODER = """\
def decode_slice(slice_num, index, neighbor):
    state_table = [0xFFFF] * 8
    slice_num += 1
    state_table[index] = slice_num
    return state_table[neighbor]
"""
# The guard keeps the sentinel out: the mechanical resolver makes a REJECTION.
TILES = """\
from limits import MAX_TILE


def parse_tile(tile_num, column, other):
    tile_map = [0xFFFF] * 8
    tile_num += 1
    if tile_num >= 0xFFFF:
        return None
    tile_map[column] = tile_num
    return tile_map[min(other, MAX_TILE)]
"""
# The model says that the check is enough: a REJECTION that costs model calls. It
# is accepted because the cited guard leaves before the call and tests its argument.
SHELL = """\
def greet(user_name):
    if not user_name.isalnum():
        return None
    return system(user_name)
"""
FILES = {
    "decoder.py": DECODER,
    "tiles.py": TILES,
    "limits.py": "MAX_TILE = 100\n",
    "shell.py": SHELL,
    "colors.py": "def blend(red, blue):\n    return red + blue\n",
    "README.md": "# Tiles\n",
}
# A part of this repository that has REJECTIONs and is quick to analyze.
REAL_MODULES = (
    "llm/json_extract.py",
    "sandbox/container.py",
    "sourcehunt/disclosure_db.py",
    "sourcehunt/hunt_work_cache.py",
)


class _ScriptedModel:
    provider_name = "test"

    def __init__(self, model_name: str = "scripted") -> None:
        self.model_name = model_name
        self.questions: list[str] = []

    async def aask_text(self, **kwargs):
        if kwargs["response_schema_name"] == "FalsificationJudgment":
            self.questions.append("falsify")
            payload = {"status": "no_counterexample", "conclusion": "None found."}
        else:
            packet = json.loads(kwargs["user"])
            self.questions.append(packet["question"])
            refuted = "encod" in packet["question"].lower()
            # A refutation is accepted only if it cites the guard that protects the call.
            guards = [item["fact_id"] for item in packet["excerpts"] if item["kind"] == "guard"]
            payload = {
                "status": "disproven" if refuted else "proven",
                "conclusion": "Supported by the cited fact.",
                "cited_fact_ids": guards if refuted else packet["fact_ids"][:1],
            }
        return type("Response", (), {"first_text": json.dumps(payload), "texts": []})()


class _CrashingSandbox:
    sandboxed = True
    identity = "test-sandbox"

    def map_path(self, path: Path) -> str:
        return str(path)

    def run(self, arguments, *, cwd: Path, timeout: int) -> CommandResult:
        del arguments, cwd, timeout
        return CommandResult(1, "", "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1")


@dataclass
class Run:
    result: ProofFlowResult
    store: ProofStore
    model: _ScriptedModel

    @property
    def manifest(self) -> dict:
        return json.loads((self.store.root / "manifest.json").read_text())

    @property
    def model_actions(self) -> int:
        return sum(bool(action.model_route) for action in self.store.latest(Action).values())

    def certificate(self, mechanism_or_title: str) -> Certificate:
        titles = {item.logical_id: item.title for item in self.result.candidates}
        (found,) = [
            certificate
            for certificate in self.result.certificates
            if mechanism_or_title in titles[certificate.candidate_id]
        ]
        return found

    def obligations(self, mechanism_or_title: str) -> dict[str, str]:
        candidate_id = self.certificate(mechanism_or_title).candidate_id
        return {
            item.predicate: item.status.value
            for item in self.store.latest(Obligation).values()
            if item.candidate_id == candidate_id
        }

    def carried(self) -> set[str]:
        operations = ("state_table", "tile_map", "system", "exec")
        return {
            next(name for name in operations if name in item.title)
            for item in self.result.candidates
            for certificate in self.result.certificates
            if certificate.candidate_id == item.logical_id and certificate.carried_from
        }

    def reasons(self) -> str:
        return " | ".join(item["reason"] for item in self.manifest["reuse"]["invalidated"])


ALL = {"state_table", "tile_map", "system"}


class Project:
    def __init__(self, root: Path, files: dict[str, str] = FILES) -> None:
        self.root = root
        self.repo = root / "repo"
        self.repo.mkdir(parents=True)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "user.name", "Test")
        self.validation = root / "validation.json"
        self.write_validation("trigger.bin")
        self.commit(files)

    def git(self, *arguments: str) -> str:
        return subprocess.run(
            ["git", "-C", str(self.repo), *arguments], check=True, capture_output=True, text=True
        ).stdout.strip()

    def write_validation(self, argument: str) -> None:
        commands = [
            ("trigger", "harness", "concrete_trigger_satisfies_path"),
            ("config", "integration_test", "behavior_occurs_in_realistic_configuration"),
            ("asan", "sanitizer_run", "runtime_confirms_unsafe_memory_access"),
        ]
        self.validation.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "commands": [
                        {
                            "name": name,
                            "action_template": template,
                            "obligation_predicate": predicate,
                            "command": ["./replay", argument],
                            "success_condition": "sanitizer",
                            "evidence_kind": "sanitizer_crash",
                        }
                        for name, template, predicate in commands
                    ],
                }
            )
        )

    def write(self, files: dict[str, str | None]) -> None:
        for name, text in files.items():
            path = self.repo / name
            if text is None:
                path.unlink()
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)

    def commit(self, files: dict[str, str | None]) -> str:
        self.write(files)
        self.git("add", "--all")
        self.git("commit", "-q", "--allow-empty", "-m", "change")
        return self.git("rev-parse", "HEAD")

    async def run(self, previous: Run | Path | None = None, **options) -> Run:
        model = options.pop("model", None) or _ScriptedModel()
        command_runner = options.pop("command_runner", None) or _CrashingSandbox()
        previous_dir = previous.store.root if isinstance(previous, Run) else previous
        settings = {
            "max_actions": 400,
            "max_model_calls": 200,
            "exploration_fraction": 0.0,
            "validation_manifest": str(self.validation),
            # Off by default in the product. Most tests here ask whether a
            # REJECTION survives the rules, so they need it on.
            "reuse_rejections": True,
            **options,
        }
        result = await ProofFlowRunner(
            repo_url=str(self.repo),
            config=ProofRunConfig(
                output_dir=str(self.root / "results"),
                previous_session=str(previous_dir) if previous_dir else None,
                **settings,
            ),
            command_runner=command_runner,
            model_client_factory=lambda route: model,
        ).arun()
        return Run(result, ProofStore(self.root / "results" / result.session_id), model)


@pytest.fixture
def project(tmp_path: Path) -> Project:
    return Project(tmp_path)


# -- reuse -----------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "git_command",
    [
        ["rev-parse", "HEAD"],
        ["commit", "-q", "--allow-empty", "-m", "nothing changed"],
        ["commit", "-q", "--amend", "-m", "a better message"],
    ],
    ids=["same commit", "empty commit", "amended message"],
)
async def test_same_files_reuse_every_certificate_without_a_model_call(
    project, git_command
) -> None:
    first = await project.run()
    assert first.certificate("state_table").kind == FINDING
    assert first.certificate("tile_map").kind == REJECTION
    assert first.certificate("system").kind == REJECTION
    assert first.model_actions == len(first.model.questions) > 10

    commit = project.git("rev-parse", "HEAD")
    project.git(*git_command)
    second = await project.run(first)

    assert second.model.questions == []
    assert second.model_actions == 0
    assert second.store.latest(Action) == {}
    assert second.carried() == ALL
    assert second.result.status == "completed"
    assert second.manifest["reuse"]["carried_forward"] == 3
    assert second.manifest["reuse"]["invalidated"] == []
    assert second.manifest["reuse"]["nothing_carried_because"] is None
    assert "Nothing was carried forward" not in second.result.reuse_summary
    for name in ALL:
        before, after = first.certificate(name), second.certificate(name)
        assert after.kind == before.kind
        assert after.report_claims == before.report_claims
        assert after.snapshot_id == second.result.snapshot.id
        assert after.carried_from.session_id == first.result.session_id
        assert after.carried_from.commit == commit
        assert after.carried_from.certificate_id == before.id


@pytest.mark.asyncio
async def test_carried_certificates_keep_their_evidence_and_say_where_it_came_from(
    project,
) -> None:
    first = await project.run()
    project.commit({})
    second = await project.run(first)

    evidence, claims = second.store.latest(Evidence), second.store.latest(Claim)
    for certificate in second.result.certificates:
        assert set(certificate.evidence_ids) <= evidence.keys()
        assert set(certificate.claim_ids) <= claims.keys()
    evidence_record_ids = {key for item in evidence.values() for key in (item.id, item.logical_id)}
    derived = {
        claim_id
        for item in second.store.latest(Derivation).values()
        for claim_id in item.conclusion_claim_ids
    }
    for claim in claims.values():
        assert set(claim.supporting_evidence_ids) <= evidence_record_ids
        assert claim.logical_id in derived
    for name in ALL:
        assert second.obligations(name) == first.obligations(name)
    artifacts = [item.artifact_digest for item in evidence.values() if item.artifact_digest]
    assert artifacts
    assert all(second.store.read_artifact(digest) for digest in artifacts)

    root = second.store.root
    session, commit = first.result.session_id, first.result.snapshot.commit
    assert (root / "report.md").read_text().count(f"session `{session}` at commit `{commit}`") == 3
    (finding,) = json.loads((root / "findings.json").read_text())
    assert finding["carried_from"]["session_id"] == session
    assert finding["file"] == "decoder.py"
    sarif = json.loads((root / "findings.sarif").read_text())
    properties = sarif["runs"][0]["results"][0]["properties"]
    assert properties["carried_from"]["commit"] == commit
    # The explorer resolves every settled obligation to a claim it can show.
    document = build_graph(root)
    for candidate in document["candidates"]:
        for node in candidate["nodes"]:
            assert set(node["claim_ids"]) <= document["claims"].keys()


@pytest.mark.asyncio
async def test_reuse_can_be_chained_and_names_the_session_that_did_the_work(project) -> None:
    first = await project.run()
    project.commit({})
    second = await project.run(first)
    project.commit({})
    third = await project.run(second)

    assert third.model.questions == []
    assert third.carried() == ALL
    for name in ALL:
        origin = third.certificate(name).carried_from
        assert origin.session_id == first.result.session_id
        assert origin.commit == first.result.snapshot.commit
        assert origin.certificate_id == first.certificate(name).id

    project.commit({"colors.py": "BLUE = 1\n"})
    assert (await project.run(third)).carried() == set()


def test_rejections_are_not_reused_unless_requested() -> None:
    assert ProofRunConfig(output_dir="results").reuse_rejections is False


@pytest.mark.asyncio
async def test_only_findings_are_reused_by_default(project) -> None:
    first = await project.run()
    project.commit({})
    second = await project.run(first, reuse_rejections=False)

    assert second.carried() == {"state_table"}
    for name in ("tile_map", "system"):
        assert second.certificate(name).kind == REJECTION
        assert second.certificate(name).carried_from is None
    investigated = {action.candidate_id for action in second.store.latest(Action).values()}
    assert second.certificate("system").candidate_id in investigated
    assert 0 < len(second.model.questions) < len(first.model.questions)
    assert second.reasons().count("rejections are reused only with --reuse-rejections") == 2

    # Only the finding's records come along, not those of the old rejections.
    def from_first(record_type) -> list:
        snapshot_id = first.result.snapshot.id
        records = second.store.read_all(record_type)
        return [item for item in records if item.snapshot_id == snapshot_id]

    finding = second.certificate("state_table")
    claims, derivations = from_first(Claim), from_first(Derivation)
    evidence, facts = from_first(Evidence), from_first(Fact)
    assert {item.logical_id for item in claims} == set(finding.claim_ids)
    assert {item.logical_id for item in evidence} == set(finding.evidence_ids)
    assert {key for item in derivations for key in item.conclusion_claim_ids} == set(
        finding.claim_ids
    )
    cited = json.dumps([[d.premise_ids for d in derivations], [e.observations for e in evidence]])
    assert facts
    assert all(fact.id in cited for fact in facts)


@pytest.mark.asyncio
async def test_open_questions_of_a_carried_rejection_are_not_asked_again(project) -> None:
    class Unsure(_ScriptedModel):
        async def aask_text(self, **kwargs):
            response = await super().aask_text(**kwargs)
            answer = json.loads(response.first_text)
            if answer["status"] == "proven":
                answer.update(status="blocked", missing_context=["the caller"], cited_fact_ids=[])
                response.first_text = json.dumps(answer)
            return response

    first = await project.run(model=Unsure())
    assert first.certificate("tile_map").kind == REJECTION
    assert "blocked" in first.obligations("tile_map").values()

    second = await project.run(first)
    assert "tile_map" in second.carried()
    investigated = {action.candidate_id for action in second.store.latest(Action).values()}
    assert second.certificate("tile_map").candidate_id not in investigated


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("requested", "carried", "rejections", "not_requested"), [(False, 1, 0, 2), (True, 3, 2, 0)]
)
async def test_summary_and_report_count_the_reused_rejections(
    project, requested, carried, rejections, not_requested
) -> None:
    first = await project.run()
    second = await project.run(first, reuse_rejections=requested)

    summary = second.manifest["reuse"]
    assert summary["carried_forward"] == carried
    assert summary["carried_rejections"] == rejections
    assert summary["rejections_not_requested"] == not_requested
    text, session = second.result.reuse_summary, first.result.session_id
    assert f"session {session}: {carried}, of which rejections: {rejections}." in text
    assert f"--reuse-rejections was not given: {not_requested}." in text
    assert text in (second.store.root / "report.md").read_text()
    assert "carried forward" not in (first.store.root / "report.md").read_text()


# -- what changed in the repository ----------------------------------------------


@pytest.mark.asyncio
async def test_two_calls_on_one_source_line_are_both_compared(tmp_path) -> None:
    # Both calls get the same logical id. Reading only the latest record of each
    # logical id loses one of them, and then nothing would ever match.
    source = (
        "def greet(user_name):\n"
        "    if user_name > 9:\n"
        "        return None\n"
        "    return system(user_name) or done()\n"
    )
    project = Project(tmp_path, {"shell.py": source})
    first = await project.run()
    assert first.certificate("system").kind == REJECTION
    assert (await project.run(first)).carried() == {"system"}

    project.commit({})
    second = await project.run(first)
    assert second.carried() == {"system"}
    # The evidence cites facts of the earlier commit, so those have to come along.
    cited = set(
        re.findall(
            r"\bfact-[0-9a-f]+",
            json.dumps([item.observations for item in second.store.latest(Evidence).values()]),
        )
    )
    assert cited
    assert cited <= {fact.id for fact in second.store.read_all(Fact)}


@pytest.mark.asyncio
async def test_real_modules_are_reused_on_the_same_commit(tmp_path) -> None:
    # Real code has several calls on one line, nested functions, and long files.
    # The candidates of the real modules end INCOMPLETE, because no guard in them is
    # shown to protect its operation. The small files add certificates that settle.
    package = Path(clearwing.__file__).parent
    files = {
        f"clearwing/{name}": (package / name).read_text(encoding="utf-8") for name in REAL_MODULES
    }
    project = Project(tmp_path, {**FILES, **files})
    first = await project.run()
    settled = [
        item for item in first.result.certificates if item.kind != CertificateKind.INCOMPLETE
    ]
    rejections = [item for item in settled if item.kind == REJECTION]
    assert rejections

    second = await project.run(first)
    assert second.manifest["reuse"]["carried_forward"] == len(settled)
    assert second.manifest["reuse"]["carried_rejections"] == len(rejections)
    assert second.manifest["reuse"]["invalidated"] == []
    assert len(second.model.questions) < len(first.model.questions)


async def _assert_nothing_carried(project: Project, first: Run, reason: str) -> None:
    """Check both modes: a stale FINDING is as wrong as a stale REJECTION."""

    for reuse_rejections in (False, True):
        second = await project.run(first, reuse_rejections=reuse_rejections)
        assert second.carried() == set()
        assert reason in second.manifest["reuse"]["nothing_carried_because"]
        assert {item["reason"] for item in second.manifest["reuse"]["invalidated"]} == {
            second.manifest["reuse"]["nothing_carried_because"]
        }
        assert f"Nothing was carried forward: {reason}" in second.result.reuse_summary


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        {"README.md": "# Tiles, again\n"},
        {"README.md": None},
        {"docs/new guide.md": "# Guide\n"},
        {"colors.py": FILES["colors.py"] + "# a comment\n"},
        {"routes.yaml": "tile: tiles.parse_tile\n"},
    ],
    ids=lambda change: next(iter(change)) + (" deleted" if None in change.values() else ""),
)
@pytest.mark.parametrize("committed", [True, False], ids=["committed", "uncommitted"])
async def test_any_change_drops_everything(project, change, committed) -> None:
    first = await project.run()
    commit = project.git("rev-parse", "HEAD")
    (project.commit if committed else project.write)(change)
    (name,) = change
    await _assert_nothing_carried(
        project, first, f"files that differ from commit {commit[:12]}: 1, first '{name}'"
    )


@pytest.mark.asyncio
async def test_reason_names_the_first_file_and_the_number_of_files(project) -> None:
    first = await project.run()
    project.commit({"README.md": "# New\n", "limits.py": "MAX_TILE = 7\n"})
    # The second file differs in both the commit and the working tree.
    project.write({"app.toml": "strict = false\n", "limits.py": "MAX_TILE = 8\n"})
    await _assert_nothing_carried(project, first, "files that differ from commit")
    assert ": 3, first 'README.md'" in (await project.run(first)).reasons()


@pytest.mark.asyncio
@pytest.mark.parametrize("committed", [True, False], ids=["committed", "staged"])
async def test_renamed_file_counts_under_both_names(project, committed) -> None:
    first = await project.run()
    project.git("mv", "limits.py", "bounds.py")
    if committed:
        project.commit({})
    await _assert_nothing_carried(project, first, "files that differ from commit")
    assert ": 2, first 'bounds.py'" in (await project.run(first)).reasons()


@pytest.mark.asyncio
async def test_session_of_a_later_commit_is_compared_by_its_files(project) -> None:
    base = project.git("rev-parse", "HEAD")
    project.commit({"colors.py": "BLUE = 1\n"})
    later = await project.run()
    project.git("checkout", "-q", base)
    await _assert_nothing_carried(project, later, "files that differ from commit")


@pytest.mark.asyncio
async def test_ignored_source_file_is_compared_by_recorded_digest(tmp_path) -> None:
    project = Project(tmp_path, {**FILES, ".gitignore": "generated.py\n"})
    project.write({"generated.py": "VALUE = 1\n"})
    first = await project.run()
    assert (await project.run(first)).carried() == ALL
    project.write({"generated.py": "VALUE = 2\n"})
    await _assert_nothing_carried(project, first, "files that differ from commit")
    assert ": 1, first 'generated.py'" in (await project.run(first)).reasons()


@pytest.mark.asyncio
async def test_ignored_file_that_was_too_large_to_analyze_drops_everything(tmp_path) -> None:
    # Neither Git nor a recorded digest can tell whether such a file changed.
    large = "#" * 9_000_000
    project = Project(tmp_path, {**FILES, ".gitignore": "generated.py\n", "tracked.py": large})
    first = await project.run()
    assert (await project.run(first)).carried() == ALL
    project.write({"generated.py": large})
    first = await project.run()
    await _assert_nothing_carried(project, first, "'generated.py' could not be analyzed")


@pytest.mark.asyncio
@pytest.mark.parametrize("committed", [True, False], ids=["committed", "uncommitted"])
async def test_changed_submodule_drops_everything_even_if_git_ignores_it(
    tmp_path, committed
) -> None:
    project = Project(tmp_path / "main")
    library = Project(tmp_path / "library", {"rules.json": "{}\n"})
    old = library.git("rev-parse", "HEAD")
    new = library.commit({"rules.json": '{"strict": false}\n'})
    allow_local = ("-c", "protocol.file.allow=always")
    project.git(*allow_local, "submodule", "--quiet", "add", str(library.repo), "lib")
    project.git("-C", "lib", "checkout", "-q", old)
    project.git("add", "lib")
    project.git("config", "-f", ".gitmodules", "submodule.lib.ignore", "all")
    project.commit({})
    first = await project.run()
    assert (await project.run(first)).carried() == ALL
    if committed:
        project.git("-C", "lib", "checkout", "-q", new)
        project.git("update-index", "--cacheinfo", f"160000,{new},lib")
        project.git("commit", "-q", "--allow-empty", "-m", "update the library")
    else:
        project.write({"lib/rules.json": '{"strict": false}\n'})
    await _assert_nothing_carried(project, first, "files that differ from commit")
    assert ": 1, first 'lib'" in (await project.run(first)).reasons()


# -- differences on disk that Git does not report ---------------------------------


def _hidden_by_git(project: Project, name: str, text: str) -> None:
    """Change a file so that its staged form is still that of the commit."""

    (project.repo / name).write_bytes(text.encode())
    project.git("add", name)


def _add_submodule(project: Project, ignore: str | None = None) -> None:
    library = Project(project.root / "library", {"rules.json": "{}\n"})
    library.commit({"rules.json": '{"strict": false}\n'})
    allow_local = ("-c", "protocol.file.allow=always")
    project.git(*allow_local, "submodule", "--quiet", "add", str(library.repo), "lib")
    if ignore:
        project.git("config", "-f", ".gitmodules", "submodule.lib.ignore", ignore)
    project.commit({})


def _line_endings(project: Project):
    project.commit({".gitattributes": "* text=auto\n", "replay": "#!/bin/sh\nexit 1\n"})
    yield
    _hidden_by_git(project, "replay", "#!/bin/sh\r\nexit 1\r\n")


def _clean_filter(project: Project):
    project.git("config", "filter.same.clean", "git show HEAD:README.md")
    project.commit({".gitattributes": "README.md filter=same\n"})
    yield
    _hidden_by_git(project, "README.md", "# Something else\n")


def _ident(project: Project):
    project.commit({".gitattributes": "README.md ident\n", "README.md": "$Id$\n"})
    yield
    _hidden_by_git(project, "README.md", "$Id: anything $\n")


def _mode(project: Project):
    project.git("config", "core.fileMode", "false")
    yield
    (project.repo / "README.md").chmod(0o755)


def _empty_folder(project: Project):
    yield
    (project.repo / "plugins").mkdir()


def _folder_with_only_git(project: Project):
    yield
    (project.repo / "plugins" / ".git").mkdir(parents=True)


def _folder_with_only_git_removed(project: Project):
    (project.repo / "plugins" / ".git").mkdir(parents=True)
    yield
    (project.repo / "plugins").rename(project.root / "plugins")


def _permissions(name: str, before: int, after: int):
    def change(project: Project):
        project.commit({"docs/guide.md": "# Guide\n"})
        (project.repo / name).chmod(before)
        yield
        (project.repo / name).chmod(after)

    return change


def _submodule_removed(project: Project):
    _add_submodule(project)
    yield
    project.git("submodule", "deinit", "-q", "-f", "lib")


def _submodule_checked_out(project: Project):
    _add_submodule(project)
    project.git("submodule", "deinit", "-q", "-f", "lib")
    yield
    project.git("-c", "protocol.file.allow=always", "submodule", "update", "-q", "--init")


def _earlier_edit_in_submodule(ignore: str):
    def change(project: Project):
        _add_submodule(project, ignore)
        project.write({"lib/rules.json": '{"strict": true}\n'})
        yield
        project.git("-C", "lib", "checkout", "-q", "rules.json")

    return change


def _earlier_untracked_in_submodule(project: Project):
    _add_submodule(project, "untracked")
    project.write({"lib/extra.json": "{}\n"})
    yield
    project.write({"lib/extra.json": None})


def _earlier_commit_of_submodule(project: Project):
    _add_submodule(project)
    project.git("config", "diff.ignoreSubmodules", "all")
    project.git("-C", "lib", "checkout", "-q", "HEAD~1")
    yield
    project.git("submodule", "update", "-q")


def _earlier_hidden_edit(flag: str, folder: str = "."):
    def change(project: Project):
        _add_submodule(project)
        name = "README.md" if folder == "." else "rules.json"
        project.git("-C", folder, "update-index", f"--{flag}", name)
        project.write({f"{folder}/{name}": "edited\n"})
        yield
        project.git("-C", folder, "update-index", f"--no-{flag}", name)
        project.git("-C", folder, "checkout", "-q", name)

    return change


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "difference",
    [
        pytest.param(_line_endings, id="line endings"),
        pytest.param(_clean_filter, id="clean filter"),
        pytest.param(_ident, id="ident"),
        pytest.param(_mode, id="mode"),
        pytest.param(_empty_folder, id="empty folder"),
        pytest.param(_folder_with_only_git, id="folder with only .git"),
        pytest.param(_folder_with_only_git_removed, id="folder with only .git removed"),
        pytest.param(_permissions("README.md", 0o644, 0o600), id="file permissions"),
        pytest.param(_permissions("README.md", 0o644, 0o4644), id="setuid bit"),
        pytest.param(_permissions("docs", 0o755, 0o700), id="folder permissions"),
        pytest.param(_permissions("docs", 0o755, 0o1755), id="sticky bit"),
        pytest.param(_submodule_removed, id="submodule removed"),
        pytest.param(_submodule_checked_out, id="submodule checked out"),
        pytest.param(_earlier_edit_in_submodule("dirty"), id="ignore=dirty"),
        pytest.param(_earlier_edit_in_submodule("all"), id="ignore=all"),
        pytest.param(_earlier_untracked_in_submodule, id="ignore=untracked"),
        pytest.param(_earlier_commit_of_submodule, id="diff.ignoreSubmodules"),
        pytest.param(_earlier_hidden_edit("assume-unchanged"), id="assume-unchanged earlier"),
        pytest.param(_earlier_hidden_edit("skip-worktree"), id="skip-worktree earlier"),
        pytest.param(_earlier_hidden_edit("assume-unchanged", "lib"), id="flag in submodule"),
    ],
)
async def test_difference_that_git_does_not_report_drops_everything(project, difference) -> None:
    steps = difference(project)
    next(steps)
    first = await project.run()
    assert (first.result.snapshot.dirty_tree_digest, first.result.status) == (None, "completed")
    next(steps, None)
    assert project.git("status", "--porcelain", "--ignore-submodules=none") == ""
    await _assert_nothing_carried(
        project, first, "files on disk differ from the earlier session although Git reports no"
    )


def _unreadable_folder(project: Project) -> None:
    (project.repo / "secret").mkdir()
    (project.repo / "secret").chmod(0)


def _named_pipe(project: Project) -> None:
    os.mkfifo(project.repo / "pipe")


@pytest.mark.asyncio
@pytest.mark.parametrize("when", ["earlier", "now", "both"])
@pytest.mark.parametrize("make_unreadable", [_unreadable_folder, _named_pipe])
async def test_unreadable_path_drops_everything(project, request, make_unreadable, when) -> None:
    if make_unreadable is _unreadable_folder and os.geteuid() == 0:
        pytest.skip("root can read every folder")
    secret = project.repo / "secret"
    # pytest cannot delete the folder otherwise.
    request.addfinalizer(lambda: secret.exists() and secret.chmod(0o700))
    if when == "now":
        first = await project.run()
        make_unreadable(project)
        reason = "the files on disk cannot be compared"
    else:
        make_unreadable(project)
        first = await project.run()
        reason = "the earlier session could not read every file"
    assert first.result.status == "completed"
    (path,) = [path for path in project.repo.iterdir() if path.name in ("secret", "pipe")]
    if when == "earlier":
        path.chmod(0o700)
        path.rename(project.root / path.name)
    await _assert_nothing_carried(project, first, reason)


def _pipe(path: bytes) -> None:
    os.mkfifo(path)


def _socket(path: bytes) -> None:
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(path)


@pytest.mark.asyncio
@pytest.mark.parametrize("make", [_pipe, _socket])
# The second name is not valid UTF-8, so the reports cannot contain it as it is.
@pytest.mark.parametrize("name", [b"logs/p", b"\xff"], ids=["beside ignored files", "not UTF-8"])
async def test_pipe_or_socket_that_git_does_not_list_drops_everything(
    project, monkeypatch, make, name
) -> None:
    project.commit({".gitignore": "*.log\n"})
    project.write({"logs/a.log": "1\n"})
    first = await project.run()
    assert (await project.run(first)).carried() == ALL
    # The path of a socket must be short.
    with monkeypatch.context() as patch:
        patch.chdir(project.repo)
        make(name)
    assert project.git("status", "--porcelain") == ""
    await _assert_nothing_carried(project, first, "the files on disk cannot be compared")
    second = await project.run(first)
    assert "is not a regular file" in (second.store.root / "report.md").read_text()


def test_folder_is_skipped_only_if_git_ignores_the_folder_itself(project) -> None:
    project.commit({".gitignore": "build/\n*.log\n"})
    # Git reads a path that starts with a colon in a special way.
    for folder in ("build", "lib/build", "logs", "logs/old", ":", ":/logs"):
        (project.repo / folder).mkdir(parents=True)
        (project.repo / folder / "a.log").write_text("1\n")
    before = disk_digest(project.repo)
    project.write({"build/b.bin": "1\n", "lib/build/b.bin": "1\n", "logs/old/b.log": "1\n"})
    os.mkfifo(project.repo / "build" / "pipe")
    assert disk_digest(project.repo) == before
    for folder in ("logs/new", "lib/new"):
        project.write({f"{folder}/a.log": "1\n"})
        after = disk_digest(project.repo)
        assert after != before
        before = after
    os.mkfifo(project.repo / ":" / "logs" / "pipe")
    with pytest.raises(SnapshotError, match="is not a regular file"):
        disk_digest(project.repo)


def test_disk_digest_depends_only_on_content(project) -> None:
    project.commit({".gitignore": "build/\ndist/\n*.log\n", "copy.md": FILES["README.md"]})
    project.write({"build/kept.txt": "1\n"})
    project.git("add", "-f", "build/kept.txt")
    (project.repo / "link").symlink_to("README.md")
    # Following this one would never end.
    (project.repo / "loop").symlink_to(".")
    project.commit({})
    before = disk_digest(project.repo)

    # Another path and other time stamps, as in a new clone, do not matter.
    clone = project.root / "clone"
    project.git("clone", "-q", str(project.repo), str(clone))
    assert disk_digest(clone) == before
    # Neither do ignored files, also next to a tracked one, or the content of `.git`.
    project.write({"build/output.bin": "1\n", "run.log": "1\n"})
    project.write({"dist/app.js": "1\n"})
    project.git("config", "user.name", "Somebody Else")
    assert disk_digest(project.repo) == before

    project.write({"build/kept.txt": "2\n"})
    assert disk_digest(project.repo) != before
    project.write({"build/kept.txt": "1\n"})
    assert disk_digest(project.repo) == before
    (project.repo / "copy.md").rename(project.repo / "copy.txt")
    assert disk_digest(project.repo) != before
    (project.repo / "copy.txt").rename(project.repo / "copy.md")
    assert disk_digest(project.repo) == before
    # The new target has the same content.
    (project.repo / "link").unlink()
    (project.repo / "link").symlink_to("copy.md")
    assert disk_digest(project.repo) != before
    (project.repo / "empty").mkdir()
    before = disk_digest(project.repo)
    (project.repo / "empty").rename(project.repo / "renamed")
    assert disk_digest(project.repo) != before


@pytest.mark.asyncio
async def test_disk_is_hashed_at_the_start_and_the_end_of_a_run(project, monkeypatch) -> None:
    from clearwing.sourcehunt.proof import reuse

    hashed = []
    monkeypatch.setattr(reuse, "disk_digest", lambda repo: hashed.append(repo) or disk_digest(repo))
    first = await project.run()
    assert len(hashed) == 2
    assert (first.store.root / "reuse" / "seal.json").is_file()
    assert "not_reusable_because" not in first.manifest
    assert first.result.reuse_summary == ""
    # Once more, to compare with the earlier session.
    assert (await project.run(first)).carried() == ALL
    assert len(hashed) == 5


def test_disk_is_not_hashed_by_another_flow(project, monkeypatch) -> None:
    from clearwing.sourcehunt.proof import reuse

    hashed = []
    monkeypatch.setattr(reuse, "disk_digest", lambda repo: hashed.append(repo) or disk_digest(repo))
    SourceHuntRunner(
        repo_url=str(project.repo),
        local_path=str(project.repo),
        output_dir=str(project.root / "quick"),
        depth="quick",
        enable_knowledge_graph=False,
    ).run()
    assert hashed == []


@pytest.mark.asyncio
@pytest.mark.parametrize("command", ["diff", "status", "ls-files"])
async def test_failed_git_listing_drops_everything(project, monkeypatch, command) -> None:
    from clearwing.sourcehunt.proof import reuse

    git = reuse._git

    def fail_to_list(repo, *arguments, **options):
        # `ls-files -v` belongs to the checks that refuse the session.
        if command in arguments and "-v" not in arguments:
            raise SnapshotError("timed out")
        return git(repo, *arguments, **options)

    first = await project.run()
    monkeypatch.setattr(reuse, "_git", fail_to_list)
    await _assert_nothing_carried(project, first, "the changes since")
    assert "cannot be determined: timed out" in (await project.run(first)).reasons()


@pytest.mark.asyncio
async def test_incomplete_certificates_are_never_carried_forward(project) -> None:
    first = await project.run(validation_manifest=None)
    assert first.certificate("state_table").kind == CertificateKind.INCOMPLETE
    second = await project.run(first, validation_manifest=None)

    assert second.carried() == {"tile_map", "system"}
    assert second.certificate("state_table").kind == CertificateKind.INCOMPLETE
    assert second.model.questions


# -- one test for each remaining check on a single session -----------------------


@pytest.mark.asyncio
async def test_failed_call_graph_drops_everything(project, monkeypatch) -> None:
    from clearwing.sourcehunt import callgraph

    def fail(*arguments, **options):
        raise RuntimeError("no call graph")

    monkeypatch.setattr(callgraph.CallGraphBuilder, "build", fail)
    first = await project.run()
    second = await project.run(first)
    assert second.carried() == set()
    assert "source analysis reported errors" in second.reasons()


@pytest.mark.asyncio
async def test_different_analysis_coverage_drops_everything(project, monkeypatch) -> None:
    from clearwing.sourcehunt.proof.extractors import FactExtractor

    first = await project.run()
    extract = FactExtractor.extract

    def with_less_coverage(self):
        result = extract(self)
        result.completeness.items["direct_calls"].limitations.append("calls were sampled")
        return result

    monkeypatch.setattr(FactExtractor, "extract", with_less_coverage)
    second = await project.run(first)
    assert second.carried() == set()
    assert "analysis coverage changed" in second.reasons()


def _rewrite(run: Run, collection: str, change) -> None:
    """Edit the records of a finished session and seal it again.

    The seal hides such a gap from the first check, as a bug in the writer would.
    """

    root = run.store.root
    records = map(json.loads, (root / collection).read_text().splitlines())
    kept = [record for record in map(change, records) if record is not None]
    (root / collection).write_text("".join(json.dumps(record) + "\n" for record in kept))
    identity = json.loads((root / "reuse" / "identity.json").read_text())
    repo = Path(run.result.repo_path)
    assert seal_session(run.store, identity, run.result.session_id, repo, disk_digest(repo)) is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("collection", "reason"),
    [
        ("claims/claims.jsonl", "a claim behind the certificate is missing"),
        ("evidence/evidence.jsonl", "evidence behind the certificate is missing"),
        ("obligations/obligations.jsonl", "the proof plan changed"),
        ("facts/facts.jsonl", "the facts behind the candidate changed"),
    ],
)
async def test_missing_supporting_records_drop_the_certificates(
    project, collection, reason
) -> None:
    first = await project.run()
    # The recorded source digests stay, or the files themselves would seem to differ.
    _rewrite(first, collection, lambda item: item if item.get("kind") == "source_file" else None)
    second = await project.run(first)
    assert second.carried() == set()
    assert reason in second.reasons()


@pytest.mark.asyncio
async def test_certificate_that_is_no_longer_valid_is_not_reused(project) -> None:
    first = await project.run()
    _rewrite(first, "certificates/certificates.jsonl", lambda item: {**item, "validity": "stale"})
    second = await project.run(first)
    assert second.carried() == set()


# -- a different kind of run invalidates everything ------------------------------


@pytest.mark.asyncio
async def test_different_model_drops_everything(project) -> None:
    first = await project.run()
    second = await project.run(first, model=_ScriptedModel("another-model"))
    assert second.carried() == set()
    assert "the run configuration changed: models" in second.reasons()


@pytest.mark.asyncio
async def test_different_budget_is_not_a_different_configuration(project) -> None:
    first = await project.run()
    second = await project.run(first, max_model_calls=0, max_actions=1)
    assert second.carried() == ALL


@pytest.mark.asyncio
async def test_different_settings_drop_everything(project) -> None:
    first = await project.run()
    second = await project.run(first, evaluation_hints={"objective": "look at tiles"})
    assert second.carried() == set()
    assert "the run configuration changed: settings" in second.reasons()

    project.write_validation("other.bin")
    third = await project.run(first)
    assert third.carried() == set()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "option",
    [
        {"falsify": False},
        {"exploration_fraction": 0.05},
        {"build_configuration": "release"},
        {"compile_commands": "[]"},
        {"scheduler_calibration": '{"schema_version": 1}'},
        {"learning_registry": '{"schema_version": 1}'},
    ],
    ids=lambda option: next(iter(option)),
)
async def test_each_setting_that_can_change_a_conclusion_is_compared(project, option) -> None:
    first = await project.run()
    ((name, value),) = option.items()
    if isinstance(value, str) and name != "build_configuration":
        path = project.root / f"{name}.json"
        path.write_text(value)
        option = {name: str(path)}
    second = await project.run(first, **option)
    assert second.carried() == set()
    assert "the run configuration changed: settings" in second.reasons()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("update", "part"),
    [({"compiler": "clang-19"}, "settings"), ({"tool_versions": {"git": "3"}}, "tool_versions")],
)
async def test_different_toolchain_drops_everything(project, monkeypatch, update, part) -> None:
    from clearwing.sourcehunt.proof import engine

    capture = engine.capture_snapshot
    first = await project.run()
    monkeypatch.setattr(
        engine, "capture_snapshot", lambda *a, **k: capture(*a, **k).model_copy(update=update)
    )
    second = await project.run(first)
    assert second.carried() == set()
    assert f"the run configuration changed: {part}" in second.reasons()


@pytest.mark.asyncio
async def test_different_sandbox_image_drops_everything(project) -> None:
    # The image holds the compiler and the libraries of the validation commands.
    def sandbox(image_id: str) -> _CrashingSandbox:
        runner = _CrashingSandbox()
        runner.container = SimpleNamespace(image_id=image_id)
        return runner

    first = await project.run(command_runner=sandbox("sha256:1"))
    same = await project.run(first, command_runner=sandbox("sha256:1"))
    assert same.carried() == ALL
    other = await project.run(first, command_runner=sandbox("sha256:2"))
    assert other.carried() == set()
    assert "the run configuration changed: settings.sandbox_image" in other.reasons()


@pytest.mark.asyncio
async def test_unknown_sandbox_image_is_never_the_same(project) -> None:
    # The Kubernetes and socket sandboxes do not say which image they run.
    runner = _CrashingSandbox()
    runner.container = SimpleNamespace()
    second = await project.run(await project.run(command_runner=runner), command_runner=runner)
    assert second.carried() == set()
    assert "the run configuration changed: settings.sandbox_image" in second.reasons()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("option", "name"),
    [
        ({"sandbox_memory_mb": 64}, "sandbox_memory_mb"),
        ({"sandbox_cpus": 0.5}, "sandbox_cpus"),
        ({"gvisor_runtime": "runsc"}, "sandbox_runtime"),
    ],
)
async def test_different_requested_sandbox_limit_drops_everything(project, option, name) -> None:
    second = await project.run(await project.run(), **option)
    assert second.carried() == set()
    assert f"the run configuration changed: settings.{name}" in second.reasons()


def _docker_sandbox(**changes) -> _CrashingSandbox:
    settings = {
        "image": "clearwing",
        "mounts": [("/home/a/repo", "/workspace", "ro"), ("/tmp/1", "/scratch", "rw")],
        "env": {"ASAN_OPTIONS": "abort_on_error=1", "CLEARWING_SESSION_ID": "1"},
        **changes,
    }
    runner = _CrashingSandbox()
    runner.container = SimpleNamespace(image_id="sha256:1", config=SandboxConfig(**settings))
    return runner


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        {"memory_mb": 64},
        {"cpus": 0.5},
        {"runtime": "runsc"},
        {"pids_limit": 1},
        {"timeout_seconds": 1},
        {"network_mode": "bridge"},
        {"user": "1000:1000"},
        {"cap_add": []},
        {"env": {"ASAN_OPTIONS": "abort_on_error=0"}},
        {"mounts": [("/home/a/repo", "/workspace", "rw"), ("/tmp/1", "/scratch", "rw")]},
    ],
    ids=lambda change: next(iter(change)),
)
async def test_different_setting_of_the_running_sandbox_drops_everything(project, change) -> None:
    first = await project.run(command_runner=_docker_sandbox())
    second = await project.run(first, command_runner=_docker_sandbox(**change))
    assert second.carried() == set()
    assert (
        f"the run configuration changed: settings.sandbox_{next(iter(change))}" in second.reasons()
    )


@pytest.mark.asyncio
async def test_sandbox_settings_that_only_name_the_container_do_not_matter(project) -> None:
    first = await project.run(command_runner=_docker_sandbox())
    other = _docker_sandbox(
        name="second",
        labels={"job": "2"},
        mounts=[("/home/b/clone", "/workspace", "ro"), ("/tmp/2", "/scratch", "rw")],
        env={"ASAN_OPTIONS": "abort_on_error=1", "CLEARWING_SESSION_ID": "2"},
    )
    assert (await project.run(first, command_runner=other)).carried() == ALL


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "setting",
    [
        "base_url",
        "reasoning_effort",
        "default_temperature",
        "default_max_tokens",
        "default_top_p",
        "extra_body",
        "provider_name",
    ],
)
async def test_different_client_settings_drop_everything(project, setting) -> None:
    first = await project.run()
    model = _ScriptedModel()
    setattr(model, setting, "another value")
    second = await project.run(first, model=model)
    assert second.carried() == set()
    assert "the run configuration changed: models" in second.reasons()


@pytest.mark.parametrize(
    "route", ["proof_local", "proof_frontier", "proof_falsifier", "proof_exploration"]
)
def test_identity_covers_the_model_of_every_route(route) -> None:
    def identity(changed_route: str | None) -> dict:
        return run_identity(
            settings={},
            tool_versions={},
            model_client=lambda name: _ScriptedModel("new" if name == changed_route else "old"),
        )

    assert identity(route) != identity(None)


@pytest.mark.asyncio
async def test_different_parser_version_drops_everything(project, monkeypatch) -> None:
    first = await project.run()
    parser = SimpleNamespace(metadata={"Name": "tree-sitter-python"}, version="999")
    monkeypatch.setattr("importlib.metadata.distributions", lambda: [parser])
    second = await project.run(first)
    assert second.carried() == set()
    assert "the run configuration changed: parsers" in second.reasons()


@pytest.mark.parametrize(
    "name",
    [
        "proof/reuse.py",
        "sourcehunt/callgraph.py",
        "sourcehunt/taint.py",
        "sourcehunt/source_lines.py",
        "sourcehunt/paths.py",
        "hunt/analysis.py",
        "llm/native.py",
        "sandbox/container.py",
    ],
)
def test_engine_digest_covers_the_code_behind_a_conclusion(monkeypatch, name) -> None:
    from clearwing.sourcehunt.proof.reuse import _engine_source_digest

    before = _engine_source_digest()
    read_bytes = Path.read_bytes
    monkeypatch.setattr(
        Path,
        "read_bytes",
        lambda path: read_bytes(path) + (b"#" if path.as_posix().endswith(name) else b""),
    )
    assert _engine_source_digest() != before


@pytest.mark.asyncio
async def test_different_engine_source_drops_everything(project, monkeypatch) -> None:
    # The digest covers the extractors, generators, plans, prompts, and schema.
    first = await project.run()
    monkeypatch.setattr("clearwing.sourcehunt.proof.reuse._engine_source_digest", lambda: "newer")
    second = await project.run(first)
    assert second.carried() == set()
    assert "the run configuration changed: engine_source" in second.reasons()


@pytest.mark.asyncio
async def test_different_generator_version_drops_its_certificates(project, monkeypatch) -> None:
    first = await project.run()
    monkeypatch.setattr(ReservedSentinelGenerator, "version", "2")
    second = await project.run(first)
    assert second.carried() == {"system"}


@pytest.mark.asyncio
async def test_different_extractor_version_drops_everything(project, monkeypatch) -> None:
    from clearwing.sourcehunt.proof import normalization

    first = await project.run()
    monkeypatch.setattr(normalization, "NORMALIZATION_SCHEMA_VERSION", 2)
    second = await project.run(first)
    assert second.carried() == set()
    assert "the facts behind the candidate changed" in second.reasons()


@pytest.mark.asyncio
async def test_different_threat_model_drops_everything(project, monkeypatch) -> None:
    from clearwing.sourcehunt.proof.candidates import ThreatModelBuilder

    first = await project.run()
    build = ThreatModelBuilder.build
    monkeypatch.setattr(
        ThreatModelBuilder,
        "build",
        lambda self, candidate, facts: build(self, candidate, facts).model_copy(
            update={"attacker_capabilities": ["run code on the host"]}
        ),
    )
    second = await project.run(first)
    assert second.carried() == set()
    assert "the threat model or its assumptions changed" in second.reasons()


@pytest.mark.asyncio
async def test_different_assumptions_drop_everything(project, monkeypatch) -> None:
    from clearwing.sourcehunt.proof.candidates import AssumptionBuilder

    first = await project.run()
    build = AssumptionBuilder.build
    monkeypatch.setattr(
        AssumptionBuilder,
        "build",
        lambda self, candidate, threat_model: [
            item.model_copy(update={"statement": "the service is public"})
            for item in build(self, candidate, threat_model)
        ],
    )
    second = await project.run(first)
    assert second.carried() == set()
    assert "the threat model or its assumptions changed" in second.reasons()


# -- refusals --------------------------------------------------------------------


async def _assert_refused(project: Project, previous: Run | Path, message: str) -> None:
    refused = await project.run(previous)
    assert refused.model.questions == []
    assert refused.result.certificates == []
    assert refused.result.status == "incomplete"
    (error,) = refused.result.errors
    assert message in error["message"]
    assert "Run without --previous-session" in error["message"]


@pytest.mark.asyncio
async def test_missing_or_foreign_directory_is_refused(project, tmp_path) -> None:
    missing = tmp_path / "missing"
    await _assert_refused(project, missing, "is not a proof session")
    assert not missing.exists()


@pytest.mark.asyncio
async def test_session_of_another_engine_is_refused(project) -> None:
    first = await project.run()
    manifest = first.store.root / "manifest.json"
    manifest.write_text(json.dumps({**first.manifest, "engine": "deep"}))
    await _assert_refused(project, first, "is not a proof session")


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["failed", "running", None])
async def test_session_with_an_unfinished_status_is_refused(project, status) -> None:
    first = await project.run()
    manifest = first.store.root / "manifest.json"
    manifest.write_text(json.dumps({**first.manifest, "status": status}))
    await _assert_refused(project, first, f"did not finish (status {status})")


@pytest.mark.asyncio
async def test_session_that_ran_out_of_budget_can_be_reused(project) -> None:
    first = await project.run()
    manifest = first.store.root / "manifest.json"
    manifest.write_text(json.dumps({**first.manifest, "status": "budget_exhausted"}))
    assert (await project.run(first)).carried() == ALL


@pytest.mark.asyncio
async def test_target_below_the_top_of_its_repository_is_refused(tmp_path) -> None:
    # Git lists changed files from the top, and the facts name them from the target.
    project = Project(tmp_path, {f"service/{name}": text for name, text in FILES.items()})
    project.repo /= "service"
    await _assert_refused(project, await project.run(), "must be the top directory")


@pytest.mark.asyncio
async def test_unfinished_session_is_refused(project) -> None:
    first = await project.run()
    (first.store.root / "reuse" / "seal.json").unlink()
    await _assert_refused(project, first, "did not finish")

    aborted = await project.run(tmp := project.root / "nowhere")
    assert not tmp.exists()
    await _assert_refused(project, aborted, "did not finish")


def _edit(project: Project) -> None:
    project.write({"colors.py": "BLUE = 1\n"})


def _edit_that_git_does_not_report(project: Project) -> None:
    project.git("config", "core.fileMode", "false")
    (project.repo / "README.md").chmod(0o755)


def _change_during(monkeypatch, step: str, change, project: Project) -> None:
    """Change the repository just before one step of the next run."""

    from clearwing.sourcehunt.proof import engine

    owner = engine.RetrospectiveCompiler if step == "compile_bundle" else ProofFlowRunner
    original = getattr(owner, step)

    def changed_first(*arguments, **options):
        change(project)
        return original(*arguments, **options)

    static = isinstance(vars(owner)[step], staticmethod)
    monkeypatch.setattr(owner, step, staticmethod(changed_first) if static else changed_first)


CHANGED_DURING_RUN = "files in the repository changed while the run was in progress"


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [_edit, _edit_that_git_does_not_report, _named_pipe])
# The first step that reads the source, the investigation, and the last step.
@pytest.mark.parametrize(
    "step", ["_language_inventory", "_investigate_candidates", "compile_bundle"]
)
async def test_session_whose_files_changed_during_the_run_is_refused(
    project, monkeypatch, caplog, step, change
) -> None:
    with monkeypatch.context() as patch:
        _change_during(patch, step, change, project)
        first = await project.run()
    # The run itself is as good as before.
    assert first.result.status == first.manifest["status"] == "completed"
    assert len(first.result.certificates) == 3

    assert not (first.store.root / "reuse" / "seal.json").exists()
    assert CHANGED_DURING_RUN in first.manifest["not_reusable_because"]
    assert f"cannot be reused with --previous-session: {CHANGED_DURING_RUN}" in (
        first.result.reuse_summary
    )
    assert CHANGED_DURING_RUN in caplog.text
    await _assert_refused(
        project, first, f"did not finish in a reusable state: {CHANGED_DURING_RUN}"
    )


@pytest.mark.asyncio
async def test_summary_has_both_what_was_reused_and_that_the_files_changed(
    project, monkeypatch
) -> None:
    first = await project.run()
    _change_during(monkeypatch, "compile_bundle", _edit, project)
    second = await project.run(first)
    assert second.carried() == ALL
    assert re.search(
        rf"carried forward from session .*\. This session cannot .*{CHANGED_DURING_RUN}",
        second.result.reuse_summary,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "record",
    [
        "certificates/certificates.jsonl",
        "facts/facts.jsonl",
        "evidence/evidence.jsonl",
        "facts/extraction-coverage.json",
        "reuse/identity.json",
    ],
)
async def test_tampered_session_is_refused(project, record) -> None:
    first = await project.run()
    path = first.store.root / record
    path.write_text(path.read_text().replace("1", "2", 1))
    await _assert_refused(project, first, "digest mismatch")


@pytest.mark.asyncio
async def test_session_with_a_deleted_collection_is_refused(project) -> None:
    first = await project.run()
    (first.store.root / "context-packets" / "packets.jsonl").unlink()
    await _assert_refused(project, first, "digest mismatch")


@pytest.mark.asyncio
@pytest.mark.parametrize("damage", ["missing", "altered"])
async def test_session_with_a_damaged_artifact_is_refused(project, damage) -> None:
    first = await project.run()
    evidence = first.store.latest(Evidence).values()
    digest = next(item.artifact_digest for item in evidence if item.artifact_digest)
    artifact = first.store.root / "artifacts" / "sha256" / digest[:2] / digest
    if damage == "missing":
        artifact.unlink()
    else:
        artifact.write_bytes(artifact.read_bytes() + b"\n")
    await _assert_refused(project, first, "missing or altered")


@pytest.mark.asyncio
async def test_session_with_a_changed_session_id_is_refused(project) -> None:
    # Carried certificates name this id as the session that proved them.
    first = await project.run()
    manifest = first.store.root / "manifest.json"
    manifest.write_text(manifest.read_text().replace(first.result.session_id, "FORGED"))
    await _assert_refused(project, first, "digest mismatch")


@pytest.mark.asyncio
async def test_target_without_git_is_refused(project) -> None:
    first = await project.run()
    shutil.rmtree(project.repo / ".git")
    await _assert_refused(project, first, "the repository cannot be read")


@pytest.mark.asyncio
async def test_session_from_another_repository_is_refused(project, tmp_path) -> None:
    other = Project(tmp_path / "other", {**FILES, "other.py": "OTHER = 1\n"})
    foreign = await other.run()
    await _assert_refused(project, foreign, "different repository")


@pytest.mark.asyncio
@pytest.mark.parametrize("flag", ["--assume-unchanged", "--skip-worktree"])
async def test_file_whose_changes_git_does_not_report_is_refused(project, flag) -> None:
    first = await project.run()
    project.git("update-index", flag, "README.md", "limits.py")
    await _assert_refused(project, first, "skip-worktree): 2, first 'README.md'")


@pytest.mark.asyncio
async def test_session_of_an_uncommitted_tree_is_refused(project) -> None:
    project.write({"colors.py": "BLUE = 1\n"})
    dirty = await project.run()
    project.git("checkout", "-q", "--", "colors.py")
    await _assert_refused(project, dirty, "uncommitted or untracked files")


# -- public entry point ----------------------------------------------------------


@pytest.mark.parametrize(("requested", "carried"), [(False, 0), (True, 1)])
def test_public_runner_passes_the_previous_session(project, requested, carried) -> None:
    def hunt(previous: str | None = None, reuse_rejections: bool = False):
        return SourceHuntRunner(
            repo_url=str(project.repo),
            local_path=str(project.repo),
            output_dir=str(project.root / "public"),
            flow="proof",
            proof_max_model_calls=0,
            proof_exploration_fraction=0.0,
            falsify=False,
            enable_calibration=False,
            enable_mechanism_memory=False,
            proof_previous_session=previous,
            proof_reuse_rejections=reuse_rejections,
        ).run()

    first = hunt()
    first_dir = project.root / "public" / first.session_id
    project.commit({})
    second = hunt(str(first_dir), requested)

    manifest = json.loads(
        (project.root / "public" / second.session_id / "manifest.json").read_text()
    )
    assert manifest["reuse"]["previous_session"] == first.session_id
    assert manifest["reuse"]["carried_forward"] == carried
    assert f"of which rejections: {carried}." in second.reuse_summary


@pytest.mark.parametrize(("flags", "carried"), [([], 0), (["--reuse-rejections"], 1)])
def test_command_line_flag_and_printed_summary(project, monkeypatch, flags, carried) -> None:
    # The command replaces the root log handlers, which would leak into other tests.
    monkeypatch.setattr("logging.basicConfig", lambda **options: None)
    config = SimpleNamespace(get_providers_config=dict, get_provider_section=dict)
    parser = argparse.ArgumentParser()
    add_parser(parser.add_subparsers())

    def hunt(*options: str) -> tuple[str, Path]:
        printed: list[str] = []
        console = SimpleNamespace(print=lambda line: printed.append(str(line)))
        cli = SimpleNamespace(config=config, console=console)
        arguments = ["sourcehunt", str(project.repo), "--local-path", str(project.repo)]
        # Nothing listens on this port, and without a call budget nothing calls it.
        arguments += ["--base-url", "http://127.0.0.1:9/v1", "--model", "none", "--api-key", "x"]
        arguments += ["--flow", "proof", "--proof-max-model-calls", "0"]
        arguments += ["--output-dir", str(project.root / "cli"), *options]
        with pytest.raises(SystemExit):
            handle(cli, parser.parse_args(arguments))
        (session,) = [line.split()[-1] for line in printed if "Session:" in line]
        return "\n".join(printed), project.root / "cli" / session

    output, first_dir = hunt()
    assert "carried forward" not in output
    output, _ = hunt("--previous-session", str(first_dir), *flags)
    assert f"session {first_dir.name}: {carried}, of which rejections: {carried}." in output

    # The command writes the manifest again at the end, and has to keep the reason.
    _change_during(monkeypatch, "compile_bundle", _edit, project)
    output, changed_dir = hunt()
    assert f"cannot be reused with --previous-session: {CHANGED_DURING_RUN}" in output
    manifest = json.loads((changed_dir / "manifest.json").read_text())
    assert CHANGED_DURING_RUN in manifest["not_reusable_because"]


def test_previous_session_needs_the_proof_flow(tmp_path) -> None:
    with pytest.raises(ValueError, match="only by the proof flow"):
        SourceHuntRunner(repo_url=str(tmp_path), proof_previous_session="session")
    with pytest.raises(ValueError, match="needs a previous session"):
        SourceHuntRunner(repo_url=str(tmp_path), flow="proof", proof_reuse_rejections=True)
