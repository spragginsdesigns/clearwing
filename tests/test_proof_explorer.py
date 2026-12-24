"""Proof explorer: session loading, the read-only API, the CLI and HTML safety."""

import argparse
import base64
import hashlib
import importlib
import json
import re
import shutil
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from clearwing.sourcehunt.proof import Candidate, Certificate, Obligation, ProofStore
from clearwing.sourcehunt.proof.graph import revise
from clearwing.ui import proof_explorer
from clearwing.ui.commands import visualize
from clearwing.ui.html_embed import json_for_script

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "proof_explorer"
SESSION_DIR = FIXTURE_DIR / "session"
TEMPLATE = Path(proof_explorer.__file__).parent / "web" / "static" / "proof_explorer.html"

# Generated per run, so there is no key in the repository to mistake for a real one.
API_KEY = uuid.uuid4().hex
AUTH = {"X-API-Key": API_KEY}

HOSTILE = "</script><script>alert(1)</script><!-- <img src=x onerror=alert(2)> \u2028\u2029 &amp;"
DATA_BLOCK = re.compile(r'<script type="application/json" id="proof-data">(.*?)</script>', re.S)


def _tree_digest(root: Path) -> str:
    """One hash over every file path and file body under ``root``."""
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        digest.update(path.relative_to(root).as_posix().encode())
        if path.is_file():
            digest.update(path.read_bytes())
    return digest.hexdigest()


def _copy_session(destination: Path) -> Path:
    shutil.copytree(SESSION_DIR, destination)
    return destination


def _candidate(document: dict, function: str) -> dict:
    return next(item for item in document["candidates"] if function in item["title"])


@pytest.fixture(scope="module")
def document() -> dict:
    return proof_explorer.build_graph(SESSION_DIR)


@pytest.fixture(scope="module")
def sessions_root(tmp_path_factory) -> Path:
    """A sessions directory with one session, one stray folder, and a session beside it."""
    base = tmp_path_factory.mktemp("proof")
    root = base / "sessions"
    _copy_session(root / "proof-demo")
    (root / "not-a-session").mkdir()
    _copy_session(base / "outside")
    return root


class TestFixtureSession:
    def test_committed_session_is_valid_for_the_real_models(self):
        store = proof_explorer.ReadOnlyProofStore(SESSION_DIR)

        assert len(store.latest(Candidate)) == 3
        assert sorted(item.kind.value for item in store.latest(Certificate).values()) == [
            "finding",
            "incomplete",
            "rejection",
        ]

    def test_builder_reproduces_the_committed_session(self, tmp_path, monkeypatch):
        # The store fsyncs every record; durability is not what this test is about,
        # and several hundred fsyncs take most of a minute on some filesystems.
        monkeypatch.setattr("os.fsync", lambda descriptor: None)
        monkeypatch.syspath_prepend(str(FIXTURE_DIR))
        builder = importlib.import_module("build_session")

        rebuilt = ProofStore(builder.build_session(tmp_path / "session"))

        def outcome(store: ProofStore) -> list[tuple[str, str]]:
            return sorted(
                (item.predicate, item.status.value) for item in store.latest(Obligation).values()
            )

        assert outcome(rebuilt) == outcome(proof_explorer.ReadOnlyProofStore(SESSION_DIR)), (
            "The proof engine now reaches other conclusions on the demo. If that is "
            "intended, run tests/fixtures/proof_explorer/build_session.py again."
        )

    def test_session_holds_no_machine_specific_paths(self):
        for path in SESSION_DIR.rglob("*"):
            if path.is_file():
                text = path.read_text(encoding="utf-8")
                assert "/home/" not in text and "/mnt/" not in text and "\\Users\\" not in text


class TestGraphDocument:
    def test_loading_does_not_modify_the_session(self, tmp_path):
        session = _copy_session(tmp_path / "session")
        before = _tree_digest(session)

        proof_explorer.build_graph(session)

        assert _tree_digest(session) == before

    def test_every_edge_points_from_a_shallower_to_a_deeper_obligation(self, document):
        for candidate in document["candidates"]:
            depth = {node["id"]: node["depth"] for node in candidate["nodes"]}
            assert candidate["edges"]
            for edge in candidate["edges"]:
                assert depth[edge["from"]] < depth[edge["to"]]

    def test_origin_separates_rules_local_and_frontier_models(self, document):
        origins = {
            node["predicate"]: node["origin"]
            for node in _candidate(document, "state_table")["nodes"]
        }

        assert origins["reserved_sentinel_established"] == "deterministic"
        assert origins["no_effective_upper_bound_guard"] == "local_model"
        assert origins["consumer_cannot_distinguish_live_id_from_sentinel"] == "frontier_model"

    def test_escalated_obligation_lists_each_attempt_in_order(self, document):
        node = next(
            node
            for node in _candidate(document, "state_table")["nodes"]
            if node["predicate"] == "consumer_cannot_distinguish_live_id_from_sentinel"
        )

        assert [attempt["origin"] for attempt in node["attempts"]] == [
            "deterministic",
            "local_model",
            "frontier_model",
        ]
        assert node["status_history"][-1] == "proven"

    def test_guarded_twin_is_rejected_by_a_deterministic_rule(self, document):
        candidate = _candidate(document, "checked_table")
        guard = next(
            node
            for node in candidate["nodes"]
            if node["predicate"] == "no_effective_upper_bound_guard"
        )

        assert candidate["certificate"]["kind"] == "rejection"
        assert (guard["status"], guard["origin"]) == ("disproven", "deterministic")

    def test_falsifier_counterclaim_points_at_the_obligation_it_contradicts(self, document):
        candidate = _candidate(document, "copy_block")
        counterclaims = [
            document["claims"][claim_id]
            for attempt in candidate["falsification"]
            for claim_id in attempt["counterclaim_ids"]
        ]
        nodes = {node["id"]: node for node in candidate["nodes"]}

        assert len(counterclaims) == 1
        contradicted = nodes[counterclaims[0]["obligation_id"]]
        assert contradicted["predicate"] == "object_bounds_established"
        assert (contradicted["status"], contradicted["origin"]) == ("disproven", "falsifier_model")
        assert "stale" in {node["status"] for node in candidate["nodes"]}
        assert candidate["certificate"]["kind"] == "incomplete"

    def test_context_packets_carry_their_completeness_manifest(self, document):
        node = next(
            node for node in _candidate(document, "state_table")["nodes"] if node["packet_ids"]
        )
        packet = document["packets"][node["packet_ids"][0]]

        assert packet["token_count"] > 0
        assert packet["has_unknowns"] is True
        assert {item["status"] for item in packet["completeness"].values()} >= {"partial"}

    def test_references_are_normalised_to_ids_present_in_the_document(self, document):
        for candidate in document["candidates"]:
            for node in candidate["nodes"]:
                assert set(node["claim_ids"]) <= set(document["claims"])
                assert set(node["packet_ids"]) <= set(document["packets"])
        for claim in document["claims"].values():
            assert set(claim["evidence_ids"]) <= set(document["evidence"])

    def test_artifact_hash_is_verified_and_tampering_is_reported(self, document, tmp_path):
        assert [artifact["verified"] for artifact in document["artifacts"]] == [True]

        session = _copy_session(tmp_path / "session")
        digest = document["artifacts"][0]["digest"]
        (session / "artifacts" / "sha256" / digest[:2] / digest).write_bytes(b"tampered")

        tampered = proof_explorer.build_graph(session)

        assert [artifact["verified"] for artifact in tampered["artifacts"]] == [False]


class TestSessionConfinement:
    @pytest.mark.parametrize(
        "session_id",
        ["..", ".", "../outside", "..\\outside", "outside/..", "/etc", "C:\\Windows", "", "a\x00b"],
    )
    def test_ids_that_are_not_a_plain_directory_name_are_refused(self, sessions_root, session_id):
        assert proof_explorer.resolve_session(sessions_root, "proof-demo").is_dir()

        with pytest.raises(proof_explorer.ProofSessionError):
            proof_explorer.resolve_session(sessions_root, session_id)

    def test_symlink_that_leaves_the_sessions_directory_is_refused(self, tmp_path):
        root = tmp_path / "sessions"
        root.mkdir()
        outside = _copy_session(tmp_path / "outside")
        (root / "escape").symlink_to(outside, target_is_directory=True)

        with pytest.raises(proof_explorer.ProofSessionError):
            proof_explorer.resolve_session(root, "escape")
        assert proof_explorer.list_sessions(root) == []

    def test_symlink_inside_a_session_is_refused(self, tmp_path):
        session = _copy_session(tmp_path / "session")
        secret = tmp_path / "secret.jsonl"
        secret.write_text("{}\n", encoding="utf-8")
        (session / "facts" / "facts.jsonl").unlink()
        (session / "facts" / "facts.jsonl").symlink_to(secret)

        with pytest.raises(proof_explorer.ProofSessionError, match="symbolic link"):
            proof_explorer.build_graph(session)

    def test_directory_without_a_proof_manifest_is_refused_and_left_untouched(self, tmp_path):
        plain = tmp_path / "plain"
        plain.mkdir()
        (plain / "manifest.json").write_text('{"engine": "agentic"}', encoding="utf-8")

        with pytest.raises(proof_explorer.ProofSessionError):
            proof_explorer.build_graph(plain)
        assert [path.name for path in plain.iterdir()] == ["manifest.json"]

    def test_session_with_a_symlinked_manifest_is_neither_listed_nor_opened(self, tmp_path):
        session = _copy_session(tmp_path / "sessions" / "demo")
        (session / "manifest.json").rename(tmp_path / "manifest.json")
        (session / "manifest.json").symlink_to(tmp_path / "manifest.json")

        assert proof_explorer.list_sessions(tmp_path / "sessions") == []
        with pytest.raises(proof_explorer.ProofSessionError):
            proof_explorer.build_graph(session)

    def test_corrupt_records_surface_as_a_session_error(self, tmp_path):
        session = _copy_session(tmp_path / "session")
        path = session / "obligations" / "obligations.jsonl"
        path.write_text('{"not": "an obligation"}\n' + path.read_text(encoding="utf-8"), "utf-8")

        with pytest.raises(proof_explorer.ProofSessionError):
            proof_explorer.build_graph(session)


class TestPartialAndUnusualSessions:
    """The manifest is written first, so a session can be opened while it runs."""

    def test_session_with_only_a_manifest_is_empty_and_stays_that_way(self, tmp_path):
        session = tmp_path / "session"
        session.mkdir()
        shutil.copy(SESSION_DIR / "manifest.json", session)

        document = proof_explorer.build_graph(session)

        assert document["candidates"] == [] and document["artifacts"] == []
        assert [path.name for path in session.iterdir()] == ["manifest.json"]

    def test_truncated_last_lines_are_ignored(self, tmp_path):
        session = _copy_session(tmp_path / "session")
        for name in ("obligations/obligations.jsonl", "artifacts/index.jsonl"):
            with (session / name).open("a", encoding="utf-8") as stream:
                stream.write('{"cut off": "mid-rec')

        assert proof_explorer.build_graph(session) == proof_explorer.build_graph(SESSION_DIR)

    @pytest.mark.parametrize("line", ["[]", "null", "{broken"])
    def test_damaged_artifact_index_is_a_session_error(self, tmp_path, line):
        session = _copy_session(tmp_path / "session")
        index = session / "artifacts" / "index.jsonl"
        index.write_text(line + "\n" + index.read_text(encoding="utf-8"), encoding="utf-8")

        with pytest.raises(proof_explorer.ProofSessionError):
            proof_explorer.build_graph(session)

    def _revise_obligation(self, session: Path, dependencies) -> Obligation:
        store = ProofStore(session)
        obligation = next(item for item in store.latest(Obligation).values() if item.dependencies)
        store.append(revise(obligation, dependencies=dependencies(obligation)))
        return obligation

    def test_dependency_that_was_never_written_is_reported_on_the_node(self, tmp_path):
        session = _copy_session(tmp_path / "session")
        revised = self._revise_obligation(session, lambda item: ["obligation-not-written"])

        document = proof_explorer.build_graph(session)

        nodes = {node["id"]: node for item in document["candidates"] for node in item["nodes"]}
        assert nodes[revised.logical_id]["missing_dependency_ids"] == ["obligation-not-written"]
        assert nodes[revised.logical_id]["depth"] == 0

    def test_dependency_cycle_is_refused(self, tmp_path):
        session = _copy_session(tmp_path / "session")
        self._revise_obligation(session, lambda item: [item.logical_id])

        with pytest.raises(proof_explorer.ProofSessionError, match="could not be read"):
            proof_explorer.build_graph(session)

    def test_newest_certificate_is_the_verdict(self, tmp_path):
        session = _copy_session(tmp_path / "session")
        store = ProofStore(session)
        finding = next(
            item for item in store.latest(Certificate).values() if item.kind.value == "finding"
        )
        reissued = finding.model_dump(mode="python") | {
            "id": "",
            "logical_id": "",
            "kind": "incomplete",
            "decision": "reopened",
            "created_at": "9999-01-01T00:00:00+00:00",
        }
        store.append(Certificate.model_validate(reissued))

        candidate = _candidate(proof_explorer.build_graph(session), "state_table")

        assert candidate["certificate"]["decision"] == "reopened"


class TestComparableCandidates:
    def test_guarded_twin_differs_in_one_settled_obligation(self, document):
        """The page lines candidates up by (proof_plan_id, predicate)."""

        def statuses(function: str) -> dict:
            return {
                (node["proof_plan_id"], node["predicate"]): node["status"]
                for node in _candidate(document, function)["nodes"]
            }

        vulnerable, guarded = statuses("state_table"), statuses("checked_table")
        opposite = [
            predicate
            for (plan, predicate), status in vulnerable.items()
            if {status, guarded.get((plan, predicate))} == {"proven", "disproven"}
        ]

        assert opposite == ["no_effective_upper_bound_guard"]


class TestApi:
    @pytest.fixture
    def client(self, monkeypatch, sessions_root):
        pytest.importorskip("fastapi")
        from fastapi.testclient import TestClient

        from clearwing.ui.web.app import create_app

        monkeypatch.setenv("CLEARWING_WEB_API_KEY", API_KEY)
        monkeypatch.setenv(proof_explorer.SESSIONS_DIR_ENV, str(sessions_root))
        return TestClient(create_app())

    @pytest.mark.parametrize(
        "path",
        [
            "/api/proof/sessions",
            "/api/proof/sessions/proof-demo/graph",
            "/api/proof/sessions/proof-demo/page",
        ],
    )
    def test_requires_the_api_key(self, client, path):
        assert client.get(path).status_code == 401
        assert client.get(path, headers={"X-API-Key": "wrong"}).status_code == 401

    def test_lists_only_proof_sessions(self, client):
        response = client.get("/api/proof/sessions", headers=AUTH)

        assert response.status_code == 200
        assert [item["session_id"] for item in response.json()] == ["proof-demo"]
        assert response.json()[0]["certificate_counts"] == {
            "finding": 1,
            "incomplete": 1,
            "rejection": 1,
        }

    def test_returns_the_graph_document(self, client, document):
        response = client.get("/api/proof/sessions/proof-demo/graph", headers=AUTH)

        assert response.status_code == 200
        assert response.json() == document

    def test_page_is_the_same_page_the_cli_writes(self, client, document):
        response = client.get("/api/proof/sessions/proof-demo/page", headers=AUTH)

        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/html")
        assert response.text == proof_explorer.render_html(document)

    def test_web_ui_shows_the_page_in_a_frame_with_its_own_origin(self, client):
        page = client.get("/").text

        frame = re.search(r'<iframe id="proof-frame"[^>]*>', page).group(0)
        assert 'sandbox="allow-scripts"' in frame
        assert "allow-same-origin" not in page

    @pytest.mark.parametrize("view", ["graph", "page"])
    @pytest.mark.parametrize(
        "session_id", ["missing", "not-a-session", "..", "%2e%2e", "..%2Foutside", "..%5Coutside"]
    )
    def test_unknown_or_escaping_ids_are_not_found(self, client, session_id, view):
        response = client.get(f"/api/proof/sessions/{session_id}/{view}", headers=AUTH)

        assert response.status_code == 404
        assert "outside" not in response.text

    def test_routes_are_read_only(self, client):
        for method in (client.post, client.put, client.delete):
            assert method("/api/proof/sessions/proof-demo/graph", headers=AUTH).status_code == 405


class TestCli:
    @staticmethod
    def _run(argv: list[str]) -> MagicMock:
        parser = argparse.ArgumentParser()
        visualize.add_parser(parser.add_subparsers())
        cli = SimpleNamespace(console=MagicMock())
        visualize.handle(cli, parser.parse_args(["visualize", *argv, "--no-open"]))
        return cli.console

    def test_writes_one_self_contained_page(self, tmp_path, document):
        output = tmp_path / "nested" / "explorer.html"

        self._run(["--proof", str(SESSION_DIR), "-o", str(output)])

        html = output.read_text(encoding="utf-8")
        assert json.loads(DATA_BLOCK.search(html).group(1)) == document
        assert not re.search(r"(?:src|href)\s*=", html)
        assert "https:" not in html

    @pytest.mark.parametrize("target", ["", "missing", "../.."])
    def test_exits_non_zero_when_the_directory_is_not_a_proof_session(self, tmp_path, target):
        output = tmp_path / "explorer.html"

        with pytest.raises(SystemExit) as exit_info:
            self._run(["--proof", str(tmp_path / target), "-o", str(output)])

        assert exit_info.value.code == 1
        assert not output.exists()

    def test_exits_non_zero_without_a_path_or_a_session(self):
        with pytest.raises(SystemExit) as exit_info:
            self._run([])

        assert exit_info.value.code == 2


class TestHostileSessionContent:
    @pytest.fixture
    def hostile_html(self, tmp_path) -> tuple[dict, str]:
        session = _copy_session(tmp_path / "session")
        store = ProofStore(session)
        candidate = next(iter(store.latest(Candidate).values()))
        store.append(revise(candidate, title=HOSTILE, source_symbols=[HOSTILE]))
        document = proof_explorer.build_graph(session)
        return document, proof_explorer.render_html(document)

    def test_hostile_text_reaches_the_document_unchanged(self, hostile_html):
        document, _ = hostile_html

        assert HOSTILE in [candidate["title"] for candidate in document["candidates"]]

    def test_hostile_text_cannot_close_the_data_element_or_open_a_comment(self, hostile_html):
        _, html = hostile_html

        assert html.count("<script") == html.count("</script>") == 2
        assert "<!--" not in html
        assert "alert(1)" in html and "<script>alert(1)" not in html
        assert "<img" not in html
        assert "\u2028" not in html and "\u2029" not in html

    def test_embedded_json_parses_back_to_the_exact_document(self, hostile_html):
        document, html = hostile_html

        assert json.loads(DATA_BLOCK.search(html).group(1)) == document

    @pytest.mark.parametrize("text", ["</script>", "</SCRIPT >", "<!--", "]]>", "&lt;", "\u2028"])
    def test_json_for_script_emits_no_markup_characters(self, text):
        encoded = json_for_script({"value": text})

        assert not set("<>&\u2028\u2029") & set(encoded)
        assert json.loads(encoded) == {"value": text}

    def test_placeholder_text_inside_session_data_is_not_substituted(self):
        html = proof_explorer.render_html(
            {"candidates": [], "note": "__SCRIPT_HASH__ __PROOF_DATA__"}
        )

        assert json.loads(DATA_BLOCK.search(html).group(1))["note"] == (
            "__SCRIPT_HASH__ __PROOF_DATA__"
        )


class TestTemplate:
    def test_page_never_builds_markup_from_strings(self):
        script = TEMPLATE.read_text(encoding="utf-8").split("<script>", 1)[1]

        for sink in (
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "Function(",
            'setAttribute("on',
            "DOMParser",
            "srcdoc",
        ):
            assert sink not in script

    def test_page_makes_no_network_requests(self):
        template = TEMPLATE.read_text(encoding="utf-8")

        for api in ("fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon", "import(", "@import"):
            assert api not in template
        assert re.findall(r"https?://[^\"'\s]+", template) == ["http://www.w3.org/2000/svg"]
        assert not re.search(r"<(?:link|img|iframe|object|embed|script\s+src)", template)

    def test_content_security_policy_pins_the_shipped_script_and_style(self):
        html = proof_explorer.render_html({"candidates": []})
        policy = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', html).group(1)

        def pinned(tag: str) -> str:
            body = re.search(rf"<{tag}>(.*?)</{tag}>", html, re.S).group(1)
            return "sha256-" + base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()

        assert "default-src 'none'" in policy
        assert f"script-src '{pinned('script')}'" in policy
        assert f"style-src '{pinned('style')}'" in policy
        assert "unsafe-inline" not in policy and "unsafe-eval" not in policy
