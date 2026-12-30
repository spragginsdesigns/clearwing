"""MCP authorization tests. No source scans or live provider calls."""

import hashlib
import io
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from clearwing.findings import Finding
from clearwing.mcp import MCPServer, sourcehunt_access, sourcehunt_worker
from clearwing.sandbox.registry import ContainerRegistry
from clearwing.ui.cli import CLI

RUN = "hunt_source_code"
LIST = "list_sourcehunt_findings"


def call(server, name, args):
    return server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": args},
        }
    )


def names(server):
    response = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    return {t["name"] for t in response["result"]["tools"]}


@pytest.fixture
def approval(tmp_path, monkeypatch):
    monkeypatch.delenv("CLEARWING_MCP_DENIED_TOOLS", raising=False)
    monkeypatch.setenv("CLEARWING_MCP_ALLOW_SOURCEHUNT", "1")
    root = tmp_path.resolve() / "repo"
    root.mkdir()
    (root / "allowed.txt").write_bytes(b"approved")
    (root / "other.txt").write_bytes(b"private")
    directory = tmp_path.resolve() / "approval"
    directory.mkdir(mode=0o700)
    manifest = {
        "repository": str(root),
        "files": {"allowed.txt": hashlib.sha256(b"approved").hexdigest()},
        "provider": "openai",
        "model": "gpt-5.4-mini",
        "budget_cents": 25,
    }
    for filename, content in [("grant.json", json.dumps(manifest)), ("credential", "test-only")]:
        path = directory / filename
        path.write_text(content, encoding="utf-8")
        path.chmod(0o600)
    return directory


@pytest.mark.parametrize("override", [None, "", "validate_target"])
def test_no_implicit_access(monkeypatch, override):
    if override is None:
        monkeypatch.delenv("CLEARWING_MCP_DENIED_TOOLS", raising=False)
    else:
        monkeypatch.setenv("CLEARWING_MCP_DENIED_TOOLS", override)
    server = MCPServer()
    assert not names(server).intersection({RUN, LIST})
    for name in (RUN, LIST):
        assert call(server, name, {})["error"]["code"] == -32602


@pytest.mark.parametrize("value", ["", "true", "0"])
def test_grant_alone_is_insufficient(approval, monkeypatch, value):
    monkeypatch.setenv("CLEARWING_MCP_ALLOW_SOURCEHUNT", value)
    assert not names(MCPServer(sourcehunt_grant=approval)).intersection({RUN, LIST})


def test_cli_opt_in_still_respects_denylist(monkeypatch, approval):
    monkeypatch.setenv("CLEARWING_MCP_DENIED_TOOLS", RUN)
    with patch.object(MCPServer, "run", autospec=True) as run:
        CLI().run(["mcp", "--sourcehunt-grant", str(approval)])
    server = run.call_args.args[0]
    assert LIST in names(server) and RUN not in names(server)
    assert call(server, RUN, {})["error"]["code"] == -32602


@pytest.mark.parametrize(
    "bad",
    [{"budget_cents": n} for n in (0, -1, True, None, 1.5, "1", float("nan"), float("inf"))]
    + [
        {"repository": "."},
        {"repository": "https://example.invalid"},
        {"provider": "other"},
        {"model": "unpriced"},
        {"model": "gpt-5.4"},
        {"model": "claude-sonnet-4-6"},
        {"output_dir": "/tmp/out"},
        {"files": {}},
        {"depth": "deep"},
        {"files": {"allowed.txt": "changed"}},
    ],
)
def test_invalid_approval_fails_closed(approval, bad):
    path = approval / "grant.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), **bad}))
    with pytest.raises(ValueError, match="Invalid or spent"):
        MCPServer(sourcehunt_grant=approval)


@pytest.mark.parametrize(
    "path",
    [
        "../outside",
        "/absolute",
        "sub/../allowed.txt",
        "a\\b",
        ".git/config",
        "C:/windows",
        "linked",
        "hard",
        "alias/allowed.txt",
    ],
)
def test_scope_cannot_escape(approval, path):
    root = approval.parent / "repo"
    outside = approval.parent / "outside"
    outside.write_bytes(b"approved")
    if path == "linked":
        (root / path).symlink_to(outside)
    elif path == "hard":
        (root / path).hardlink_to(outside)
    elif path.startswith("alias/"):
        (root / "alias").symlink_to(root, target_is_directory=True)
    manifest = approval / "grant.json"
    data = json.loads(manifest.read_text())
    data["files"] = {path: hashlib.sha256(b"approved").hexdigest()}
    manifest.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="Invalid or spent"):
        MCPServer(sourcehunt_grant=approval)


@pytest.mark.parametrize(
    "arg",
    [
        {"repo_url_or_path": "elsewhere"},
        {"budget_usd": 0},
        {"target_files": ["other.txt"]},
        {"session_id": "foreign"},
        {"output_dir": "elsewhere"},
        {"model": "other"},
        {"depth": "deep"},
        None,
        [],
    ],
)
def test_client_cannot_change_approval(approval, arg):
    server = MCPServer(sourcehunt_grant=approval)
    for name in (RUN, LIST):
        assert call(server, name, arg)["error"]["code"] == -32602
    assert not (approval / "spent").exists()


def test_isolated_snapshot_and_results(monkeypatch, approval):
    monkeypatch.setenv("CLEARWING_API_KEY", "ambient")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "ambient")
    monkeypatch.setenv("CLEARWING_HOME", str(approval.parent / "config"))
    server = MCPServer(sourcehunt_grant=approval)
    other = MCPServer(sourcehunt_grant=approval)
    assert {RUN, LIST} <= names(server)
    (approval.parent / "repo" / "allowed.txt").write_bytes(b"changed")
    checked = []

    def worker(argv, *, env, cwd, stdin, **kwargs):
        checked.append(cwd)
        assert argv[1:3] == ["-I", "-m"]
        assert argv[-4:] == ["openai", "gpt-5.4-mini", "25", "quick"]
        assert "test-only" not in repr((argv, env))
        assert stdin.read() == b"test-only"
        assert (
            not {"CLEARWING_API_KEY", "ANTHROPIC_API_KEY", "CLEARWING_HOME", "PYTHONPATH"}
            & env.keys()
        )
        assert Path(cwd) == Path(env["HOME"]) == Path(env["USERPROFILE"])
        assert list((Path(cwd) / "source").iterdir()) == [Path(cwd) / "source" / "allowed.txt"]
        assert (Path(cwd) / "source" / "allowed.txt").read_bytes() == b"approved"
        return SimpleNamespace(stdout=b'{"findings": [{"description": "sample"}], "problems": []}')

    with patch.object(sourcehunt_access.subprocess, "run", worker):
        assert not call(server, RUN, {})["result"]["isError"]
    assert len(checked) == 1 and not Path(checked[0]).exists()
    assert "sample" in str(call(server, LIST, {}))
    assert "sample" not in str(call(other, LIST, {}))


def test_single_reservation_across_servers_and_restarts(approval, monkeypatch):
    servers = [MCPServer(sourcehunt_grant=approval) for _ in range(2)]
    dispatch = MagicMock(return_value=([], []))
    monkeypatch.setattr(sourcehunt_access, "_dispatch", dispatch)
    with ThreadPoolExecutor(max_workers=2) as pool:
        replies = list(pool.map(lambda s: call(s, RUN, {}), servers))
    assert sorted(r["result"]["isError"] for r in replies) == [False, True]
    dispatch.assert_called_once()
    with pytest.raises(ValueError, match="spent"):
        MCPServer(sourcehunt_grant=approval)


def test_failure_does_not_refund_or_disclose(approval, monkeypatch):
    server = MCPServer(sourcehunt_grant=approval)
    dispatch = MagicMock(side_effect=RuntimeError("sensitive text"))
    monkeypatch.setattr(sourcehunt_access, "_dispatch", dispatch)
    for _ in range(2):
        response = call(server, RUN, {})
        assert response["result"]["isError"]
        assert "sensitive text" not in str(response)
    dispatch.assert_called_once()


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode checks")
def test_credential_must_be_private(approval):
    (approval / "credential").chmod(0o644)
    with pytest.raises(ValueError, match="Invalid"):
        MCPServer(sourcehunt_grant=approval)


@pytest.mark.parametrize(
    ("provider", "model"), [("openai", "gpt-5.4-mini"), ("anthropic", "claude-sonnet-4-6")]
)
def test_worker_passes_only_approved_budget_and_credential(
    monkeypatch, tmp_path, capsys, provider, model
):
    from clearwing.providers import runtime

    monkeypatch.setattr(runtime, "_routing", None)
    monkeypatch.setenv("CLEARWING_API_KEY", "ambient")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["worker", provider, model, "25", "standard"])
    finding = Finding(file="bug.c", severity="high", description="overflow")

    def hunt(args):
        sourcehunt_worker._RECENT_SESSIONS["s"] = {"findings": [finding], "problems": ["ranker"]}
        return "Source hunt complete"

    monkeypatch.setattr(sys, "stdin", io.StringIO("dedicated"))
    monkeypatch.setattr(sourcehunt_worker, "_RECENT_SESSIONS", {})
    with patch.object(sourcehunt_worker.hunt_source_code, "invoke", side_effect=hunt) as run:
        sourcehunt_worker.main()
        endpoint = sourcehunt_worker.resolve_llm_endpoint(config_provider={})
        assert endpoint.api_key == "dedicated"
        assert endpoint.model == model
        assert run.call_args.args[0] == {
            "repo_url_or_path": str(tmp_path / "source"),
            "output_dir": str(tmp_path / "reports"),
            "depth": "standard",
            "budget_usd": 0.25,
        }
    reply = json.loads(capsys.readouterr().out)
    assert reply["problems"] == ["ranker"]
    assert reply["findings"][0]["description"] == "overflow"


def test_worker_fails_when_the_hunt_never_ran(monkeypatch, tmp_path):
    from clearwing.providers import runtime

    monkeypatch.setattr(runtime, "_routing", None)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["worker", "openai", "gpt-5.4-mini", "25", "quick"])
    monkeypatch.setattr(sys, "stdin", io.StringIO("dedicated"))
    monkeypatch.setattr(sourcehunt_worker, "_RECENT_SESSIONS", {})
    with (
        patch.object(sourcehunt_worker.hunt_source_code, "invoke", return_value="failed"),
        patch.object(sourcehunt_worker.threading, "Timer") as timer,
        pytest.raises(RuntimeError),
    ):
        sourcehunt_worker.main()
    # A timer left running would end this process later.
    timer.return_value.cancel.assert_called_once()


def test_worker_removes_its_containers_at_the_time_limit(monkeypatch):
    registry = ContainerRegistry()
    monkeypatch.setattr(ContainerRegistry, "_instance", registry)

    class Container:
        def __init__(self, replacement=None):
            self.replacement = replacement
            registry.register(self)

        def stop(self):
            registry.unregister(self)
            if self.replacement:
                registry.register(self.replacement)

    second = Container()
    registry.unregister(second)
    first = Container(replacement=second)
    exits = []
    monkeypatch.setattr(sourcehunt_worker.os, "_exit", exits.append)

    sourcehunt_worker._stop()

    assert first.replacement is second
    assert registry.active_count == 0
    assert exits == [1]


def test_incomplete_hunt_is_an_error_but_keeps_findings(approval, monkeypatch):
    server = MCPServer(sourcehunt_grant=approval)
    dispatch = MagicMock(return_value=([{"description": "partial"}], ["ranker"]))
    monkeypatch.setattr(sourcehunt_access, "_dispatch", dispatch)
    reply = call(server, RUN, {})["result"]
    assert reply["isError"]
    assert "incomplete (ranker)" in str(reply) and "Findings so far: 1" in str(reply)
    assert "partial" in str(call(server, LIST, {}))


@pytest.mark.parametrize(
    ("depth", "text"), [("quick", "No model looked for bugs"), ("standard", "review complete")]
)
def test_reply_says_what_the_approved_depth_did(approval, monkeypatch, depth, text):
    path = approval / "grant.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), "depth": depth}))
    server = MCPServer(sourcehunt_grant=approval)
    dispatch = MagicMock(return_value=([], []))
    monkeypatch.setattr(sourcehunt_access, "_dispatch", dispatch)
    assert text in str(call(server, RUN, {}))
    assert dispatch.call_args.args[0].depth == depth


@pytest.mark.parametrize("change", ["remove", "empty", "symlink"])
def test_dedicated_key_required_even_with_ambient_credentials(approval, monkeypatch, change):
    monkeypatch.setenv("OPENAI_API_KEY", "ambient")
    credential = approval / "credential"
    if change == "empty":
        credential.write_bytes(b"")
    else:
        credential.unlink()
        if change == "symlink":
            credential.symlink_to(approval / "grant.json")
    with pytest.raises(ValueError, match="Invalid"):
        MCPServer(sourcehunt_grant=approval)


@pytest.mark.parametrize("change", ["link", "replace", "directory"])
def test_credential_replacement_fails_before_launch(approval, change):
    server = MCPServer(sourcehunt_grant=approval)
    credential = approval / "credential"
    if change == "directory":
        approval.rename(approval.parent / "old")
        approval.mkdir(mode=0o700)
        credential.write_bytes(b"new")
        credential.chmod(0o600)
    elif change == "replace":
        credential.rename(approval / "old")
        credential.write_bytes(b"new")
        credential.chmod(0o600)
    else:
        credential.unlink()
        credential.symlink_to(approval / "grant.json")
    with patch.object(sourcehunt_access.subprocess, "run") as launch:
        assert call(server, RUN, {})["result"]["isError"]
        launch.assert_not_called()
