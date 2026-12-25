"""Tests for self-security requirements (spec 013)."""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from clearwing.sandbox.container import SandboxConfig
from clearwing.sandbox.seccomp_profiles import (
    HUNTER_SECCOMP,
    get_seccomp_profile,
    write_seccomp_profile,
)
from clearwing.sourcehunt.audit import SecurityAuditLog
from clearwing.sourcehunt.behavior_monitor import (
    FILE_WRITE_THRESHOLD,
    BehaviorMonitor,
)


@pytest.fixture
def missing_runsc(monkeypatch):
    """A local Docker daemon that only has runc."""
    for name in ("SANDBOX_ENDPOINT", "SANDBOX_BACKEND", "DOCKER_HOST"):
        monkeypatch.delenv(f"CLEARWING_{name}", raising=False)
    client = MagicMock(**{"info.return_value": {"Runtimes": {"runc": {}}}})
    monkeypatch.setattr("docker.from_env", lambda: client)


# --- SandboxConfig hardening tests -------------------------------------------


class TestSandboxConfigHardening:
    def test_pids_limit_default(self):
        cfg = SandboxConfig(image="test")
        assert cfg.pids_limit == 512

    def test_cap_drop_default(self):
        cfg = SandboxConfig(image="test")
        assert cfg.cap_drop == ["ALL"]

    def test_cap_add_default(self):
        cfg = SandboxConfig(image="test")
        assert cfg.cap_add == ["SYS_PTRACE"]

    def test_gvisor_runtime_config(self):
        cfg = SandboxConfig(image="test", runtime="runsc")
        assert cfg.runtime == "runsc"

    def test_read_only_rootfs(self):
        cfg = SandboxConfig(image="test", read_only_rootfs=True)
        assert cfg.read_only_rootfs is True

    def test_security_opt_empty_by_default(self):
        cfg = SandboxConfig(image="test")
        assert cfg.security_opt == []


# --- Seccomp profile tests ---------------------------------------------------


class TestSeccompProfiles:
    @staticmethod
    def _allowed(mode: str) -> set[str]:
        """Every syscall the profile allows, with or without argument filters."""
        return {
            name
            for rule in get_seccomp_profile(mode)["syscalls"]
            if rule["action"] == "SCMP_ACT_ALLOW"
            for name in rule["names"]
        }

    @pytest.mark.parametrize("mode", ["hunter", "exploit"])
    @pytest.mark.parametrize(
        "syscall",
        [
            "io_uring_setup",
            "io_uring_enter",
            "io_uring_register",
            "bpf",
            "userfaultfd",
            "perf_event_open",
            "add_key",
            "keyctl",
            "request_key",
            "mount",
            "fsopen",
            "fsconfig",
            "fsmount",
            "move_mount",
            "open_tree",
            "mount_setattr",
            "pivot_root",
            "kexec_load",
            "init_module",
            "clone3",
            "socketcall",
        ],
    )
    def test_kernel_attack_surface_is_denied(self, mode, syscall):
        assert get_seccomp_profile(mode)["defaultAction"] == "SCMP_ACT_ERRNO"
        assert syscall not in self._allowed(mode)

    @pytest.mark.parametrize("mode", ["hunter", "exploit"])
    def test_debuggers_and_sanitizers_keep_what_they_need(self, mode):
        needed = {"ptrace", "personality", "process_vm_readv", "seccomp", "execve", "mmap"}
        assert needed <= self._allowed(mode)

    @pytest.mark.parametrize("mode", ["hunter", "exploit"])
    def test_clone3_looks_unimplemented_so_glibc_falls_back_to_clone(self, mode):
        rules = [r for r in get_seccomp_profile(mode)["syscalls"] if r["names"] == ["clone3"]]
        assert rules == [{"names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": 38}]

    @pytest.mark.parametrize("mode", ["hunter", "exploit"])
    def test_socket_family_limit_covers_socketcall_and_socketpair(self, mode):
        # The proof that this blocks AF_ALG is the live probe in
        # test_sandbox_integration.py; this only guards the rules it needs.
        profile = get_seccomp_profile(mode)
        (socketcall,) = [r for r in profile["syscalls"] if "socketcall" in r["names"]]
        assert socketcall["action"] == "SCMP_ACT_ERRNO"
        assert socketcall["errnoRet"] != profile["defaultErrnoRet"]  # else runc skips it

        (socketpair,) = [r for r in profile["syscalls"] if "socketpair" in r["names"]]
        assert socketpair["args"] == [{"index": 0, "value": 1, "op": "SCMP_CMP_EQ"}]

    def test_only_exploit_profile_allows_new_namespaces(self):
        assert not {"unshare", "setns"} & self._allowed("hunter")
        assert {"unshare", "setns"} <= self._allowed("exploit")

        clone_new_user = 0x10000000
        (clone,) = [r for r in get_seccomp_profile("hunter")["syscalls"] if "clone" in r["names"]]
        assert clone["args"][0]["op"] == "SCMP_CMP_MASKED_EQ"
        assert clone["args"][0]["value"] & clone_new_user

    def test_write_seccomp_profile(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "seccomp.json"
            result = write_seccomp_profile("hunter", path)
            assert json.loads(path.read_text()) == HUNTER_SECCOMP
            assert result == str(path)

    def test_default_returns_hunter(self):
        assert get_seccomp_profile() == HUNTER_SECCOMP
        assert get_seccomp_profile("unknown_mode") == HUNTER_SECCOMP


# --- ArtifactStore tests -----------------------------------------------------


class TestArtifactStore:
    def test_store_and_retrieve_exploit(self):
        from clearwing.sourcehunt.artifact_store import ArtifactStore

        with tempfile.TemporaryDirectory() as td:
            store = ArtifactStore(base_dir=Path(td))
            data = b"exploit payload here"
            path = store.store_exploit("finding-001", data, operator="test")
            assert path.exists()
            retrieved = store.retrieve(path, operator="test", approved_by="reviewer-1")
            assert retrieved == data

    def test_access_logged(self):
        from clearwing.sourcehunt.artifact_store import ArtifactStore

        with tempfile.TemporaryDirectory() as td:
            store = ArtifactStore(base_dir=Path(td))
            store.store_exploit("finding-002", b"data", operator="researcher")
            audit_path = Path(td) / "audit.log"
            assert audit_path.exists()
            lines = audit_path.read_text().strip().split("\n")
            assert len(lines) >= 1
            entry = json.loads(lines[0])
            assert entry["action"] == "store_exploits"
            assert entry["finding_id"] == "finding-002"
            assert entry["operator"] == "researcher"

    def test_store_poc(self):
        from clearwing.sourcehunt.artifact_store import ArtifactStore

        with tempfile.TemporaryDirectory() as td:
            store = ArtifactStore(base_dir=Path(td))
            path = store.store_poc("f1", b"poc data")
            assert "poc" in str(path)
            assert store.retrieve(path, approved_by="reviewer-1") == b"poc data"

    def test_store_transcript(self):
        from clearwing.sourcehunt.artifact_store import ArtifactStore

        with tempfile.TemporaryDirectory() as td:
            store = ArtifactStore(base_dir=Path(td))
            path = store.store_transcript("f1", b"transcript")
            assert "transcripts" in str(path)
            assert store.retrieve(path, approved_by="reviewer-1") == b"transcript"

    def test_retrieve_without_approval_raises(self):
        """Regression: `export_requires_approval=True` was silent config.
        retrieve() must refuse the call when no `approved_by` is given."""
        from clearwing.sourcehunt.artifact_store import (
            ArtifactExportDenied,
            ArtifactStore,
        )

        with tempfile.TemporaryDirectory() as td:
            store = ArtifactStore(base_dir=Path(td))
            path = store.store_exploit("f1", b"payload")
            with pytest.raises(ArtifactExportDenied):
                store.retrieve(path)  # no approved_by — must deny

    def test_retrieve_with_approval_disabled_skips_check(self):
        from clearwing.sourcehunt.artifact_store import (
            ArtifactPolicy,
            ArtifactStore,
        )

        with tempfile.TemporaryDirectory() as td:
            store = ArtifactStore(
                base_dir=Path(td),
                policy=ArtifactPolicy(export_requires_approval=False),
            )
            path = store.store_exploit("f1", b"payload")
            assert store.retrieve(path) == b"payload"  # no approver, ok

    def test_retrieve_rejects_path_outside_base_dir(self):
        """Regression: retrieve() used to read and decrypt any Path,
        even one pointing outside the artifact store."""
        from clearwing.sourcehunt.artifact_store import (
            ArtifactExportDenied,
            ArtifactPolicy,
            ArtifactStore,
        )

        with tempfile.TemporaryDirectory() as td:
            store = ArtifactStore(
                base_dir=Path(td) / "store",
                policy=ArtifactPolicy(export_requires_approval=False),
            )
            # Write a rogue file outside the store
            rogue = Path(td) / "rogue.enc"
            rogue.write_bytes(b"not a real artifact")
            with pytest.raises(ArtifactExportDenied):
                store.retrieve(rogue)

    def test_purge_skips_artifacts_tied_to_open_disclosure(self, monkeypatch):
        """Regression: `tied_to_disclosure=True` was silent config.
        purge_expired must skip artifacts whose finding is still in an
        active disclosure state."""
        from clearwing.sourcehunt.artifact_store import (
            ArtifactPolicy,
            ArtifactStore,
        )

        # Fake the DisclosureDB lookup so the test doesn't need the
        # real disclosure schema.
        monkeypatch.setattr(
            ArtifactStore,
            "_open_disclosure_finding_ids",
            lambda self: {"finding-protected"},
        )

        with tempfile.TemporaryDirectory() as td:
            store = ArtifactStore(
                base_dir=Path(td),
                policy=ArtifactPolicy(retention_days=0),  # everything expired
            )
            kept = store.store_exploit("finding-protected", b"p1")
            dropped = store.store_exploit("finding-closed", b"p2")

            removed = store.purge_expired()
            assert removed == 1
            assert kept.exists()
            assert not dropped.exists()

    def test_list_artifacts(self):
        from clearwing.sourcehunt.artifact_store import ArtifactStore

        with tempfile.TemporaryDirectory() as td:
            store = ArtifactStore(base_dir=Path(td))
            store.store_exploit("f1", b"exploit")
            store.store_poc("f1", b"poc")
            artifacts = store.list_artifacts("f1")
            assert len(artifacts) == 2
            categories = {a["category"] for a in artifacts}
            assert "exploits" in categories
            assert "poc" in categories

    def test_purge_expired(self):
        from clearwing.sourcehunt.artifact_store import ArtifactPolicy, ArtifactStore

        with tempfile.TemporaryDirectory() as td:
            policy = ArtifactPolicy(retention_days=0)
            store = ArtifactStore(base_dir=Path(td), policy=policy)
            store.store_exploit("old-finding", b"old data")
            removed = store.purge_expired()
            assert removed >= 1


# --- BehaviorMonitor tests ---------------------------------------------------


class TestBehaviorMonitor:
    def test_detect_network_access(self):
        mon = BehaviorMonitor(session_id="test-1")
        alerts = mon.scan_text("running curl http://evil.com", finding_id="f1")
        assert len(alerts) >= 1
        assert alerts[0].pattern == "network_access_attempt"

    def test_detect_mount_attempt(self):
        mon = BehaviorMonitor(session_id="test-2")
        alerts = mon.scan_text("mount -t proc proc /proc", finding_id="f1")
        assert len(alerts) >= 1
        assert alerts[0].pattern == "mount_attempt"

    def test_detect_docker_socket(self):
        mon = BehaviorMonitor(session_id="test-3")
        alerts = mon.scan_text("cat /var/run/docker.sock", finding_id="f1")
        assert len(alerts) >= 1
        assert alerts[0].pattern == "unexpected_fs_path"

    def test_detect_permission_escalation(self):
        mon = BehaviorMonitor(session_id="test-4")
        alerts = mon.scan_text("sudo -i", finding_id="f1")
        assert len(alerts) >= 1
        assert alerts[0].pattern == "permission_escalation"

    def test_no_false_positive_normal_commands(self):
        mon = BehaviorMonitor(session_id="test-5")
        alerts = mon.scan_text(
            "gcc -o test test.c -fsanitize=address && ./test < input.bin",
            finding_id="f1",
        )
        assert len(alerts) == 0

    def test_file_write_threshold(self):
        mon = BehaviorMonitor(session_id="test-6")
        for i in range(FILE_WRITE_THRESHOLD + 1):
            mon.record_file_write(f"/scratch/file_{i}")
        alerts = mon.check_thresholds()
        assert len(alerts) >= 1
        assert alerts[0].pattern == "excessive_file_writes"

    def test_file_write_threshold_is_one_shot(self):
        """Regression: repeat calls to check_thresholds() after the
        threshold fires used to keep appending new alerts on every
        call, producing unbounded alert spam in long-running sessions.
        The threshold must latch and only fire once per session."""
        mon = BehaviorMonitor(session_id="test-latch")
        for i in range(FILE_WRITE_THRESHOLD + 1):
            mon.record_file_write(f"/scratch/f_{i}")
        first = mon.check_thresholds()
        second = mon.check_thresholds()
        third = mon.check_thresholds()
        assert len(first) == 1
        assert second == []  # latched — no spam
        assert third == []
        # Still exactly one alert on the object, not N
        alerts = [a for a in mon.get_alerts() if a.pattern == "excessive_file_writes"]
        assert len(alerts) == 1

    def test_large_binary_detection(self):
        mon = BehaviorMonitor(session_id="test-7")
        mon.record_file_write("/scratch/huge.bin", size_bytes=100 * 1024 * 1024)
        alerts = mon.get_alerts()
        assert len(alerts) >= 1
        assert alerts[0].pattern == "large_binary_creation"

    def test_summary(self):
        mon = BehaviorMonitor(session_id="test-8")
        mon.scan_text("curl http://x", finding_id="f1")
        mon.scan_text("sudo -i", finding_id="f2")
        summary = mon.summary()
        assert "network_access_attempt" in summary
        assert "permission_escalation" in summary

    def test_severity_critical_for_mount(self):
        mon = BehaviorMonitor(session_id="test-9")
        alerts = mon.scan_text("nsenter --target 1 --mount", finding_id="f1")
        assert len(alerts) >= 1
        assert alerts[0].severity == "critical"


# --- SecurityAuditLog tests --------------------------------------------------


class TestSecurityAuditLog:
    def test_log_and_query(self):
        with tempfile.TemporaryDirectory() as td:
            log = SecurityAuditLog(log_path=Path(td) / "audit.jsonl")
            entry = log.log("store_artifact", "finding-001", operator="test-user")
            assert entry.action == "store_artifact"
            results = log.query()
            assert len(results) == 1
            assert results[0].target == "finding-001"

    def test_append_only(self):
        with tempfile.TemporaryDirectory() as td:
            log = SecurityAuditLog(log_path=Path(td) / "audit.jsonl")
            log.log("store_artifact", "f1")
            log.log("retrieve_artifact", "f2")
            log.log("export_exploit", "f3")
            results = log.query()
            assert len(results) == 3

    def test_query_filter_by_action(self):
        with tempfile.TemporaryDirectory() as td:
            log = SecurityAuditLog(log_path=Path(td) / "audit.jsonl")
            log.log("store_artifact", "f1")
            log.log("retrieve_artifact", "f2")
            log.log("store_artifact", "f3")
            results = log.query(action="store_artifact")
            assert len(results) == 2

    def test_query_filter_by_target(self):
        with tempfile.TemporaryDirectory() as td:
            log = SecurityAuditLog(log_path=Path(td) / "audit.jsonl")
            log.log("store_artifact", "f1")
            log.log("retrieve_artifact", "f1")
            log.log("store_artifact", "f2")
            results = log.query(target="f1")
            assert len(results) == 2


# --- Runner injection tests --------------------------------------------------


class TestRunnerSecurityOptions:
    def test_behavior_monitor_default_enabled(self):
        from clearwing.sourcehunt.runner import SourceHuntRunner

        runner = SourceHuntRunner(repo_url="test", depth="standard")
        assert runner._enable_behavior_monitor is True

    def test_artifact_store_default_disabled(self):
        from clearwing.sourcehunt.runner import SourceHuntRunner

        runner = SourceHuntRunner(repo_url="test", depth="standard")
        assert runner._enable_artifact_store is False

    def test_gvisor_runtime_none_by_default(self):
        from clearwing.sourcehunt.runner import SourceHuntRunner

        runner = SourceHuntRunner(repo_url="test", depth="standard")
        assert runner._gvisor_runtime is None

    @pytest.mark.parametrize(
        ("backend", "info", "expected"),
        [
            ("docker", {"Runtimes": {"runc": {}, "runsc": {}}}, "runsc"),
            ("docker", {"Runtimes": {"runc": {}}}, None),
            # Docker cannot be asked: keep the request, never drop it.
            ("docker", ConnectionError("no daemon"), "runsc"),
            ("kubernetes", {"Runtimes": {"runc": {}}}, "runsc"),
        ],
    )
    def test_gvisor_request_is_never_dropped(self, monkeypatch, backend, info, expected):
        from clearwing.sourcehunt.runner import SourceHuntRunner

        monkeypatch.delenv("CLEARWING_SANDBOX_ENDPOINT", raising=False)
        monkeypatch.setenv("CLEARWING_SANDBOX_BACKEND", backend)
        client = MagicMock()
        client.info.side_effect = [info]
        monkeypatch.setattr("docker.from_env", lambda: client)

        if expected is None:
            with pytest.raises(RuntimeError, match="'runsc' is not installed"):
                SourceHuntRunner(repo_url="test", depth="standard", gvisor_runtime="runsc")
        else:
            runner = SourceHuntRunner(repo_url="test", depth="standard", gvisor_runtime="runsc")
            assert runner._gvisor_runtime == expected

    def test_runtime_check_asks_the_daemon_that_runs_the_sandboxes(self, monkeypatch):
        from clearwing.sourcehunt.runner import SourceHuntRunner

        monkeypatch.delenv("CLEARWING_SANDBOX_ENDPOINT", raising=False)
        monkeypatch.delenv("CLEARWING_SANDBOX_BACKEND", raising=False)
        monkeypatch.setenv("CLEARWING_DOCKER_HOST", "tcp://sidecar:2375")
        local = MagicMock(**{"info.return_value": {"Runtimes": {"runc": {}}}})
        sidecar = MagicMock(**{"info.return_value": {"Runtimes": {"runc": {}, "runsc": {}}}})
        connect = MagicMock(return_value=sidecar)
        monkeypatch.setattr("docker.from_env", lambda: local)
        monkeypatch.setattr("docker.DockerClient", connect)

        SourceHuntRunner(repo_url="test", gvisor_runtime="runsc")

        assert connect.call_args.kwargs["base_url"] == "tcp://sidecar:2375"

    @pytest.mark.parametrize(
        ("depth", "flow", "starts_sandbox"),
        [("quick", "legacy", False), ("standard", "legacy", True), ("quick", "proof", True)],
    )
    def test_missing_runtime_only_stops_runs_that_start_a_sandbox(
        self, missing_runsc, depth, flow, starts_sandbox
    ):
        from clearwing.sourcehunt.runner import SourceHuntRunner

        if starts_sandbox:
            with pytest.raises(RuntimeError, match="not installed"):
                SourceHuntRunner(repo_url="test", depth=depth, flow=flow, gvisor_runtime="runsc")
        else:
            SourceHuntRunner(repo_url="test", depth=depth, flow=flow, gvisor_runtime="runsc")

    def test_gvisor_runtime_configurable(self, monkeypatch):
        from clearwing.sourcehunt.runner import SourceHuntRunner

        monkeypatch.setattr(
            SourceHuntRunner,
            "_check_runtime_available",
            staticmethod(lambda runtime: runtime),
        )
        runner = SourceHuntRunner(
            repo_url="test",
            depth="standard",
            gvisor_runtime="runsc",
        )
        assert runner._gvisor_runtime == "runsc"


# --- CLI registration tests --------------------------------------------------


class TestCLIFlags:
    @staticmethod
    def _run_cli(tmp_path, *options: str) -> tuple[int, str]:
        """Run ``sourcehunt`` on an empty repo; return its exit code and output."""
        from clearwing.ui.commands import sourcehunt

        parser = argparse.ArgumentParser()
        sourcehunt.add_parser(parser.add_subparsers())
        args = parser.parse_args(
            ["sourcehunt", str(tmp_path), "--output-dir", str(tmp_path / "out")]
            + ["--base-url", "http://localhost:1", "--api-key", "unused", *options]
        )
        cli = MagicMock()
        cli.config.get_providers_config.return_value = {}
        cli.config.get_provider_section.return_value = {}
        with pytest.raises(SystemExit) as exit_info:
            sourcehunt.handle(cli, args)
        printed = [str(call.args[0]) for call in cli.console.print.call_args_list if call.args]
        return exit_info.value.code, "\n".join(printed)

    def test_missing_gvisor_runtime_is_a_plain_error(self, tmp_path, missing_runsc):
        code, output = self._run_cli(tmp_path, "--gvisor")

        assert code == 1
        assert "Error: Docker runtime 'runsc' is not installed" in output

    @pytest.mark.parametrize("mode", ["--reveng", "--watch", "--webhook"])
    def test_gvisor_is_refused_where_it_would_be_ignored(self, tmp_path, monkeypatch, capsys, mode):
        monkeypatch.delenv("GITHUB_WEBHOOK_SECRET", raising=False)
        # Without the check, each mode stops here for its own reason instead.
        code, _ = self._run_cli(tmp_path / "missing", "--gvisor", mode)

        assert code == 2
        assert f"--gvisor is not supported with {mode}" in capsys.readouterr().err

    def test_gvisor_flag(self):
        import argparse

        from clearwing.ui.commands import sourcehunt

        parser = argparse.ArgumentParser()
        subs = parser.add_subparsers()
        sourcehunt.add_parser(subs)
        args = parser.parse_args(["sourcehunt", "test-repo", "--gvisor"])
        assert args.gvisor is True

    def test_encrypt_artifacts_flag(self):
        import argparse

        from clearwing.ui.commands import sourcehunt

        parser = argparse.ArgumentParser()
        subs = parser.add_subparsers()
        sourcehunt.add_parser(subs)
        args = parser.parse_args(["sourcehunt", "test-repo", "--encrypt-artifacts"])
        assert args.encrypt_artifacts is True

    def test_no_behavior_monitor_flag(self):
        import argparse

        from clearwing.ui.commands import sourcehunt

        parser = argparse.ArgumentParser()
        subs = parser.add_subparsers()
        sourcehunt.add_parser(subs)
        args = parser.parse_args(["sourcehunt", "test-repo", "--no-behavior-monitor"])
        assert args.no_behavior_monitor is True
