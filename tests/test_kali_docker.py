"""Kali lifecycle tests and optional Docker integration tests."""

import shutil
from unittest.mock import MagicMock

import pytest

from clearwing.agent.tools.ops import kali_docker_tool

docker_available = shutil.which("docker") is not None

try:
    import docker as docker_lib

    client = docker_lib.from_env()
    client.ping()
    docker_running = True
except Exception:
    docker_lib = None
    docker_running = False

skip_no_docker = pytest.mark.skipif(
    not (docker_available and docker_running), reason="Docker daemon not available"
)


@skip_no_docker
class TestKaliDocker:
    """Integration tests using alpine image for speed."""

    @pytest.fixture(autouse=True)
    def cleanup(self):
        """Cleanup any leftover test containers."""
        yield
        try:
            client = docker_lib.from_env()
            try:
                container = client.containers.get("clearwing-kali-test")
                container.stop(timeout=2)
                container.remove()
            except docker_lib.errors.NotFound:
                pass
        except Exception:
            pass

    def test_container_lifecycle(self):
        """Test start, execute, cleanup using alpine."""

        client = docker_lib.from_env()

        # Use alpine instead of kali for test speed
        container = client.containers.run(
            "alpine:latest",
            command="sleep 300",
            name="clearwing-kali-test",
            detach=True,
        )

        try:
            assert container.status in ("running", "created")

            # Execute a command
            exit_code, output = container.exec_run("echo hello")
            assert exit_code == 0
            assert b"hello" in output

            # Stop and remove
            container.stop(timeout=2)
            container.remove()

            # Verify removed
            with pytest.raises(docker_lib.errors.NotFound):
                client.containers.get("clearwing-kali-test")
        except Exception:
            # Cleanup on failure
            try:
                container.stop(timeout=2)
                container.remove()
            except Exception:
                pass
            raise

    def test_container_reuse(self):
        """Test that existing containers are reused."""
        client = docker_lib.from_env()

        container = client.containers.run(
            "alpine:latest",
            command="sleep 300",
            name="clearwing-kali-test",
            detach=True,
        )

        try:
            # Getting same container by name should return same ID
            same = client.containers.get("clearwing-kali-test")
            assert same.id == container.id
        finally:
            container.stop(timeout=2)
            container.remove()

    def test_kali_container_cannot_gain_privileges(self, monkeypatch):
        try:
            docker_lib.from_env().images.get("kalilinux/kali-rolling")
        except docker_lib.errors.ImageNotFound:
            pytest.skip("needs the kalilinux/kali-rolling image")
        monkeypatch.setattr(kali_docker_tool, "interrupt", lambda prompt: True)

        def run(command):
            return kali_docker_tool.kali_execute.invoke(
                {"container_id": container_id, "command": command}
            )["output"]

        with kali_docker_tool.kali_session(lambda prompt: True):
            container_id = kali_docker_tool.kali_setup.invoke({})["container_id"]
            assert "NoNewPrivs:\t1" in run("cat /proc/self/status")
            # Root keeps CAP_NET_RAW and packet sockets, which nmap and tcpdump need.
            packet_socket = "socket(S, 17, 3, 768) and print q(ok) or print $!"
            assert run(f"perl -e '{packet_socket}'") == "ok"
        with pytest.raises(docker_lib.errors.NotFound):
            docker_lib.from_env().containers.get(container_id)


def test_kali_setup_asks_for_no_new_privileges(monkeypatch):
    errors = pytest.importorskip("docker").errors
    fake = MagicMock()
    fake.containers.get.side_effect = errors.NotFound("no container")
    monkeypatch.setattr("docker.from_env", lambda: fake)

    assert kali_docker_tool.kali_setup.invoke({})["status"] == "created"
    assert fake.containers.run.call_args.kwargs["security_opt"] == ["no-new-privileges:true"]


@pytest.fixture
def kali_client(monkeypatch):
    docker = pytest.importorskip("docker")
    client = MagicMock()
    monkeypatch.setattr(docker, "from_env", lambda: client)
    client.containers.get.side_effect = docker.errors.NotFound("no container")

    def create(image, *, name, labels, **kwargs):
        container = MagicMock(id="a" * 64, status="running", labels=labels)
        container.name = name
        container.attrs = {"Config": {"Image": image}}
        client.containers.get.side_effect = None
        client.containers.get.return_value = container
        return container

    client.containers.run.side_effect = create
    return client


@pytest.mark.parametrize("approved", [False, True])
def test_cleanup_requires_approval_for_the_created_container(kali_client, approved):
    approve = MagicMock(return_value=approved)
    with kali_docker_tool.kali_session(approve):
        result = kali_docker_tool.kali_setup.invoke({})
        container = kali_client.containers.get.return_value
        assert kali_docker_tool.kali_setup.invoke({})["status"] == "reused"
        container.stop.assert_not_called()

    kali_client.containers.get.assert_called_with(result["container_id"])
    approve.assert_called_once()
    prompt = approve.call_args.args[0]
    assert (
        container.name in prompt and container.id in prompt and "kalilinux/kali-rolling" in prompt
    )
    if approved:
        container.stop.assert_called_once_with(timeout=5)
        container.remove.assert_called_once_with()
    else:
        container.stop.assert_not_called()
        container.remove.assert_not_called()


@pytest.mark.parametrize("mismatch", ["id", "name", "image", "label"])
def test_cleanup_rejects_wrong_container(kali_client, mismatch):
    approve = MagicMock(return_value=True)
    with kali_docker_tool.kali_session(approve):
        kali_docker_tool.kali_setup.invoke({})
        container = kali_client.containers.get.return_value
        if mismatch == "id":
            container.id = "b" * 64
        elif mismatch == "name":
            container.name = "unrelated"
        elif mismatch == "image":
            container.attrs["Config"]["Image"] = "another-image"
        else:
            container.labels.clear()

    approve.assert_not_called()
    container.stop.assert_not_called()
    container.remove.assert_not_called()


def test_cleanup_rechecks_ownership_after_approval(kali_client):
    with kali_docker_tool.kali_session(lambda prompt: True):
        kali_docker_tool.kali_setup.invoke({})
        container = kali_client.containers.get.return_value
        container.reload.side_effect = container.labels.clear

    container.reload.assert_called_once()
    container.stop.assert_not_called()
    container.remove.assert_not_called()


def test_session_cannot_adopt_another_sessions_container(kali_client):
    with kali_docker_tool.kali_session(lambda prompt: False):
        kali_docker_tool.kali_setup.invoke({})
    other = kali_client.containers.get.return_value
    approve = MagicMock(return_value=True)
    with kali_docker_tool.kali_session(approve):
        assert kali_docker_tool.kali_setup.invoke({})["status"] == "error"
    approve.assert_not_called()
    other.start.assert_not_called()
    other.stop.assert_not_called()
    other.remove.assert_not_called()


@pytest.mark.parametrize("no_tui", [False, True])
def test_interactive_cleanup_runs_after_the_interface_exits(kali_client, monkeypatch, no_tui):
    from clearwing.ui.commands import interactive

    args = MagicMock(no_tui=no_tui, resume=None, cost_limit=None)
    monkeypatch.setattr(interactive, "_preflight_check", lambda cli, args: True)
    monkeypatch.setattr(interactive, "SessionStore", MagicMock())
    approve = MagicMock(return_value=True)
    monkeypatch.setattr(interactive.Confirm, "ask", approve)

    def run(*args):
        kali_docker_tool.kali_setup.invoke({})
        approve.assert_not_called()

    if no_tui:
        monkeypatch.setattr(interactive, "_run_interactive_legacy", run)
    else:
        monkeypatch.setattr(interactive.ClearwingApp, "run", run)

    interactive.handle(MagicMock(), args)
    approve.assert_called_once()
    assert approve.call_args.kwargs["default"] is False
    container = kali_client.containers.get.return_value
    container.stop.assert_called_once_with(timeout=5)
    container.remove.assert_called_once_with()


def _executing(monkeypatch, exit_code=0, output=b"ok"):
    """kali_execute with approval given and a container that returns *exit_code*."""
    pytest.importorskip("docker")
    container = MagicMock()
    container.exec_run.return_value = (exit_code, output)
    client = MagicMock()
    client.containers.get.return_value = container
    monkeypatch.setattr("docker.from_env", lambda: client)
    monkeypatch.setattr(kali_docker_tool, "interrupt", lambda prompt: True)
    return container


def test_kali_execute_runs_the_command_in_a_shell_under_a_time_limit(monkeypatch):
    container = _executing(monkeypatch)
    command = "curl -s http://10.0.0.5/ | head -5 && echo done"

    result = kali_docker_tool.kali_execute.invoke({"container_id": "c", "command": command})

    assert result == {"exit_code": 0, "output": "ok"}
    argv = container.exec_run.call_args.args[0]
    assert argv == ["timeout", "--kill-after=5", "300", "sh", "-c", command]


def test_kali_execute_says_when_the_time_limit_stopped_the_command(monkeypatch):
    container = _executing(monkeypatch, exit_code=124, output=b"partial")

    result = kali_docker_tool.kali_execute.invoke(
        {"container_id": "c", "command": "nmap -p- 10.0.0.5", "timeout_seconds": 20}
    )

    assert container.exec_run.call_args.args[0][2] == "20"
    assert result["exit_code"] == 124
    assert result["output"].startswith("partial")
    assert "stopped after 20 seconds" in result["output"]


@pytest.mark.parametrize(("asked", "used"), [(999999, "1800"), (0, "1"), (-5, "1")])
def test_kali_execute_keeps_the_time_limit_in_range(monkeypatch, asked, used):
    container = _executing(monkeypatch)

    kali_docker_tool.kali_execute.invoke(
        {"container_id": "c", "command": "true", "timeout_seconds": asked}
    )

    assert container.exec_run.call_args.args[0][2] == used


def test_kali_execute_shell_and_time_limit_in_a_real_container(monkeypatch):
    try:
        docker_lib.from_env().images.get("kalilinux/kali-rolling")
    except docker_lib.errors.ImageNotFound:
        pytest.skip("needs the kalilinux/kali-rolling image")
    except docker_lib.errors.DockerException:
        pytest.skip("needs a Docker daemon")
    monkeypatch.setattr(kali_docker_tool, "interrupt", lambda prompt: True)

    def run(command, **extra):
        return kali_docker_tool.kali_execute.invoke(
            {"container_id": container_id, "command": command, **extra}
        )

    with kali_docker_tool.kali_session(lambda prompt: True):
        container_id = kali_docker_tool.kali_setup.invoke({})["container_id"]
        piped = run("printf 'a\\nb\\nc\\n' | wc -l && echo done")
        assert piped["exit_code"] == 0
        assert piped["output"].split() == ["3", "done"]
        heredoc = run("cat <<EOF\nfrom a here-document\nEOF")
        assert "from a here-document" in heredoc["output"]
        # A program that waits for input it will never get used to block forever.
        stuck = run("cat", timeout_seconds=3)
        assert stuck["exit_code"] == 124
        assert "stopped after 3 seconds" in stuck["output"]
