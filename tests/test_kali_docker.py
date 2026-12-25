"""Tests for Kali Docker tool (requires Docker daemon)."""

import shutil
import uuid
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
        name = f"clearwing-kali-test-{uuid.uuid4().hex[:8]}"  # never the user's container
        monkeypatch.setattr(kali_docker_tool, "CONTAINER_NAME", name)
        monkeypatch.setattr(kali_docker_tool, "interrupt", lambda prompt: True)
        container_id = kali_docker_tool.kali_setup.invoke({})["container_id"]

        def run(command):
            return kali_docker_tool.kali_execute.invoke(
                {"container_id": container_id, "command": command}
            )["output"]

        try:
            assert "NoNewPrivs:\t1" in run("cat /proc/self/status")
            # Root keeps CAP_NET_RAW and packet sockets, which nmap and tcpdump need.
            packet_socket = "socket(S, 17, 3, 768) and print q(ok) or print $!"
            assert run(f"perl -e '{packet_socket}'") == "ok"
        finally:
            kali_docker_tool.kali_cleanup.invoke({"container_id": container_id})


def test_kali_setup_asks_for_no_new_privileges(monkeypatch):
    errors = pytest.importorskip("docker").errors
    fake = MagicMock()
    fake.containers.get.side_effect = errors.NotFound("no container")
    monkeypatch.setattr("docker.from_env", lambda: fake)

    assert kali_docker_tool.kali_setup.invoke({})["status"] == "created"
    assert fake.containers.run.call_args.kwargs["security_opt"] == ["no-new-privileges:true"]
