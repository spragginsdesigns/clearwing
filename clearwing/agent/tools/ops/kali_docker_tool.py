from __future__ import annotations

import logging
import platform
import secrets
import shlex
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from clearwing.agent.tooling import interrupt, tool

if TYPE_CHECKING:
    from docker.models.containers import Container

CONTAINER_NAME = "clearwing-kali"
_IMAGE = "kalilinux/kali-rolling"
_OWNER_LABEL = "clearwing.kali.session"
logger = logging.getLogger(__name__)


@dataclass
class _KaliSession:
    owner: str = field(default_factory=lambda: secrets.token_hex(16))
    container_id: str | None = None
    # A Docker network to attach to instead of the default one, so the
    # container can reach a lab target that publishes no ports.
    network: str | None = None

    @property
    def name(self) -> str:
        return f"{CONTAINER_NAME}-{self.owner}"

    def owns(self, container: Container) -> bool:
        return bool(
            self.container_id
            and container.id == self.container_id
            and container.name == self.name
            and container.attrs["Config"]["Image"] == _IMAGE
            and container.labels.get(_OWNER_LABEL) == self.owner
        )


# asyncio.to_thread copies the context. Keep the creation receipt on the
# session object so the caller sees it without trusting agent or saved state.
_session: ContextVar[_KaliSession | None] = ContextVar("kali_session", default=None)


@contextmanager
def kali_session(approve: Callable[[str], bool], *, network: str | None = None) -> Iterator[None]:
    """Allow interactive shutdown to remove only this session's own container.

    With ``network``, the container is attached to that Docker network.
    """
    session = _KaliSession(network=network)
    token = _session.set(session)
    try:
        yield
    finally:
        _session.reset(token)
        if session.container_id:
            try:
                _cleanup(session, approve)
            except Exception:
                logger.warning("Kali container cleanup failed", exc_info=True)


def _cleanup(session: _KaliSession, approve: Callable[[str], bool]) -> None:
    import docker

    try:
        container = docker.from_env().containers.get(session.container_id)
        if not session.owns(container):
            return
        if not approve(f"Stop and remove {container.name} ({_IMAGE}, {container.id})?"):
            return
        container.reload()
        if not session.owns(container):
            return
        container.stop(timeout=5)
        container.reload()
        if session.owns(container):
            container.remove()
    except docker.errors.NotFound:
        pass


@tool
def kali_setup() -> dict:
    """Start a Kali Linux Docker container for specialized security tools.

    Pulls kalilinux/kali-rolling if not present, starts a container, and
    returns the container ID. Reuses existing container if one is already running.

    Returns:
        Dict with keys: container_id, status, message.
    """
    import docker

    client = docker.from_env()

    session = _session.get()
    name = session.name if session else CONTAINER_NAME
    try:
        existing = client.containers.get(name)
        if session and not session.owns(existing):
            return {"status": "error", "message": "Kali container ownership mismatch"}
        if existing.status == "running":
            return {
                "container_id": existing.id,
                "status": "reused",
                "message": f"Reusing existing Kali container {existing.short_id}",
            }
        existing.start()
        return {
            "container_id": existing.id,
            "status": "restarted",
            "message": f"Restarted existing Kali container {existing.short_id}",
        }
    except docker.errors.NotFound:
        pass

    # Pull image if needed
    try:
        client.images.get(_IMAGE)
    except docker.errors.ImageNotFound:
        client.images.pull(_IMAGE)

    if session and session.network:
        network_options: dict[str, str] = {"network": session.network}
    else:
        network_options = {"network_mode": "host" if platform.system() == "Linux" else "bridge"}

    container = client.containers.run(
        _IMAGE,
        command="sleep infinity",
        name=name,
        labels={_OWNER_LABEL: session.owner} if session else {},
        **network_options,
        # Docker's default seccomp profile and capabilities stay: the hunter
        # profile blocks the packet sockets that scanners and sniffers need.
        security_opt=["no-new-privileges:true"],
        detach=True,
        tty=True,
    )

    if session:
        session.container_id = container.id
    return {
        "container_id": container.id,
        "status": "created",
        "message": f"Started new Kali container {container.short_id}",
    }


KALI_COMMAND_TIMEOUT_SECONDS = 300
KALI_COMMAND_TIMEOUT_MAX_SECONDS = 1800
# What coreutils `timeout` exits with when it had to stop the command.
_TIMEOUT_EXIT_CODE = 124


def _shell_argv(command: str, timeout_seconds: int) -> list[str]:
    """The argv that runs *command* in a shell, under a time limit.

    ``exec_run`` starts no shell. Given the bare string, ``curl x | head`` passes
    ``|`` and ``head`` to curl as arguments, and ``python3 - <<EOF ...`` leaves
    python3 reading a terminal that never answers, which blocked the agent for
    good. ``timeout`` ends a command that hangs anyway; ``--kill-after`` covers
    one that ignores the first signal.
    """
    return ["timeout", "--kill-after=5", str(timeout_seconds), "sh", "-c", command]


@tool
def kali_execute(
    container_id: str, command: str, timeout_seconds: int = KALI_COMMAND_TIMEOUT_SECONDS
) -> dict:
    """Execute a command inside the Kali Docker container. REQUIRES HUMAN APPROVAL.

    The command runs through ``sh -c``, so pipes, redirects, ``&&`` and
    here-documents work as written.

    Args:
        container_id: Docker container ID.
        command: Shell command to execute.
        timeout_seconds: Stop the command after this many seconds (default 300,
            at most 1800). Raise it for a long scan.

    Returns:
        Dict with keys: exit_code, output. A command stopped by the time limit
        has exit_code 124.
    """
    approval = interrupt(f"Approve running in Kali container: {command}")
    if not approval:
        return {"exit_code": -1, "output": "Command denied by user"}

    import docker

    limit = max(1, min(int(timeout_seconds), KALI_COMMAND_TIMEOUT_MAX_SECONDS))
    client = docker.from_env()
    container = client.containers.get(container_id)
    exit_code, output = container.exec_run(_shell_argv(command, limit), tty=True)
    text = output.decode("utf-8", errors="replace")
    if exit_code == _TIMEOUT_EXIT_CODE:
        text += (
            f"\n[clearwing] The command was stopped after {limit} seconds. "
            "If it was waiting for input, give it none; if it needs longer, "
            "pass a larger timeout_seconds."
        )
    return {"exit_code": exit_code, "output": text}


@tool
def kali_install_tool(container_id: str, package_name: str) -> dict:
    """Install a package in the Kali Docker container via apt-get.

    Args:
        container_id: Docker container ID.
        package_name: Debian package name to install (e.g. 'nmap', 'nikto').

    Returns:
        Dict with keys: exit_code, output.
    """
    import docker

    client = docker.from_env()
    container = client.containers.get(container_id)
    # exec_run does not start a shell, so "&&" would reach apt-get as an
    # argument. Each package name is quoted because it now passes through one.
    packages = " ".join(shlex.quote(name) for name in package_name.split())
    # "--" ends the options, so a name such as "-o=..." cannot set one.
    install = f"apt-get update -qq && apt-get install -y -qq -- {packages}"
    exit_code, output = container.exec_run(["sh", "-c", install], tty=True)
    return {
        "exit_code": exit_code,
        "output": output.decode("utf-8", errors="replace"),
    }
