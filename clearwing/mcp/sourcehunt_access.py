"""Operator-only, one-use authorization for the two SourceHunt MCP names."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from clearwing.agent.tooling import AgentTool, tool

# Seconds a review may run before the worker stops itself.
TIME_LIMIT = {"quick": 900, "standard": 3600}


class _Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    repository: str
    files: dict[str, str] = Field(min_length=1)
    provider: Literal["anthropic", "openai"]
    model: str
    budget_cents: int = Field(gt=0, le=2**53 - 1)
    # quick runs static checks only. standard has the model look for bugs.
    depth: Literal["quick", "standard"] = "quick"


def _private(path: Path, *, directory: bool = False) -> os.stat_result:
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(info.st_mode) or path.resolve(strict=True) != path:
        raise ValueError("Invalid approval path")
    if not directory and info.st_nlink != 1:
        raise ValueError("Approval files cannot be hard-linked")
    if os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise ValueError("Approval must be private to its owner")
    return info


def _snapshot(policy: _Policy, directory: Path) -> dict[str, bytes]:
    root = Path(policy.repository)
    if (
        policy.repository.startswith(("//", "\\"))
        or not root.is_absolute()
        or root.resolve(strict=True) != root
        or not root.is_dir()
    ):
        raise ValueError("Expected a canonical local directory")
    if directory.is_relative_to(root) or root.is_relative_to(directory):
        raise ValueError("Keep approvals separate from source")
    snapshot = {}
    for name, digest in policy.files.items():
        parts = name.split("/")
        if "\\" in name or ":" in name or any(p.lower() in ("", ".", "..", ".git") for p in parts):
            raise ValueError("Expected a repository-relative filename")
        path = root / name
        info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or path.resolve(strict=True) != path
        ):
            raise ValueError("Expected an unlinked regular file")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("Approved source changed")
        snapshot[name] = data
    return snapshot


def _dispatch(
    policy: _Policy, snapshot: dict[str, bytes], credential: Path, approved_key: os.stat_result
) -> tuple[list[dict], list[str]]:
    """Run outside the MCP process, without its home, config, stdio or provider environment."""
    with tempfile.TemporaryDirectory() as work:
        home = Path(work)
        for name, data in snapshot.items():
            file = home / "source" / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(data)

        env = {"HOME": work, "USERPROFILE": work, "TMPDIR": work, "PATH": os.defpath}
        if os.name == "nt":
            env["SystemRoot"] = os.environ["SystemRoot"]
        # The secret is only read by the worker. Keep it off argv and out of child environments.
        _private(credential)
        with credential.open("rb") as stream:
            current = os.fstat(stream.fileno())
            if (
                not os.path.samestat(current, approved_key)
                or current.st_ctime_ns != approved_key.st_ctime_ns
            ):
                raise ValueError("Credential changed after approval")
            result = subprocess.run(  # noqa: S603
                [
                    sys.executable,
                    "-I",
                    "-m",
                    "clearwing.mcp.sourcehunt_worker",
                    policy.provider,
                    policy.model,
                    str(policy.budget_cents),
                    policy.depth,
                ],
                cwd=work,
                env=env,
                stdin=stream,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=True,
                # The worker stops first, so that it can remove its containers.
                timeout=TIME_LIMIT[policy.depth] + 60,
            )
        reply = json.loads(result.stdout)
        return reply["findings"], reply["problems"]


def scoped_tools(directory: Path) -> list[AgentTool]:
    """Capture only the approved bytes before accepting any client input."""
    try:
        approved_dir = _private(directory, directory=True)
        manifest = directory / "grant.json"
        credential = directory / "credential"
        _private(manifest)
        approved_key = _private(credential)
        policy = _Policy.model_validate_json(manifest.read_bytes())
        from clearwing.observability.telemetry import CostTracker

        # Only direct, priced pairs with no task-specific model substitutions.
        models = {"anthropic": "claude-sonnet-4-6", "openai": "gpt-5.4-mini"}
        if policy.model != models[policy.provider] or policy.model not in CostTracker.PRICING:
            raise ValueError("Unsupported provider pricing")
        snapshot = _snapshot(policy, directory)
        if not approved_key.st_size:
            raise ValueError("Missing dedicated credential")
        spent = directory / "spent"
        if spent.exists():
            raise ValueError("Approval already used")
    except (OSError, ValueError, RuntimeError):
        raise ValueError("Invalid or spent SourceHunt approval") from None

    findings: list[dict] = []

    @tool
    def hunt_source_code() -> str:
        """Use this server's single operator-approved snapshot and budget."""
        nonlocal findings
        try:
            # Reserve the entire allowance before dispatch, even on failure or restart.
            if not os.path.samestat(_private(directory, directory=True), approved_dir):
                raise ValueError("Approval directory changed")
            spent.mkdir(mode=0o700)
            findings, problems = _dispatch(policy, snapshot, credential, approved_key)
        except Exception:
            raise RuntimeError("SourceHunt request denied or failed") from None
        if problems:
            # An error, so that a client cannot read zero findings as a clean result.
            raise RuntimeError(
                f"SourceHunt review incomplete ({', '.join(problems)}). "
                f"Findings so far: {len(findings)}"
            )
        if policy.depth == "quick":
            return f"Static checks complete. No model looked for bugs. Findings: {len(findings)}"
        return f"Approved review complete. Findings: {len(findings)}"

    @tool
    def list_sourcehunt_findings() -> list[dict]:
        """Return only this server's approved results."""
        return findings

    return [hunt_source_code, list_sourcehunt_findings]
