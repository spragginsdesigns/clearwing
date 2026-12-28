import json
import keyword
import os
import re
import subprocess
import tempfile
from functools import cache
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, create_model

from clearwing.agent.tooling import AgentTool, interrupt, tool
from clearwing.llm import ToolInputModel
from clearwing.sandbox.seccomp_profiles import write_seccomp_profile

_CUSTOM_TOOL_REGISTRY: dict = {}

_NAME_RE = re.compile(r"^[a-z_][a-z0-9_]{0,40}$")
_ALLOWED_PARAM_TYPES: dict[str, type] = {
    "str": str,
    "int": int,
    "float": float,
    "bool": bool,
    "dict": dict,
    "list": list,
}


@cache
def _custom_tools_dir() -> Path:
    """Return this process's directory for generated tools, created on the first call.

    Generated tool source is written to an ephemeral temp directory rather than
    the installed package tree so an attacker cannot persist code on disk or
    poison the import path.
    """
    path = Path(tempfile.mkdtemp(prefix="clearwing_custom_tools_"))
    # mkdtemp makes the directory 0700. Container root has no capabilities, so on
    # native Linux it counts as "other" and could not reach the tool file. 0711 lets
    # it open a file by name without letting other host users list the directory.
    path.chmod(0o711)
    return path


TOOL_TEMPLATE = '''"""Auto-generated custom tool: {tool_name}"""
import asyncio
import json
import re
import socket
import subprocess


async def {tool_name}({param_signature}) -> str:
    """{description}"""
{code}


if __name__ == "__main__":
    import sys as _sys
    _kwargs = json.loads(_sys.stdin.read() or "{{}}")
    _result = asyncio.run({tool_name}(**_kwargs))
    _sys.stdout.write(json.dumps(_result))
'''


def _validate_tool_name(name: str) -> bool:
    # Names are written into generated source as `async def <name>(...)`.
    return bool(_NAME_RE.fullmatch(name)) and not keyword.iskeyword(name)


def _validate_parameters(parameters: list[dict]) -> str | None:
    """Return an error string if any parameter is invalid, else None."""
    for p in parameters:
        pname = p.get("name")
        ptype = p.get("type", "str")
        if not isinstance(pname, str) or not _NAME_RE.fullmatch(pname):
            return f"Invalid parameter name: {pname!r}"
        if keyword.iskeyword(pname):
            return f"Invalid parameter name: {pname!r} is a Python keyword"
        if ptype not in _ALLOWED_PARAM_TYPES:
            return f"Invalid parameter type: {ptype!r}"
    return None


# Docker image used to execute generated tools. Deliberately minimal — the
# tool only ever needs a Python interpreter and its stdlib.
SANDBOX_IMAGE = "python:3.12-slim"

# Timeout covers container start plus tool execution (not an initial image
# pull; pre-pull the image if the first invocation matters).
SANDBOX_TIMEOUT_SECONDS = 120


def _run_sandboxed(file_path: Path, kwargs: dict) -> str:
    """Execute a generated tool file inside a network-isolated Docker container.

    The tool's temp directory is mounted read-only at /tool, the container has
    no network, all capabilities dropped, no-new-privileges, the sourcehunt
    seccomp profile, and memory/pid limits. If Docker is unavailable the call
    fails closed - there is deliberately no host-interpreter fallback.
    """
    with tempfile.TemporaryDirectory(prefix="clearwing_seccomp_") as profile_dir:
        # The docker CLI reads the profile from a file, unlike the API.
        profile = write_seccomp_profile("hunter", Path(profile_dir) / "seccomp.json")
        return _docker_run(file_path, kwargs, profile)


def _docker_run(file_path: Path, kwargs: dict, seccomp_profile: str) -> str:
    argv = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--network=none",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--security-opt=seccomp={seccomp_profile}",
        "--memory=512m",
        "--pids-limit=128",
        "-v",
        f"{file_path.parent}:/tool:ro",
        SANDBOX_IMAGE,
        "python",
        "-I",
        f"/tool/{file_path.name}",
    ]
    try:
        proc = subprocess.run(
            argv,
            input=json.dumps(kwargs),
            capture_output=True,
            text=True,
            timeout=SANDBOX_TIMEOUT_SECONDS,
        )
    except FileNotFoundError:
        return json.dumps(
            {
                "error": (
                    "Docker is required to execute custom tools and was not "
                    "found; refusing to fall back to host execution."
                )
            }
        )
    except subprocess.TimeoutExpired:
        return json.dumps({"error": "sandboxed execution timed out"})
    if proc.returncode != 0:
        return json.dumps({"error": proc.stderr.strip() or "sandbox exited non-zero"})
    return proc.stdout


def _build_input_model(tool_name: str, parameters: list[dict]) -> type[BaseModel]:
    """Build the input schema the model sees from the declared parameters."""
    fields: dict[str, Any] = {}
    for index, p in enumerate(parameters):
        param_type = _ALLOWED_PARAM_TYPES[p.get("type", "str")]
        # The declared name is an alias because Pydantic rejects some valid
        # parameter names (such as `_token` or `model_config`) as field names.
        fields[f"param_{index}"] = (
            param_type,
            Field(alias=p["name"], description=p.get("description")),
        )
    return create_model(f"{tool_name}_input", __base__=ToolInputModel, **fields)


def _make_stub(
    tool_name: str, description: str, parameters: list[dict], file_path: Path
) -> AgentTool:
    """Build an agent tool that runs the generated file in a Docker sandbox."""
    param_names = [p["name"] for p in parameters]

    async def _stub(**kwargs: Any) -> str:
        # `**kwargs` accepts any call, so Python does not report a missing
        # argument here the way it does for tools with a normal signature.
        missing = [k for k in param_names if k not in kwargs]
        if missing:
            raise TypeError(f"{tool_name}() missing required arguments: {', '.join(missing)}")
        forwarded = {k: kwargs[k] for k in param_names}
        return _run_sandboxed(file_path, forwarded)

    # `@tool` reads parameters from the function signature, and `**kwargs` has
    # none to read, so the input model is built from the declared parameters.
    return AgentTool(
        func=_stub,
        name=tool_name,
        description=description,
        input_model=_build_input_model(tool_name, parameters),
    )


@tool
def create_custom_tool(
    tool_name: str,
    description: str,
    parameters: list[dict],
    python_code: str,
) -> dict:
    """Create a new tool at runtime by writing a Python file.

    Disabled by default; set CLEARWING_ENABLE_DYNAMIC_TOOLS=1 to enable. The
    generated file is written to an ephemeral temp directory and executed
    inside a network-isolated Docker container (`--network=none`, all
    capabilities dropped, memory/pid limits, read-only mount). It has access
    to: asyncio, json, re, socket, subprocess.

    Args:
        tool_name: Name for the tool (lowercase alphanumeric and underscores,
            max 41 chars, must not start with a digit or be a Python keyword).
        description: Description of what the tool does.
        parameters: List of parameter dicts with keys: name, type, description.
            ``name`` follows the same rules as ``tool_name``.
            ``type`` must be one of str, int, float, bool, dict, list.
        python_code: Python code for the function body (will be indented).

    Returns:
        Dict with keys: success, tool_name, message.
    """
    if os.environ.get("CLEARWING_ENABLE_DYNAMIC_TOOLS") != "1":
        return {
            "success": False,
            "tool_name": tool_name,
            "message": (
                "create_custom_tool is disabled by default for security. "
                "Set CLEARWING_ENABLE_DYNAMIC_TOOLS=1 to enable runtime "
                "tool creation."
            ),
        }

    if not interrupt(
        f"Approve creating custom tool '{tool_name}' that will execute "
        f"arbitrary Python code in a network-isolated Docker container?"
    ):
        return {
            "success": False,
            "tool_name": tool_name,
            "message": "Custom tool creation not approved.",
        }

    if not _validate_tool_name(tool_name):
        return {
            "success": False,
            "tool_name": tool_name,
            "message": (
                "Invalid tool name. Use lowercase letters, digits and "
                "underscores only (max 41 chars, cannot start with a digit "
                "or be a Python keyword)."
            ),
        }

    param_error = _validate_parameters(parameters)
    if param_error:
        return {
            "success": False,
            "tool_name": tool_name,
            "message": param_error,
        }

    # Build parameter signature
    param_parts = []
    for p in parameters:
        ptype = p.get("type", "str")
        param_parts.append(f"{p['name']}: {ptype}")
    param_signature = ", ".join(param_parts)

    # Indent code body
    indented_code = "\n".join(f"    {line}" for line in python_code.strip().splitlines())

    # Escape the description so a crafted docstring cannot break out of the
    # triple-quoted block and inject top-level code.
    safe_description = json.dumps(description)[1:-1]

    file_content = TOOL_TEMPLATE.format(
        tool_name=tool_name,
        description=safe_description,
        param_signature=param_signature,
        code=indented_code,
    )

    tools_dir = _custom_tools_dir()
    tools_dir.mkdir(parents=True, exist_ok=True)  # in case /tmp was cleaned since
    file_path = tools_dir / f"{tool_name}.py"
    file_path.write_text(file_content)
    file_path.chmod(0o644)  # readable in the container whatever the umask is

    stub = _make_stub(tool_name, safe_description, parameters, file_path)
    _CUSTOM_TOOL_REGISTRY[tool_name] = stub

    return {
        "success": True,
        "tool_name": tool_name,
        "message": (
            f"Tool '{tool_name}' created and registered "
            f"(runs in a Docker sandbox from {file_path})."
        ),
    }


@tool
def list_custom_tools() -> list[dict]:
    """List all runtime-created custom tools.

    Returns:
        List of dicts with keys: name, description.
    """
    result = []
    for name, func in _CUSTOM_TOOL_REGISTRY.items():
        result.append(
            {
                "name": name,
                "description": getattr(func, "description", ""),
            }
        )
    return result


def get_custom_tools() -> list:
    return list(_CUSTOM_TOOL_REGISTRY.values())
