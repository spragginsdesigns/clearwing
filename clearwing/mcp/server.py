from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

_DEFAULT_DENIED_TOOLS = (
    "create_custom_tool,connect_mcp_server,kali_cleanup,save_report,"
    "recall_target_history,search_knowledge"
)

# Source hunts read any local folder and spend the configured model budget, so
# they need their own opt-in. Replacing the denylist must not expose them.
_SOURCEHUNT_TOOLS = frozenset({"hunt_source_code", "list_sourcehunt_findings"})
_ALLOW_SOURCEHUNT_ENV = "CLEARWING_MCP_ALLOW_SOURCEHUNT"


def _denied_tools(*, approved: bool = False) -> set[str]:
    raw = os.environ.get("CLEARWING_MCP_DENIED_TOOLS", _DEFAULT_DENIED_TOOLS)
    denied = {t.strip() for t in raw.split(",") if t.strip()}
    if not approved or os.environ.get(_ALLOW_SOURCEHUNT_ENV) != "1":
        denied |= _SOURCEHUNT_TOOLS
    return denied


class MCPServer:
    """MCP server exposing Clearwing tools via stdio transport."""

    PROTOCOL_VERSION = "2024-11-05"
    SERVER_NAME = "clearwing"
    SERVER_VERSION = "1.0.0"

    def __init__(self, *, sourcehunt_grant: Path | None = None) -> None:
        self._tools: dict[str, dict[str, Any]] = {}
        self._register_tools(sourcehunt_grant)

    # ------------------------------------------------------------------
    # Tool registration
    # ------------------------------------------------------------------

    def _tool_to_mcp(self, tool: Any) -> tuple[str, str, dict]:
        """Convert a Clearwing tool to MCP tool registration.

        Returns:
            Tuple of (name, description, input_schema).
        """
        name: str = tool.name
        description: str = tool.description or ""
        schema = getattr(tool, "input_schema", None)
        if not isinstance(schema, dict):
            args_schema = getattr(tool, "args_schema", None)
            if args_schema is not None and hasattr(args_schema, "model_json_schema"):
                schema = args_schema.model_json_schema()
            elif args_schema is not None and hasattr(args_schema, "schema"):
                schema = args_schema.schema()
        if not isinstance(schema, dict):
            schema = {"type": "object", "properties": {}}
        return name, description, schema

    def _register_tools(self, grant: Path | None = None) -> None:
        """Register all Clearwing tools as MCP-compatible tool definitions.

        Tools whose names appear in ``CLEARWING_MCP_DENIED_TOOLS`` (default:
        ``_DEFAULT_DENIED_TOOLS``) are skipped so the MCP surface cannot be used
        to spawn processes, register runtime code, tear down the isolation
        container, write host files, or read what earlier sessions saved.

        Only scoped replacements can be exposed with an explicit grant and opt-in.
        """
        from clearwing.agent.tools import get_all_tools

        denied = _denied_tools(approved=grant is not None)
        tools = [t for t in get_all_tools() if t.name not in _SOURCEHUNT_TOOLS]
        if grant is not None and not _SOURCEHUNT_TOOLS.issubset(denied):
            from .sourcehunt_access import scoped_tools

            tools.extend(scoped_tools(grant))
        for tool in tools:
            name, description, schema = self._tool_to_mcp(tool)
            if name in denied:
                continue
            self._tools[name] = {
                "description": description,
                "input_schema": schema,
                "func": tool,
            }

    # ------------------------------------------------------------------
    # JSON-RPC request handling
    # ------------------------------------------------------------------

    def handle_request(self, request: dict) -> dict | None:
        """Handle a single JSON-RPC request."""
        method = request.get("method", "")
        req_id = request.get("id")
        params = request.get("params", {})

        if method == "initialize":
            return self._handle_initialize(req_id, params)
        elif method == "tools/list":
            return self._handle_tools_list(req_id)
        elif method == "tools/call":
            return self._handle_tools_call(req_id, params)
        elif method == "notifications/initialized":
            return None  # notification, no response
        else:
            return self._error_response(req_id, -32601, f"Method not found: {method}")

    def _handle_initialize(self, req_id: Any, params: dict) -> dict:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": self.PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": self.SERVER_NAME,
                    "version": self.SERVER_VERSION,
                },
            },
        }

    def _handle_tools_list(self, req_id: Any) -> dict:
        tools: list[dict[str, Any]] = []
        for name, info in self._tools.items():
            tools.append(
                {
                    "name": name,
                    "description": info["description"],
                    "inputSchema": info["input_schema"],
                }
            )
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}

    def _handle_tools_call(self, req_id: Any, params: dict) -> dict:
        tool_name = params.get("name")
        arguments = params.get("arguments", {})

        if not isinstance(tool_name, str) or tool_name not in self._tools:
            return self._error_response(req_id, -32602, f"Unknown tool: {tool_name}")

        if tool_name in _SOURCEHUNT_TOOLS and arguments != {}:
            return self._error_response(req_id, -32602, "SourceHunt accepts no client arguments")

        try:
            result = self._tools[tool_name]["func"].invoke(arguments)
            content = json.dumps(result) if not isinstance(result, str) else result
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": content}],
                    "isError": False,
                },
            }
        except Exception as e:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {e}"}],
                    "isError": True,
                },
            }

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _error_response(self, req_id: Any, code: int, message: str) -> dict:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        }

    # ------------------------------------------------------------------
    # stdio transport loop
    # ------------------------------------------------------------------

    def run(self) -> None:
        """Run the stdio transport loop."""
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
                response = self.handle_request(request)
                if response is not None:
                    sys.stdout.write(json.dumps(response) + "\n")
                    sys.stdout.flush()
            except json.JSONDecodeError:
                err = self._error_response(None, -32700, "Parse error")
                sys.stdout.write(json.dumps(err) + "\n")
                sys.stdout.flush()
