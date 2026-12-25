"""Tool-specific Rich renderers for the ActivityFeed."""

from __future__ import annotations

import re

from rich.panel import Panel
from rich.table import Table
from rich.text import Text

# ANSI colour and cursor sequences, then every other control character except
# tab and newline. Textual passes ESC through to the terminal.
_CONTROL_CODES = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def plain_text(value: object) -> str:
    """Return *value* as text that cannot drive the user's terminal.

    Events carry output from targets and untrusted repositories. Put the result
    in a ``Text``: Rich parses a bare ``str`` title or table cell as markup.
    """
    return "" if value is None else _CONTROL_CODES.sub("", str(value))


def render_tool_result(tool_name: str, data: dict):
    """Render tool results with tool-specific formatting."""
    if "result" not in data:
        return _summary_renderer(tool_name, data)
    renderer = RENDERERS.get(tool_name, _default_renderer)
    return renderer(data)


def _summary_renderer(tool_name: str, data: dict):
    """Describe a result whose event carries its size or a summary, not the output."""
    summary = data.get("summary")
    if not summary:
        summary = f"{tool_name}: {data.get('content_length', 0):,} characters"
        if data.get("flags_found"):
            summary += f", {data['flags_found']} flag(s)"
    return Text(plain_text(f"<<< {summary}"), style="red" if data.get("is_error") else "dim")


def _port_scan_renderer(data: dict):
    result = data.get("result", data)
    if isinstance(result, list):
        table = Table(title="Port Scan Results", show_lines=False)
        table.add_column("Port", style="cyan")
        table.add_column("Protocol", style="blue")
        table.add_column("State", style="green")
        table.add_column("Service", style="yellow")
        for port in result:
            if isinstance(port, dict):
                table.add_row(
                    Text(plain_text(port.get("port", ""))),
                    Text(plain_text(port.get("protocol", "tcp"))),
                    Text(plain_text(port.get("state", "open"))),
                    Text(plain_text(port.get("service", "unknown"))),
                )
        return table
    return _default_renderer(data)


def _vuln_scan_renderer(data: dict):
    result = data.get("result", data)
    if isinstance(result, list):
        table = Table(title="Vulnerabilities", show_lines=False)
        table.add_column("CVE", style="red")
        table.add_column("CVSS", style="yellow")
        table.add_column("Description")
        for v in result:
            if isinstance(v, dict):
                table.add_row(
                    Text(plain_text(v.get("cve", "N/A"))),
                    Text(plain_text(v.get("cvss", "?"))),
                    Text(plain_text(v.get("description", ""))[:60]),
                )
        return table
    return _default_renderer(data)


def _kali_renderer(data: dict):
    result = data.get("result", data)
    cmd = data.get("command", "")
    output = result.get("output", str(result)) if isinstance(result, dict) else str(result)
    return Panel(
        Text(plain_text(output), style="green"),
        title=Text(plain_text(f"Kali: {cmd[:40]}")) if cmd else "Kali Output",
        border_style="green",
    )


def _default_renderer(data: dict):
    result = data.get("result", data)
    text = plain_text(result)
    if len(text) > 500:
        text = text[:500] + "..."
    return Text(f"  Result: {text}", style="dim")


RENDERERS = {
    "scan_ports": _port_scan_renderer,
    "detect_services": _default_renderer,
    "scan_vulnerabilities": _vuln_scan_renderer,
    "kali_execute": _kali_renderer,
    "exploit_vulnerability": _default_renderer,
}
