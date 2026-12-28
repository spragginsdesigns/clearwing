import json
from html import escape as html_escape
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader

from clearwing.findings.live_checks import (
    check_summary,
    evidence_label,
    finding_without_credentials,
)

from .safety import markdown_inline, markdown_table_cell, redact_text, redact_tree


def _coverage(scan_result: Any) -> dict[str, Any] | None:
    stages = getattr(scan_result, "stages", None)
    if not stages:
        return None
    counts = {
        status: list(stages.values()).count(status)
        for status in ("completed", "skipped", "failed", "unsupported")
    }
    return {"planned": len(stages), "counts": counts, "stages": stages}


def _coverage_line(scan_result: Any) -> str:
    coverage = _coverage(scan_result)
    if coverage is None:
        return "Stage coverage unknown"
    done = coverage["counts"]["completed"]
    details = ", ".join(f"{stage}={result}" for stage, result in coverage["stages"].items())
    return f"{done}/{coverage['planned']} stages completed ({details})"


class ReportGenerator:
    """Report generation module supporting multiple formats."""

    def __init__(self):
        self.templates = {
            "text": self._generate_text,
            "json": self._generate_json,
            "html": self._generate_html,
            "markdown": self._generate_markdown,
        }
        template_dir = Path(__file__).parent / "templates"
        self.jinja_env = Environment(loader=FileSystemLoader(str(template_dir)), autoescape=True)  # noqa: S701

    def generate_attack_graph(self, graph_data: dict) -> str:
        """
        Generate an interactive D3.js attack graph HTML report.

        Args:
            graph_data: Serialized NetworkX graph data (node_link_data format)

        Returns:
            HTML string
        """
        template = self.jinja_env.get_template("attack_graph.html")
        return template.render(graph_data=redact_tree(graph_data))

    def generate(self, scan_result: Any, format: str = "text") -> str:
        """
        Generate a report from scan results.

        Args:
            scan_result: ScanResult object from CoreEngine
            format: Output format ('text', 'json', 'html', 'markdown')

        Returns:
            Formatted report string
        """
        generator = self.templates.get(format, self._generate_text)
        return redact_text(generator(scan_result))

    def save(self, scan_result: Any, filepath: str, format: str = None) -> None:
        """
        Save report to a file.

        Args:
            scan_result: ScanResult object from CoreEngine
            filepath: Path to save the report
            format: Output format (auto-detected from extension if not provided)
        """
        if format is None:
            ext = Path(filepath).suffix.lower()
            format_map = {".txt": "text", ".json": "json", ".html": "html", ".md": "markdown"}
            format = format_map.get(ext, "text")

        report = self.generate(scan_result, format)

        path = Path(filepath)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(report)

    def _generate_text(self, scan_result: Any) -> str:
        """Generate plain text report."""
        lines = []
        lines.append("=" * 70)
        lines.append("CLEARWING SCAN REPORT")
        lines.append("=" * 70)
        lines.append(f"Target: {scan_result.target}")
        lines.append(f"Scan Start: {scan_result.start_time or 'Unknown'}")
        lines.append(f"Scan End: {scan_result.end_time or 'In Progress'}")
        lines.append(f"OS Detected: {scan_result.os_info or 'Unknown'}")
        lines.append(f"State: {scan_result.state.value}")
        lines.append(_coverage_line(scan_result))
        lines.append("")

        lines.append("-" * 70)
        lines.append("OPEN PORTS")
        lines.append("-" * 70)
        if scan_result.open_ports:
            for port in scan_result.open_ports:
                lines.append(
                    f"  Port {port['port']}/{port['protocol']}: {port['service']} ({port['state']})"
                )
        else:
            lines.append("  No open ports found")
        lines.append("")

        lines.append("-" * 70)
        lines.append("SERVICES")
        lines.append("-" * 70)
        if scan_result.services:
            for service in scan_result.services:
                lines.append(
                    f"  Port {service['port']}: "
                    f"{_format_service_label(service['service'], service.get('version'))}"
                )
                if service.get("banner"):
                    lines.append(f"    Banner: {service['banner'][:100]}...")
        else:
            lines.append("  No services detected")
        lines.append("")

        lines.append("-" * 70)
        lines.append("VULNERABILITIES")
        lines.append("-" * 70)
        if scan_result.vulnerabilities:
            for vuln in scan_result.vulnerabilities:
                lines.append(f"  [{vuln.get('cve', 'N/A')}] {vuln.get('description', 'N/A')}")
                lines.append(
                    f"    Service: {vuln.get('service', 'N/A')} (Port {vuln.get('port', 'N/A')})"
                )
                lines.append(f"    CVSS Score: {vuln.get('cvss', 'N/A')}")
                lines.extend(_evidence_lines(vuln))
        else:
            lines.append(
                "  No findings recorded"
                if scan_result.state.value != "completed"
                else "  No vulnerabilities found"
            )
        lines.append("")

        lines.append("-" * 70)
        lines.append("EXPLOITS")
        lines.append("-" * 70)
        if scan_result.exploits:
            for exploit in scan_result.exploits:
                if exploit.get("success"):
                    status = "SUCCESS"
                elif exploit.get("status") == "skipped":
                    status = "SKIPPED"
                else:
                    status = "FAILED"
                lines.append(
                    f"  [{status}] {exploit.get('exploit_name', 'N/A')} ({exploit.get('cve', 'N/A')})"
                )
                lines.append(f"    Message: {_exploit_message(exploit)}")
                if exploit.get("evidence"):
                    lines.append(f"    Evidence: {exploit['evidence']}")
        else:
            lines.append("  No exploits attempted")
        lines.append("")

        if scan_result.errors:
            lines.append("-" * 70)
            lines.append("ERRORS")
            lines.append("-" * 70)
            for error in scan_result.errors:
                lines.append(f"  - {error}")
            lines.append("")

        lines.append("=" * 70)
        lines.append("END OF REPORT")
        lines.append("=" * 70)

        return "\n".join(lines)

    def _generate_json(self, scan_result: Any) -> str:
        """Generate JSON report."""
        data = {
            "target": scan_result.target,
            "scan_start": scan_result.start_time.isoformat() if scan_result.start_time else None,
            "scan_end": scan_result.end_time.isoformat() if scan_result.end_time else None,
            "os_info": scan_result.os_info,
            "state": scan_result.state.value,
            "coverage": _coverage(scan_result),
            "open_ports": scan_result.open_ports,
            "services": scan_result.services,
            # The JSON report prints a finding's whole check, headers included.
            "vulnerabilities": [
                finding_without_credentials(vuln) if isinstance(vuln, dict) else vuln
                for vuln in scan_result.vulnerabilities
            ],
            "exploits": scan_result.exploits,
            "errors": scan_result.errors,
        }
        return json.dumps(redact_tree(data), indent=2)

    def _generate_html(self, scan_result: Any) -> str:
        """Generate HTML report."""
        target = html_escape(str(scan_result.target))
        start_time = html_escape(str(scan_result.start_time or "Unknown"))
        end_time = html_escape(str(scan_result.end_time or "In Progress"))
        os_info = html_escape(str(scan_result.os_info or "Unknown"))
        errors = "".join(
            f"<li>{html_escape(redact_text(error))}</li>" for error in scan_result.errors
        )
        error_section = f"<h2>Errors</h2><ul>{errors}</ul>" if errors else ""
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>Clearwing Report - {target}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        h1 {{ color: #333; }}
        h2 {{ color: #666; border-bottom: 1px solid #ccc; }}
        table {{ border-collapse: collapse; width: 100%; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #f2f2f2; }}
        .success {{ color: green; }}
        .error {{ color: red; }}
    </style>
</head>
<body>
    <h1>Clearwing Scan Report</h1>
    <p><strong>Target:</strong> {target}</p>
    <p><strong>Scan Time:</strong> {start_time} - {end_time}</p>
    <p><strong>OS Detected:</strong> {os_info}</p>
    <p><strong>State:</strong> {html_escape(scan_result.state.value)}</p>
    <p>{html_escape(_coverage_line(scan_result))}</p>
    {error_section}
    
    <h2>Open Ports</h2>
    <table>
        <tr><th>Port</th><th>Protocol</th><th>Service</th><th>State</th></tr>
"""
        for port in scan_result.open_ports:
            html += (
                "        <tr>"
                f"<td>{html_escape(str(port['port']))}</td>"
                f"<td>{html_escape(str(port['protocol']))}</td>"
                f"<td>{html_escape(str(port['service']))}</td>"
                f"<td>{html_escape(str(port['state']))}</td>"
                "</tr>\n"
            )

        html += """
    </table>
    
    <h2>Vulnerabilities</h2>
    <table>
        <tr><th>CVE</th><th>Description</th><th>Service</th><th>CVSS</th><th>Evidence level</th><th>Check</th></tr>
"""
        for vuln in scan_result.vulnerabilities:
            html += (
                "        <tr>"
                f"<td>{html_escape(str(vuln.get('cve', 'N/A')))}</td>"
                f"<td>{html_escape(str(vuln.get('description', 'N/A')))}</td>"
                f"<td>{html_escape(str(vuln.get('service', 'N/A')))}</td>"
                f"<td>{html_escape(str(vuln.get('cvss', 'N/A')))}</td>"
                f"<td>{html_escape(evidence_label(vuln))}</td>"
                f"<td>{html_escape(check_summary(vuln))}</td>"
                "</tr>\n"
            )

        html += """
    </table>
    
    <h2>Exploits</h2>
    <table>
        <tr><th>Exploit</th><th>CVE</th><th>Status</th><th>Message</th><th>Evidence</th></tr>
"""
        for exploit in scan_result.exploits:
            status_class = "success" if exploit.get("success") else "error"
            html += (
                "        <tr>"
                f"<td>{html_escape(str(exploit.get('exploit_name', 'N/A')))}</td>"
                f"<td>{html_escape(str(exploit.get('cve', 'N/A')))}</td>"
                f"<td class='{status_class}'>{html_escape(str(exploit.get('success', False)))}</td>"
                f"<td>{html_escape(_exploit_message(exploit))}</td>"
                f"<td>{html_escape(str(exploit.get('evidence', '')))}</td>"
                "</tr>\n"
            )

        html += """
    </table>
</body>
</html>
"""
        return html

    def _generate_markdown(self, scan_result: Any) -> str:
        """Generate Markdown report."""
        errors = "\n".join(
            f"- {markdown_inline(redact_text(error))}" for error in scan_result.errors
        )
        error_section = f"\n## Errors\n\n{errors}\n" if errors else ""
        md = f"""# Clearwing Scan Report

**Target:** {markdown_inline(scan_result.target)}
**Scan Time:** {markdown_inline(scan_result.start_time or "Unknown")} - {markdown_inline(scan_result.end_time or "In Progress")}
**OS Detected:** {markdown_inline(scan_result.os_info or "Unknown")}

**State:** {markdown_inline(scan_result.state.value)}

{markdown_inline(_coverage_line(scan_result))}
{error_section}

## Open Ports

| Port | Protocol | Service | State |
|------|----------|---------|-------|
"""
        for port in scan_result.open_ports:
            md += (
                f"| {markdown_table_cell(port['port'])} "
                f"| {markdown_table_cell(port['protocol'])} "
                f"| {markdown_table_cell(port['service'])} "
                f"| {markdown_table_cell(port['state'])} |\n"
            )

        md += "\n## Vulnerabilities\n\n"
        md += "| CVE | Description | Service | CVSS | Evidence level | Check |\n"
        md += "|-----|-------------|---------|------|----------------|-------|\n"

        for vuln in scan_result.vulnerabilities:
            md += (
                f"| {markdown_table_cell(vuln.get('cve', 'N/A'))} "
                f"| {markdown_table_cell(vuln.get('description', 'N/A'))} "
                f"| {markdown_table_cell(vuln.get('service', 'N/A'))} "
                f"| {markdown_table_cell(vuln.get('cvss', 'N/A'))} "
                f"| {markdown_table_cell(evidence_label(vuln))} "
                f"| {markdown_table_cell(check_summary(vuln))} |\n"
            )

        md += "\n## Exploits\n\n"
        md += "| Exploit | CVE | Success | Message | Evidence |\n"
        md += "|---------|-----|---------|---------|----------|\n"

        for exploit in scan_result.exploits:
            md += (
                f"| {markdown_table_cell(exploit.get('exploit_name', 'N/A'))} "
                f"| {markdown_table_cell(exploit.get('cve', 'N/A'))} "
                f"| {markdown_table_cell(exploit.get('success', False))} "
                f"| {markdown_table_cell(_exploit_message(exploit))} "
                f"| {markdown_table_cell(exploit.get('evidence', ''))} |\n"
            )

        return md


def _evidence_lines(vuln: dict[str, Any]) -> list[str]:
    """The text report's lines on how a vulnerability was proven.

    The check is printed with the level so the reader can judge whether its
    expectation really shows what the description claims.
    """
    lines = [f"    Evidence level: {evidence_label(vuln)}"]
    summary = check_summary(vuln)
    if summary:
        lines.append(f"    Check: {summary}")
    return lines


def _exploit_message(exploit: dict[str, Any]) -> str:
    """Pick the text that explains an exploit result.

    Successes carry "message", results that did not succeed carry "reason",
    and crashes carry "error".
    """
    for key in ("message", "reason", "error"):
        if exploit.get(key):
            return str(exploit[key])
    return "N/A"


def _format_service_label(service: str, version: Any) -> str:
    """Render `service` + `version` for the human-readable scan report.

    The previous `f"{service} v{version}"` produced ugly output like
    `HTTP vNone` (when version was missing) and `HTTP vVercel` (when the
    version-pattern regex captured a server name from a `Server:` header
    instead of a real version string). Disambiguate:

      - missing/blank version       -> just the service name
      - looks like a version (1.x)  -> `service v<version>`
      - anything else (server name) -> `service (<version>)`
    """
    if version is None:
        return service
    label = str(version).strip()
    if not label or label.lower() in ("none", "unknown"):
        return service
    if label[0].isdigit():
        return f"{service} v{label}"
    return f"{service} ({label})"
