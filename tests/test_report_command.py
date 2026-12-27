"""Tests for `clearwing report`, run through the CLI against a real SQLite file."""

from __future__ import annotations

import io
import json
import sqlite3
from pathlib import Path

import pytest
from rich.console import Console

from clearwing.core.engine import ScanResult
from clearwing.data.database import Database
from clearwing.ui.cli import CLI

TARGET = "192.0.2.10"
CVE = "CVE-2017-5638"
# Longer than the 80-column test console, and bracketed like Rich markup, so a
# report printed through Rich's formatter would come out wrapped or with text missing.
DESCRIPTION = "Apache Struts remote code execution [critical] " + "via the Content-Type header " * 3


@pytest.fixture(autouse=True)
def stored_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Store one scan in the relative default database path, under tmp_path."""
    monkeypatch.chdir(tmp_path)
    Database().save_scan_result(_scan_result())


def _scan_result() -> ScanResult:
    return ScanResult(
        target=TARGET,
        os_info="Linux",
        open_ports=[
            {"port": 22, "protocol": "tcp", "state": "open", "service": "SSH"},
            {"port": 80, "protocol": "tcp", "state": "open", "service": "HTTP"},
        ],
        vulnerabilities=[
            {"cve": CVE, "description": DESCRIPTION, "cvss": 10.0, "port": 80, "service": "HTTP"}
        ],
        exploits=[
            {"cve": CVE, "exploit_name": "Struts RCE", "success": True, "message": "uid=0(root)"}
        ],
    )


def _run_report(*args: str) -> str:
    cli = CLI()
    output = io.StringIO()
    cli.console = Console(file=output, width=80)
    cli.run(["report", *args])
    return output.getvalue()


def test_json_output_file_holds_the_stored_scan(tmp_path: Path) -> None:
    out = tmp_path / "reports" / "out.json"

    printed = _run_report(TARGET, "-f", "json", "-o", str(out))

    data = json.loads(out.read_text())
    assert data["target"] == TARGET
    assert data["os_info"] == "Linux"
    assert data["state"] == "completed"
    assert data["open_ports"] == _scan_result().open_ports
    assert data["vulnerabilities"] == _scan_result().vulnerabilities
    assert data["exploits"] == _scan_result().exploits
    assert "Report written to" in printed
    assert CVE not in printed


def test_json_reports_unstored_start_time_as_null() -> None:
    data = json.loads(_run_report(TARGET, "-f", "json"))

    stored = Database().get_target(TARGET)
    assert stored is not None
    assert data["scan_start"] is None
    assert data["scan_end"] == stored["last_scan"].replace(" ", "T")


@pytest.mark.parametrize("report_format", ["markdown", "html"])
def test_markdown_and_html_contain_the_cve(tmp_path: Path, report_format: str) -> None:
    out = tmp_path / "report.out"

    printed = _run_report(TARGET, "-f", report_format)
    _run_report(TARGET, "-f", report_format, "-o", str(out))

    assert CVE in printed
    assert "Unknown - 20" in printed
    assert CVE in out.read_text()


def test_default_prints_text_report() -> None:
    printed = _run_report(TARGET)

    assert "Port 22/tcp: SSH (open)" in printed
    assert "Port 80/tcp: HTTP (open)" in printed
    assert f"[{CVE}] {DESCRIPTION}" in printed
    assert "[SUCCESS] Struts RCE" in printed
    assert "Scan Start: Unknown" in printed


def test_unknown_target_prints_not_found_and_writes_nothing(tmp_path: Path) -> None:
    out = tmp_path / "out.json"

    printed = _run_report("192.0.2.99", "-f", "json", "-o", str(out))

    assert "Target 192.0.2.99 not found in database" in printed
    assert not out.exists()


def test_exploit_stored_under_two_ports_is_reported_once() -> None:
    scan = _scan_result()
    scan.vulnerabilities.append({**scan.vulnerabilities[0], "port": 22, "service": "SSH"})
    Database().save_scan_result(scan)
    with sqlite3.connect("clearwing.db") as conn:
        latest_rows = conn.execute(
            "SELECT COUNT(*) FROM exploits e JOIN vulnerabilities v ON v.id = e.vuln_id"
            " JOIN ports p ON p.id = v.port_id JOIN targets t ON t.id = p.target_id"
        ).fetchone()[0]
    assert latest_rows == 2

    data = json.loads(_run_report(TARGET, "-f", "json"))

    assert [port["port"] for port in data["open_ports"]] == [22, 80]
    assert [vuln["port"] for vuln in data["vulnerabilities"]] == [22, 80]
    assert data["exploits"] == _scan_result().exploits


def test_rescan_reports_only_the_latest_scan() -> None:
    Database().save_scan_result(ScanResult(target=TARGET, open_ports=_scan_result().open_ports[:1]))

    data = json.loads(_run_report(TARGET, "-f", "json"))

    assert [port["port"] for port in data["open_ports"]] == [22]
    assert data["vulnerabilities"] == []
