"""Tests for `clearwing report`, run through the CLI against a real SQLite file."""

from __future__ import annotations

import io
import json
import sqlite3
from pathlib import Path

import pytest
from rich.console import Console

from clearwing.core.engine import ScanResult, ScanState
from clearwing.data.database import Database
from clearwing.ui.cli import CLI

TARGET = "192.0.2.10"
CVE = "CVE-2017-5638"
# Longer than the 80-column test console, and bracketed like Rich markup, so a
# report printed through Rich's formatter would come out wrapped or with text missing.
DESCRIPTION = "Apache Struts remote code execution [critical] " + "via the Content-Type header " * 3
# The tables as they were created before scan state and services were stored.
OLD_SCHEMA = """
    CREATE TABLE targets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip_address TEXT UNIQUE NOT NULL,
        hostname TEXT,
        os TEXT,
        last_scan TIMESTAMP
    );
    CREATE TABLE ports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_id INTEGER NOT NULL,
        port INTEGER NOT NULL,
        protocol TEXT,
        state TEXT,
        service TEXT,
        version TEXT,
        FOREIGN KEY (target_id) REFERENCES targets(id)
    );
    CREATE TABLE vulnerabilities (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        port_id INTEGER NOT NULL,
        cve_id TEXT,
        cvss_score REAL,
        description TEXT,
        exploit_available BOOLEAN,
        FOREIGN KEY (port_id) REFERENCES ports(id)
    );
    CREATE TABLE exploits (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        vuln_id INTEGER NOT NULL,
        name TEXT,
        success BOOLEAN,
        output TEXT,
        timestamp TIMESTAMP,
        FOREIGN KEY (vuln_id) REFERENCES vulnerabilities(id)
    );
"""


@pytest.fixture(autouse=True)
def stored_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Store one scan in the relative default database path, under tmp_path."""
    monkeypatch.chdir(tmp_path)
    Database().save_scan_result(_scan_result())


def _scan_result() -> ScanResult:
    return ScanResult(
        target=TARGET,
        state=ScanState.COMPLETED,
        os_info="Linux",
        open_ports=[
            {"port": 22, "protocol": "tcp", "state": "open", "service": "SSH"},
            {"port": 80, "protocol": "tcp", "state": "open", "service": "HTTP"},
        ],
        services=[
            {
                "port": 80,
                "service": "HTTP",
                "banner": "HTTP/1.1 200 OK",
                "version": "Apache/2.4.49",
                "protocol": "tcp",
            }
        ],
        vulnerabilities=[
            {"cve": CVE, "description": DESCRIPTION, "cvss": 10.0, "port": 80, "service": "HTTP"}
        ],
        exploits=[
            {"cve": CVE, "exploit_name": "Struts RCE", "success": True, "message": "uid=0(root)"}
        ],
    )


@pytest.fixture
def old_database(tmp_path: Path, stored_scan: None) -> None:
    """Replace the database with one written before scan state and services were stored."""
    (tmp_path / "clearwing.db").unlink()
    with sqlite3.connect("clearwing.db") as conn:
        conn.executescript(OLD_SCHEMA)
        conn.execute(
            "INSERT INTO targets (id, ip_address, os, last_scan)"
            " VALUES (1, ?, 'Linux', '2026-01-02 03:04:05')",
            (TARGET,),
        )
        conn.execute(
            "INSERT INTO ports (target_id, port, protocol, state, service)"
            " VALUES (1, 22, 'tcp', 'open', 'SSH')"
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
    assert data["services"] == _scan_result().services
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
            " JOIN ports p ON p.id = v.port_id WHERE p.target_id = (SELECT MAX(id) FROM targets)"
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


def test_failed_scan_is_not_reported_as_completed() -> None:
    Database().save_scan_result(ScanResult(target=TARGET, state=ScanState.ERROR))

    assert json.loads(_run_report(TARGET, "-f", "json"))["state"] == "error"


@pytest.mark.usefixtures("old_database")
def test_scan_from_an_old_database_has_an_unknown_state() -> None:
    data = json.loads(_run_report(TARGET, "-f", "json"))

    assert data["state"] == "unknown"
    assert data["scan_end"] == "2026-01-02T03:04:05"
    assert data["services"] == []
    assert data["open_ports"] == _scan_result().open_ports[:1]


@pytest.mark.usefixtures("old_database")
def test_old_database_accepts_a_new_scan() -> None:
    Database().save_scan_result(_scan_result())

    data = json.loads(_run_report(TARGET, "-f", "json"))

    assert data["state"] == "completed"
    assert data["services"] == _scan_result().services


@pytest.mark.parametrize("matched", [True, False])
def test_stored_evidence_keeps_the_last_outcome_without_the_request(old_database, matched):
    scan = _scan_result()
    scan.vulnerabilities[0].update(
        confidence="version_match" if matched else "unconfirmed",
        version_matched=matched,
        evidence_level="observed",
        last_check={"passed": False, "reason": "private-value"},
        check={"request": {"headers": {"Cookie": "private-value"}}},
    )
    Database().save_scan_result(scan)
    report = json.loads(_run_report(TARGET, "-f", "json"))
    (finding,) = report["vulnerabilities"]
    assert finding["version_matched"] is matched
    assert finding["confidence"] == scan.vulnerabilities[0]["confidence"]
    assert finding["last_check"]["passed"] is False
    assert "observed (last check failed)" in _run_report(TARGET)
    assert b"private-value" not in Path("clearwing.db").read_bytes()


def test_legacy_finding_needs_no_evidence_row(old_database):
    with sqlite3.connect("clearwing.db") as conn:
        conn.execute("INSERT INTO vulnerabilities (port_id, cve_id) VALUES (1, ?)", (CVE,))
    (finding,) = json.loads(_run_report(TARGET, "-f", "json"))["vulnerabilities"]
    assert finding["cve"] == CVE
    assert "evidence_level" not in finding
    assert "last_check" not in finding


def test_failed_rescan_keeps_the_completed_run():
    db = Database()
    first = db.get_target(TARGET)["id"]
    second = db.save_scan_result(ScanResult(target=TARGET, state=ScanState.ERROR))
    assert [row["id"] for row in db.list_scans(TARGET)] == [second, first]
    assert len(db.get_all_targets()) == 1
    assert db.search_vulnerabilities() == []
    assert json.loads(_run_report(TARGET, "-f", "json"))["state"] == "error"
    previous = json.loads(_run_report(TARGET, "--scan-id", str(first), "-f", "json"))
    assert previous["vulnerabilities"] == _scan_result().vulnerabilities
    assert db.get_target("other.invalid", first) is None
    assert db.get_target_history(TARGET)[-1]["id"] == first


def test_migration_keeps_old_run_and_links(old_database):
    db = Database()
    db.save_scan_result(_scan_result())
    assert len(Database().list_scans(TARGET)) == 2
    old = json.loads(_run_report(TARGET, "--scan-id", "1", "-f", "json"))
    assert old["state"] == "unknown"
    assert old["open_ports"] == _scan_result().open_ports[:1]
    with sqlite3.connect("clearwing.db") as conn:
        assert not conn.execute("PRAGMA foreign_key_check").fetchall()


def test_history_shows_one_line_per_run():
    Database().save_scan_result(ScanResult(target=TARGET, state=ScanState.ERROR))
    cli = CLI()
    output = io.StringIO()
    cli.console = Console(file=output, width=120)
    cli.run(["history", TARGET])
    text = output.getvalue()
    assert text.count(TARGET) == 2
    assert text.index("error") < text.index("completed")


def test_empty_legacy_table_does_not_recycle_a_deleted_id(old_database):
    with sqlite3.connect("clearwing.db") as conn:
        conn.execute("DELETE FROM targets")
    db = Database()
    current = db.save_scan_result(ScanResult(target=TARGET))
    assert current > 1
    assert not db.get_target_findings(current)["open_ports"]


def test_unknown_schema_rolls_back(old_database):
    with sqlite3.connect("clearwing.db") as conn:
        conn.execute("ALTER TABLE targets ADD COLUMN custom TEXT DEFAULT 'keep'")
    with pytest.raises(ValueError, match="customized"):
        Database()
    with sqlite3.connect("clearwing.db") as conn:
        assert conn.execute("SELECT custom FROM targets").fetchone() == ("keep",)
        assert "scan_state" not in [row[1] for row in conn.execute("PRAGMA table_info(targets)")]


def test_migration_refuses_extra_unique_constraint(tmp_path):
    path = tmp_path / "custom.db"
    with sqlite3.connect(path) as conn:
        conn.executescript(OLD_SCHEMA.replace("hostname TEXT", "hostname TEXT UNIQUE"))
    with pytest.raises(ValueError, match="customized"):
        Database(str(path))


def test_invalid_id_never_returns_latest():
    assert "not found" in _run_report(TARGET, "--scan-id", str(2**63))


def _compare(before, after, code):
    cli = CLI()
    output = io.StringIO()
    cli.console = Console(file=output, width=80)
    with pytest.raises(SystemExit) as exc:
        cli.run(["history", TARGET, "--compare", str(before), str(after)])
    assert exc.value.code == code
    return json.loads(output.getvalue())


def test_compare_keeps_evidence_and_distinguishes_ports():
    db = Database()
    scan = _scan_result()
    scan.stages = {"vulnerabilities": "completed"}
    first = db.save_scan_result(scan)
    scan.vulnerabilities[0]["evidence_level"] = "observed"
    scan.vulnerabilities.append({**scan.vulnerabilities[0], "port": 22})
    second = db.save_scan_result(scan)
    report = _compare(first, second, 0)
    assert [row["port"] for row in report["only_after"]] == [22]
    assert report["both"][0]["before"] == "suspicion"
    assert report["both"][0]["after"] == "observed"
    assert _compare(first, first, 2)["error"]
    assert _compare(second, first, 2)["error"]
    other = db.save_scan_result(ScanResult(target="different.invalid"))
    assert _compare(second, other, 2)["error"]


def test_failed_rescan_does_not_verify_a_fix():
    db = Database()
    first = db.get_target(TARGET)["id"]
    second = db.save_scan_result(ScanResult(target=TARGET, state=ScanState.ERROR))
    report = _compare(first, second, 3)
    assert report["only_before"][0]["cve"] == CVE
    assert report["states"] == ["completed", "error"]
    assert "resolved" not in report


def _row_counts() -> dict[str, int]:
    """Count the rows of every table, so a table added later is checked too."""
    with sqlite3.connect("clearwing.db") as conn:
        tables = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name != 'sqlite_sequence'"
        ).fetchall()
        return {
            name: conn.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0] for (name,) in tables
        }


def _store_two_scans_of(target: str) -> None:
    scan = _scan_result()
    scan.target = target
    scan.errors = ["one stage failed"]
    scan.stages = {"ports": "completed"}
    Database().save_scan_result(scan)
    Database().save_scan_result(scan)


def test_delete_target_removes_every_scan_and_its_rows_only() -> None:
    before = _row_counts()
    _store_two_scans_of("198.51.100.7")
    stored = _row_counts()
    assert all(stored[table] > before[table] for table in stored)  # every table has rows to lose

    Database().delete_target("198.51.100.7")

    assert _row_counts() == before
    assert Database().get_target(TARGET) is not None


def test_delete_target_that_fails_midway_deletes_nothing() -> None:
    _store_two_scans_of("198.51.100.7")
    with sqlite3.connect("clearwing.db") as conn:
        conn.execute(
            "CREATE TRIGGER keep_targets BEFORE DELETE ON targets"
            " BEGIN SELECT RAISE(ABORT, 'refused'); END"
        )
    stored = _row_counts()

    with pytest.raises(sqlite3.IntegrityError, match="refused"):
        Database().delete_target("198.51.100.7")

    assert _row_counts() == stored
