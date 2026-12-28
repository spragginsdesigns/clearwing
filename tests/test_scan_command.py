"""Tests for `clearwing scan`, run through the CLI with the network scanners faked."""

from __future__ import annotations

import io
import json
import logging
from collections.abc import Iterator
from pathlib import Path

import pytest
from rich.console import Console

from clearwing.core import engine
from clearwing.data.database import Database
from clearwing.reporting import report_generator
from clearwing.ui.cli import CLI

TARGET = "192.0.2.10"
CVE = "CVE-2017-5638"
OPEN_PORTS = [{"port": 80, "protocol": "tcp", "state": "open", "service": "HTTP"}]
SERVICES = [{"port": 80, "protocol": "tcp", "service": "HTTP", "version": "Apache 2.4.49"}]
VULNERABILITIES = [
    {
        "cve": CVE,
        "description": "Apache Struts remote code execution",
        "cvss": 10.0,
        "port": 80,
        "service": "HTTP",
    }
]


class FakePortScanner:
    async def scan(self, *args: object) -> list[dict]:
        return OPEN_PORTS


class FakeServiceScanner:
    services = SERVICES

    async def detect(self, *args: object) -> list[dict]:
        return self.services


class FakeOSScanner:
    async def detect(self, *args: object) -> str:
        return "Linux"


class FakeVulnerabilityScanner:
    vulnerabilities = VULNERABILITIES

    async def scan(self, *args: object) -> list[dict]:
        return self.vulnerabilities

    async def close(self) -> None:
        pass


@pytest.fixture(autouse=True)
def fake_network(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Replace every scanner the engine uses, and keep the default database in tmp_path."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(engine, "PortScanner", FakePortScanner)
    monkeypatch.setattr(engine, "ServiceScanner", FakeServiceScanner)
    monkeypatch.setattr(engine, "OSScanner", FakeOSScanner)
    monkeypatch.setattr(engine, "VulnerabilityScanner", FakeVulnerabilityScanner)


def _run_cli(output: io.StringIO, *args: str) -> None:
    cli = CLI()
    cli.console = Console(file=output, width=200)
    cli.run(list(args))


def _run_scan(output: io.StringIO, *args: str) -> None:
    _run_cli(output, "scan", TARGET, *args)


def test_json_output_file_holds_the_scan(tmp_path: Path) -> None:
    out = tmp_path / "reports" / "out.json"
    output = io.StringIO()

    _run_scan(output, "-f", "json", "-o", str(out))

    data = json.loads(out.read_text())
    assert data["target"] == TARGET
    assert data["os_info"] == "Linux"
    assert data["state"] == "completed"
    assert data["open_ports"] == OPEN_PORTS
    assert data["services"] == SERVICES
    assert data["vulnerabilities"] == VULNERABILITIES
    assert f"Report saved to {out}" in output.getvalue()


@pytest.mark.parametrize(
    ("report_format", "heading"),
    [
        ("text", "CLEARWING SCAN REPORT"),
        ("markdown", "# Clearwing Scan Report"),
        ("html", "<html"),
    ],
)
def test_output_file_uses_the_requested_format(
    tmp_path: Path, report_format: str, heading: str
) -> None:
    out = tmp_path / "report.out"

    _run_scan(io.StringIO(), "-f", report_format, "-o", str(out))

    report = out.read_text()
    assert heading in report
    assert CVE in report


@pytest.mark.parametrize("report_format", ["text", "markdown", "html"])
def test_output_file_is_utf8_when_the_system_default_is_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, report_format: str
) -> None:
    def open_like_windows(*args, encoding: str = "cp1252", **kwargs):
        return open(*args, encoding=encoding, **kwargs)

    # Shadows the builtin inside the module that writes the report.
    monkeypatch.setattr(report_generator, "open", open_like_windows, raising=False)
    description = "caf\u00e9 \u2192 \u65e5\u672c\u8a9e"  # cp1252 has the first word only
    vulnerability = {**VULNERABILITIES[0], "description": description}
    monkeypatch.setattr(FakeVulnerabilityScanner, "vulnerabilities", [vulnerability])
    out = tmp_path / "report.out"

    _run_scan(io.StringIO(), "-f", report_format, "-o", str(out))

    report = out.read_bytes().decode("utf-8")
    assert description in report
    if report_format == "html":
        # Without it a browser may read the file as cp1252 too.
        assert '<meta charset="utf-8">' in report


def test_output_still_stores_the_scan_in_the_database(tmp_path: Path) -> None:
    _run_scan(io.StringIO(), "-o", str(tmp_path / "report.txt"))

    stored = Database().get_target(TARGET)
    assert stored is not None
    assert Database().get_target_findings(stored["id"])["open_ports"] == OPEN_PORTS


def test_failed_write_does_not_claim_the_report_was_saved(tmp_path: Path) -> None:
    output = io.StringIO()

    # The path is an existing directory, so it cannot be opened for writing.
    with pytest.raises(OSError):
        _run_scan(output, "-o", str(tmp_path))

    assert "Report saved" not in output.getvalue()


def test_scan_text_that_looks_like_markup_does_not_stop_the_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Rich reads "[/etc/passwd]" as a closing tag and raises MarkupError on it.
    service = {**SERVICES[0], "version": "banner [/etc/passwd]"}
    monkeypatch.setattr(FakeServiceScanner, "services", [service])
    out = tmp_path / "report.txt"
    output = io.StringIO()

    _run_scan(output, "-o", str(out))

    assert "banner [/etc/passwd]" in out.read_text()
    assert "banner [/etc/passwd]" in output.getvalue()


def test_live_vulnerability_line_prints_bracketed_text_literally(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vulnerability = {**VULNERABILITIES[0], "description": "reads [/etc/passwd] as [root]"}
    monkeypatch.setattr(FakeVulnerabilityScanner, "vulnerabilities", [vulnerability])
    output = io.StringIO()

    _run_scan(output)

    assert f"! {CVE} - reads [/etc/passwd] as [root]" in output.getvalue()


@pytest.mark.parametrize("command", [["history"], ["report", TARGET]])
def test_scan_without_output_can_be_read_back(command: list[str]) -> None:
    _run_scan(io.StringIO())

    output = io.StringIO()
    _run_cli(output, *command)

    assert TARGET in output.getvalue()
    assert "Linux" in output.getvalue()
    assert "not found" not in output.getvalue()


def test_failed_write_still_stores_the_scan(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        _run_scan(io.StringIO(), "-o", str(tmp_path))

    assert Database().get_target(TARGET) is not None


@pytest.mark.parametrize("with_output", [False, True])
def test_unusable_database_is_a_warning_and_keeps_the_report(
    tmp_path: Path, with_output: bool
) -> None:
    # A directory at the database path: SQLite cannot open it, as in a read-only folder.
    (tmp_path / "clearwing.db").mkdir()
    out = tmp_path / "report.txt"
    output = io.StringIO()

    _run_scan(output, *(["-o", str(out)] if with_output else []))

    assert f"[{CVE}] Apache Struts remote code execution" in output.getvalue()
    warnings = [line for line in output.getvalue().splitlines() if "not stored" in line]
    assert warnings == ["Warning: scan not stored in the database: unable to open database file"]
    assert out.exists() == with_output


def test_without_output_prints_the_report_and_writes_no_report_file(tmp_path: Path) -> None:
    output = io.StringIO()

    _run_scan(output)

    assert f"[{CVE}] Apache Struts remote code execution" in output.getvalue()
    assert [path.name for path in tmp_path.iterdir()] == ["clearwing.db"]


@pytest.mark.parametrize("fmt", ["text", "html", "markdown", "json"])
def test_scan_errors_survive_storage_and_rendering(monkeypatch, tmp_path, fmt):
    async def fail(*args):
        raise RuntimeError("fixture failure <b>oops</b> password=private123")

    monkeypatch.setattr(FakeServiceScanner, "detect", fail)
    direct = tmp_path / "direct"
    stored = tmp_path / "stored"
    _run_scan(io.StringIO(), "-o", str(direct), "-f", fmt)
    _run_cli(io.StringIO(), "report", TARGET, "-o", str(stored), "-f", fmt)
    for path in (direct, stored):
        report = path.read_text()
        assert "fixture failure" in report
        assert "private123" not in report
        assert "In Progress" not in report
        if fmt in {"markdown", "html"}:
            assert "<b>" not in report
            assert "State:" in report and "error" in report
        if fmt == "json":
            assert json.loads(report)["state"] == "error"
    assert b"private123" not in (tmp_path / "clearwing.db").read_bytes()


@pytest.mark.parametrize("stop", ["completed", "failed", "unsupported", "skipped"])
def test_stage_coverage_reflects_execution(monkeypatch, tmp_path, stop):
    async def ports(*args):
        return [] if stop == "skipped" else OPEN_PORTS

    async def services(*args):
        if stop == "unsupported":
            raise NotImplementedError("missing dependency")
        if stop == "failed":
            raise RuntimeError("fixture failure")
        return SERVICES

    monkeypatch.setattr(FakePortScanner, "scan", ports)
    monkeypatch.setattr(FakeServiceScanner, "detect", services)
    path = tmp_path / "scan.json"
    _run_scan(io.StringIO(), "-f", "json", "-o", str(path))
    saved = io.StringIO()
    _run_cli(saved, "report", TARGET, "-f", "json")
    coverage = json.loads(path.read_text())["coverage"]
    assert coverage == json.loads(saved.getvalue())["coverage"]
    assert coverage["stages"]["services"] == stop
    assert coverage["stages"]["ports"] == "completed"
    assert coverage["counts"]["completed"] == {"completed": 4, "skipped": 2}.get(stop, 1)
    assert sum(coverage["counts"].values()) == coverage["planned"] == 4
    if stop in {"failed", "unsupported"}:
        assert coverage["stages"]["os"] == "skipped"
    for fmt in ("text", "markdown", "html"):
        output = io.StringIO()
        _run_cli(output, "report", TARGET, "-f", fmt)
        assert f"services={stop}" in output.getvalue()


@pytest.fixture
def restore_logging() -> Iterator[None]:
    """Undo what --verbose does to the process-wide "clearwing" logger."""
    logger = logging.getLogger("clearwing")
    level, handlers = logger.level, list(logger.handlers)
    yield
    logger.setLevel(level)
    logger.handlers[:] = handlers


@pytest.mark.parametrize(("flags", "shown"), [([], 0), (["--verbose"], 1)])
def test_verbose_shows_scanner_debug_messages_on_stderr(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    restore_logging: None,
    flags: list[str],
    shown: int,
) -> None:
    class UnprivilegedOSScanner:
        async def detect(self, *args: object) -> str:
            logging.getLogger("clearwing.scanning.os_scanner").debug("OS probe refused")
            return "Unknown"

    monkeypatch.setattr(engine, "OSScanner", UnprivilegedOSScanner)

    _run_scan(io.StringIO(), *flags)

    captured = capsys.readouterr()
    assert captured.err.count("DEBUG: OS probe refused") == shown
    assert "OS probe refused" not in captured.out
    # The engine prints its own progress; --verbose must not repeat it.
    assert (captured.out + captured.err).count("Starting port scan") == 1
