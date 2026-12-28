"""Report subcommand."""

from datetime import datetime
from typing import Any

from rich.markup import escape

from ...core.engine import ScanResult, ScanState
from ...data.database import Database
from ...reporting.report_generator import ReportGenerator


def add_parser(subparsers):
    parser = subparsers.add_parser("report", help="Generate report from database")
    parser.add_argument("target", help="Target IP address")
    parser.add_argument("--scan-id", type=int, help="Run ID from history (default: latest)")
    parser.add_argument("-o", "--output", help="Output file")
    parser.add_argument(
        "-f",
        "--format",
        choices=["text", "json", "html", "markdown"],
        default="text",
        help="Report format",
    )
    return parser


def handle(cli, args):
    """Show report from database."""
    db = Database()
    target = db.get_target(args.target, args.scan_id)

    if not target:
        if args.scan_id is not None:
            cli.console.out(f"Scan {args.scan_id} not found for {args.target}")
        else:
            cli.console.print(f"[red]Target {escape(args.target)} not found in database[/red]")
        return

    scan_result = _stored_scan_result(target, db.get_target_findings(target["id"]))
    scan_result.stages = db.get_scan_stages(target["id"])
    scan_result.errors = db.get_scan_errors(target["id"])
    generator = ReportGenerator()

    if args.output:
        generator.save(scan_result, args.output, args.format)
        cli.console.print(f"[green]Report written to {escape(args.output)}[/green]")
        return

    # out(), not print(): print() wraps long lines, which breaks JSON, and reads
    # bracketed report text such as "[critical]" as Rich markup.
    cli.console.out(generator.generate(scan_result, args.format), highlight=False)


def _stored_scan_result(
    target: dict[str, Any], findings: dict[str, list[dict[str, Any]]]
) -> ScanResult:
    """Rebuild a ScanResult from stored rows, leaving what is not stored empty."""
    last_scan = target["last_scan"]
    # NULL for a scan stored before the database had this column.
    scan_state = target["scan_state"]
    return ScanResult(
        target=target["ip_address"],
        start_time=None,
        end_time=datetime.fromisoformat(last_scan) if last_scan else None,
        os_info=target["os"],
        state=ScanState(scan_state) if scan_state else ScanState.UNKNOWN,
        open_ports=findings["open_ports"],
        services=findings["services"],
        vulnerabilities=findings["vulnerabilities"],
        exploits=findings["exploits"],
    )
