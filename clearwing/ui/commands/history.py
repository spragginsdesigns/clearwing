"""History subcommand."""

import json

from rich.markup import escape
from rich.table import Table

from ...data.database import Database
from ...reporting.comparison import compare_findings
from ...reporting.safety import redact_tree


def add_parser(subparsers):
    parser = subparsers.add_parser("history", help="Show scan history")
    parser.add_argument("target", nargs="?", help="Target IP address (optional)")
    parser.add_argument(
        "--compare",
        type=int,
        nargs=2,
        metavar=("BEFORE", "AFTER"),
        help="Compare two saved scan IDs for the target as JSON",
    )
    return parser


def handle(cli, args):
    """Show scan history."""
    db = Database()

    if args.compare:
        result, code = _compare(db, args.target, *args.compare)
        cli.console.out(json.dumps(redact_tree(result), sort_keys=True), highlight=False)
        raise SystemExit(code)

    if args.target:
        history = db.list_scans(args.target)
    else:
        history = db.get_all_targets()

    if not history:
        cli.console.print("[yellow]No scan history found[/yellow]")
        return

    table = Table(title="Scan History")
    table.add_column("Target", style="cyan")
    table.add_column("ID")
    table.add_column("State")
    table.add_column("OS", style="magenta")
    table.add_column("Last Scan", style="green")

    for target in history:
        table.add_row(
            escape(target["ip_address"]),
            f"{target['id']:d}",
            escape(target["scan_state"] or "unknown"),
            escape(target["os"] or "Unknown"),
            escape(target["last_scan"] or "Unknown"),
        )

    cli.console.print(table)


def _compare(db, target, before, after):
    if not target or before >= after:
        return {"error": "Specify a target and two increasing scan IDs"}, 2
    runs = [db.get_target(target, i) for i in (before, after)]
    if not all(runs):
        return {"error": "Both scans must belong to this target"}, 2

    states = [run["scan_state"] or "unknown" for run in runs]
    stages = [db.get_scan_stages(i) for i in (before, after)]
    findings = [db.get_target_findings(i)["vulnerabilities"] for i in (before, after)]
    result = {
        "runs": [before, after],
        "states": states,
        "stages": stages,
        **compare_findings(*findings),
    }
    complete = all(state == "completed" for state in states) and all(
        run.get("vulnerabilities") == "completed" for run in stages
    )
    return result, 0 if complete else 3
