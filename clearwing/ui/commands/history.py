"""History subcommand."""

from rich.markup import escape
from rich.table import Table

from ...data.database import Database


def add_parser(subparsers):
    parser = subparsers.add_parser("history", help="Show scan history")
    parser.add_argument("target", nargs="?", help="Target IP address (optional)")
    return parser


def handle(cli, args):
    """Show scan history."""
    db = Database()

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
            str(target["id"]),
            escape(target["scan_state"] or "unknown"),
            escape(target["os"] or "Unknown"),
            target["last_scan"] or "Unknown",
        )

    cli.console.print(table)
