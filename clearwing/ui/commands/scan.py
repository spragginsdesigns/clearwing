"""Scan subcommand."""

import asyncio
import logging
import sqlite3
from typing import Any

from rich.markup import escape
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn

from ...core import ScanConfig
from ...reporting.report_generator import ReportGenerator


def add_parser(subparsers):
    parser = subparsers.add_parser("scan", help="Scan a target for vulnerabilities")
    parser.add_argument("target", help="Target IP address or hostname")
    parser.add_argument("-p", "--ports", help="Ports to scan (e.g., 22,80,443 or 1-1024)")
    parser.add_argument(
        "-t", "--threads", type=int, default=100, help="Number of concurrent threads"
    )
    parser.add_argument(
        "-s", "--stealth", action="store_true", help="Accepted, but has no effect yet"
    )
    parser.add_argument("-e", "--exploit", action="store_true", help="Attempt exploitation")
    parser.add_argument("-o", "--output", help="Output file for report")
    parser.add_argument(
        "-f",
        "--format",
        choices=["text", "json", "html", "markdown"],
        default="text",
        help="Report format",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="Show debug messages on stderr"
    )
    return parser


def handle(cli, args):
    """Run a scan."""
    if args.verbose:
        _show_debug_messages()

    cli.console.print(Panel.fit(f"[bold blue]Scanning target: {escape(args.target)}[/bold blue]"))

    # Parse ports
    ports = None
    if args.ports:
        ports = _parse_ports(args.ports)

    scan_config = ScanConfig(
        target=args.target,
        ports=ports,
        threads=args.threads,
        stealth_mode=args.stealth,
        exploit=args.exploit,
        verbose=args.verbose,
    )

    # escape(): text from the target may hold "[...]", which Rich reads as markup.
    cli.engine.register_callback(
        "on_port_found",
        lambda target, port: cli.console.print(
            f"[green]+[/green] Port {port['port']:d}/{escape(str(port['protocol']))} open - "
            f"{escape(str(port['service']))}"
        ),
    )
    cli.engine.register_callback(
        "on_vulnerability_found",
        lambda target, vuln: cli.console.print(
            f"[yellow]![/yellow] {escape(str(vuln.get('cve')))} - "
            f"{escape(str(vuln.get('description', 'N/A')))}"
        ),
    )
    cli.engine.register_callback("on_scan_complete", lambda result: _on_scan_complete(cli, result))

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        console=cli.console,
    ) as progress:
        task = progress.add_task("[cyan]Scanning...", total=None)

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(cli.engine.scan(args.target, scan_config))
        finally:
            loop.close()

        progress.update(task, completed=True)

    report = cli.engine.get_report(args.format)
    # out(), not print(): print() wraps long lines, which breaks JSON, and raises
    # on scan text such as "[/etc/passwd]" that looks like a Rich closing tag.
    cli.console.out(report, highlight=False)

    # Every scan is stored, and before the file is written, so a bad output path
    # does not lose it. A database that cannot be written, such as one in a
    # read-only folder, must not lose the report either.
    try:
        cli.engine.save_results()
    except (OSError, sqlite3.OperationalError) as error:
        cli.console.print(
            f"[yellow]Warning: scan not stored in the database: {escape(str(error))}[/yellow]"
        )

    if args.output:
        ReportGenerator().save(cli.engine.scan_result, args.output, args.format)
        cli.console.print(f"[green]Report saved to {escape(args.output)}[/green]")


def _show_debug_messages() -> None:
    """Send the debug messages of Clearwing's own modules to stderr.

    Not logging.basicConfig(): the engine's "Clearwing" logger already prints to
    stdout, so a handler on the root logger would show its messages twice.
    """
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    logger = logging.getLogger("clearwing")
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)


def _parse_ports(ports_str: str) -> list:
    ports = []
    for part in ports_str.split(","):
        if "-" in part:
            start, end = map(int, part.split("-"))
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(part))
    return ports


def _on_scan_complete(cli, result: Any) -> None:
    cli.console.print("\n[bold green]Scan completed![/bold green]")
    cli.console.print(f"  Open Ports: {len(result.open_ports)}")
    cli.console.print(f"  Vulnerabilities: {len(result.vulnerabilities)}")
    cli.console.print(
        f"  Successful Exploits: {sum(1 for e in result.exploits if e.get('success'))}"
    )
