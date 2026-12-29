"""MCP server subcommand."""

from pathlib import Path


def add_parser(subparsers):
    parser = subparsers.add_parser(
        "mcp", help="Start the MCP stdio server for external agents/IDEs"
    )
    parser.add_argument(
        "--sourcehunt-grant",
        type=Path,
        metavar="DIRECTORY",
        help="Opt in to one operator-approved SourceHunt snapshot (disabled by default)",
    )


def handle(cli, args):
    """Start the MCP stdio server."""
    from ...mcp import MCPServer

    server = MCPServer(sourcehunt_grant=args.sourcehunt_grant)
    server.run()
