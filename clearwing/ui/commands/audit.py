"""Offline audit of exported decisions. Never contact a target."""

import json
from pathlib import Path


def add_parser(subparsers):
    parser = subparsers.add_parser("audit", help="Evaluate local audit records")
    actions = parser.add_subparsers(dest="action", required=True)
    score = actions.add_parser("score", help="Compare decisions against labeled cases")
    score.add_argument("labels", type=Path)
    score.add_argument("reports", type=Path, nargs="+")
    check = actions.add_parser("check", help="Check a local snapshot against an explicit policy")
    check.add_argument("policy", type=Path)
    check.add_argument("snapshot", type=Path)
    verify = actions.add_parser(
        "verify", help="Track policy fixes and regressions across snapshots"
    )
    verify.add_argument("policy", type=Path)
    verify.add_argument("snapshots", type=Path, nargs="+", help="Oldest first, at least two")
    return parser


def _unique(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("Duplicate key")
    return record


def _read(path):
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique)
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("scope"), str)
        or not data["scope"].strip()
    ):
        raise ValueError("Missing scope")
    cases = data.get("cases")
    if not isinstance(cases, dict) or any(not key.strip() for key in cases):
        raise ValueError("Expected named cases")
    return data


def handle(cli, args):
    from clearwing.eval.offline_audit import check, score, verify

    try:
        if args.action == "check":
            result, code = check(_read(args.policy), _read(args.snapshot))
        elif args.action == "verify":
            result, code = verify(_read(args.policy), [_read(path) for path in args.snapshots])
        else:
            result, code = score(_read(args.labels), [_read(path) for path in args.reports])
    except (ValueError, OSError):
        result, code = (
            {"error": "Invalid audit input. Check file roles, case IDs, scope and run order."},
            2,
        )
    cli.console.out(json.dumps(result, sort_keys=True), highlight=False)
    raise SystemExit(code)
