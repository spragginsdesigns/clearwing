"""A flag that cannot do what it says must stop the command, not be ignored."""

from __future__ import annotations

import argparse
from unittest.mock import MagicMock

import pytest

from clearwing.ui.commands import scan, sourcehunt


def _parser(command):
    parser = argparse.ArgumentParser()
    command.add_parser(parser.add_subparsers())
    return parser


@pytest.mark.parametrize("flag", ["-s", "--stealth"])
def test_scan_refuses_stealth(flag, capsys):
    with pytest.raises(SystemExit) as stopped:
        _parser(scan).parse_args(["scan", "127.0.0.1", flag])
    assert stopped.value.code == 2
    assert flag in capsys.readouterr().err


@pytest.mark.parametrize(
    "options",
    [
        [],
        ["--cve", "CVE-2024-1111", "--patch-commit", "abc123"],
        ["--cve-list", "cves.txt"],
        ["--recent-cves", "--nday-days", "30"],
    ],
)
def test_nday_stops_before_any_model_or_repository_work(options, capsys, monkeypatch, tmp_path):
    def no_model(*_args, **_kwargs):
        raise AssertionError("--nday must stop before a model is set up")

    monkeypatch.setattr("clearwing.providers.resolve_llm_endpoint", no_model)
    monkeypatch.chdir(tmp_path)
    cli = MagicMock()
    cli.config.get_providers_config.return_value = {}
    args = _parser(sourcehunt).parse_args(["sourcehunt", "repo", "--nday", *options])

    with pytest.raises(SystemExit) as stopped:
        sourcehunt.handle(cli, args)

    assert stopped.value.code == 2
    assert "--nday is not supported yet" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []
