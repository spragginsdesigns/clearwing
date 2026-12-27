"""Every alias a command module declares must be accepted by the parser."""

from __future__ import annotations

import argparse

import pytest

from clearwing.ui.cli import CLI
from clearwing.ui.commands import ALL_COMMANDS, prestage

DECLARED_ALIASES = [
    (module.__name__.rsplit(".", 1)[-1], alias)
    for module in ALL_COMMANDS
    for alias in getattr(module, "ALIASES", ())
]


def _subcommand_names(parser: argparse.ArgumentParser) -> set[str]:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return set(action.choices)
    raise AssertionError("the CLI parser has no subcommands")


def test_some_aliases_are_declared():
    assert ("setup", "init") in DECLARED_ALIASES
    assert ("prestage", "preload-images") in DECLARED_ALIASES


@pytest.mark.parametrize(("command", "alias"), DECLARED_ALIASES)
def test_declared_alias_is_registered_with_argparse(command, alias):
    names = _subcommand_names(CLI()._create_parser())

    assert command in names
    assert alias in names, f"{command} declares alias {alias!r} but argparse rejects it"


def test_preload_images_runs_the_prestage_handler(monkeypatch):
    calls = []
    monkeypatch.setattr(prestage, "handle", lambda cli, args: calls.append(args))

    CLI().run(["preload-images", "--offline"])

    assert len(calls) == 1
    assert calls[0].command == "preload-images"
    assert calls[0].offline is True
