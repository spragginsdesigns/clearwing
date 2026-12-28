"""Every scan and sourcehunt command shown in the docs must be accepted by the real parser."""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest

from clearwing.ui.cli import CLI

REPO = Path(__file__).resolve().parents[1]
DOC_FILES = ["README.md", "docs/cli.md", "docs/quickstart.md", "docs/new-features.md"]


def _documented_commands() -> list[tuple[str, str]]:
    """Return (doc file, command line) for each example of the commands below."""
    commands = []
    for doc_file in DOC_FILES:
        text = (REPO / doc_file).read_text(encoding="utf-8").replace("\\\n", " ")
        for line in re.findall(
            r"^clearwing (?:scan|report|history|parallel|sourcehunt)\b.*", text, re.MULTILINE
        ):
            commands.append((doc_file, line))
    return commands


def _arguments(command: str) -> list[str]:
    """Split a shell line, dropping "clearwing", comments, redirections and pipes.

    "[--flag]" marks an optional flag, so the brackets go and the flag is checked.
    """
    words = shlex.split(re.split(r"2>&1|\|", command)[0], comments=True)
    return [word.strip("[]") for word in words[1:]]


def test_every_doc_file_has_a_scan_example() -> None:
    """Guard the search above: an example it cannot find is an example nobody checks."""
    files_with_scan = {
        doc for doc, line in _documented_commands() if line.startswith("clearwing scan")
    }

    assert files_with_scan == set(DOC_FILES)


@pytest.mark.parametrize(("doc_file", "command"), _documented_commands())
def test_documented_command_parses(doc_file: str, command: str) -> None:
    # argparse exits on an unknown flag, which would stop pytest's own report short.
    try:
        CLI()._create_parser().parse_args(_arguments(command))
    except SystemExit:
        pytest.fail(f"{doc_file} shows a command the parser rejects: {command}")


def _accepted_flags(command: str, capsys: pytest.CaptureFixture[str]) -> set[str]:
    with pytest.raises(SystemExit):
        CLI()._create_parser().parse_args([command, "--help"])
    return set(re.findall(r"(?<![\w-])--?[a-z][\w-]*", capsys.readouterr().out))


@pytest.mark.parametrize("command", ["scan", "parallel", "sourcehunt"])
def test_flags_listed_in_the_cli_reference_exist(
    command: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """docs/cli.md lists optional flags as "[--flag VALUE]" lines under the command."""
    text = (REPO / "docs/cli.md").read_text(encoding="utf-8")
    synopsis = re.search(rf"^clearwing {command} .*?^```", text, re.MULTILINE | re.DOTALL)
    assert synopsis is not None
    listed = set(re.findall(r"\[(--?[\w-]+)", synopsis.group()))

    assert listed
    assert listed - _accepted_flags(command, capsys) == set()


def test_flags_in_the_sourcehunt_feature_table_exist(capsys: pytest.CaptureFixture[str]) -> None:
    text = (REPO / "docs/new-features.md").read_text(encoding="utf-8")
    table = text.split("### Sourcehunt Enhancements")[1].split("###")[0]
    listed = set(re.findall(r"`(--[\w-]+)", table))

    assert listed
    assert listed - _accepted_flags("sourcehunt", capsys) == set()
