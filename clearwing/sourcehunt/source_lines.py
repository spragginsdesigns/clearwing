"""The one definition of a source line that line-numbered facts share.

A line ends at LF, CRLF or a lone CR, which is what Clang counts. Two other
conventions are in reach and both disagree with it:

- ``str.splitlines()`` also breaks at form feed, vertical tab, U+2028 and others.
  Form feeds are common in GNU C sources.
- tree-sitter advances a row only at LF, so it misses a lone CR.
"""

from __future__ import annotations

import re

_LINE_BREAK = re.compile(r"\r\n|\r|\n")
_LONE_CR = re.compile(rb"\r(?!\n)")


def split_source_lines(text: str) -> list[str]:
    """Split like ``str.splitlines()``, but only where a compiler starts a line."""

    lines = _LINE_BREAK.split(text)
    # A final newline ends the last line; it does not start an empty one.
    if not lines[-1]:
        lines.pop()
    return lines


def lone_cr_to_lf(source: bytes) -> bytes:
    """Make tree-sitter count a lone CR as a line. Byte offsets do not change."""

    return _LONE_CR.sub(b"\n", source)
