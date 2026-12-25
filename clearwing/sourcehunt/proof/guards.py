"""Rules for when a guard may count against a suspected operation."""

from __future__ import annotations

import re

from .models import Fact, SourceLocation
from .source_index import SourceIndex

_IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
# Values that cannot carry a live identifier: numbers, reserved names, and casts.
_CONSTANT = re.compile(
    r"\b(?:\d\w*|U?INT\d+_MAX|(?:INVALID|SENTINEL|NONE|UNOWNED)[A-Z0-9_]*|"
    r"None|NULL|null|nullptr|undefined|int|unsigned|\w+_t)\b"
)


class GuardScopes:
    """Decide which guards sit in the function that holds a suspected operation.

    A model may refute a candidate with any guard attached to it, and a guard in
    another function, such as one of several callers, does not cover every path.
    When the function of either fact is unknown the guard is left out: that can
    leave a candidate unresolved, but it cannot reject a real one.
    """

    def __init__(self, facts: list[Fact]):
        ranges = [fact for fact in facts if fact.kind == "function_range"]
        self._index = SourceIndex(ranges)
        self._parsed_files = {fact.location.file for fact in ranges if fact.location}
        # Generators compare every guard with every operation.
        self._functions: dict[tuple[str, int, str], str | None] = {}

    def same_function(self, guard: Fact, operation: Fact) -> bool:
        left, right = guard.location, operation.location
        if left is None or right is None or left.file != right.file:
            return False
        function = self._function(left)
        return function is not None and function == self._function(right)

    def _function(self, location: SourceLocation) -> str | None:
        key = (location.file, location.line, location.function)
        if key not in self._functions:
            self._functions[key] = self._find_function(location)
        return self._functions[key]

    def _find_function(self, location: SourceLocation) -> str | None:
        # The line-based name is the last definition seen above the line. It
        # cannot tell apart two methods with one name, or see a function end.
        if location.file in self._parsed_files:
            function = self._index.function_at(location.file, location.line)
            return function.id if function else None
        return location.function or None


def stored_identifiers(write: Fact) -> set[str]:
    """Return the names whose value an assignment stores, or nothing for a constant."""

    value = _CONSTANT.sub(" ", str(write.properties.get("rhs", "")))
    return set(_IDENTIFIER.findall(value))
