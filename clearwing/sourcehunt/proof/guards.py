"""Rules for when a guard may count against a suspected operation."""

from __future__ import annotations

import re

from .models import Candidate, Fact, SourceLocation
from .source_index import SourceIndex

_IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
# Words in a stored value that are not live identifiers: numbers, reserved names,
# and the type names of casts. A variable called `count_t` is mistaken for a type.
_CONSTANT = re.compile(
    r"\b(?:\d\w*|U?INT\d+_MAX|(?:INVALID|SENTINEL|NONE|UNOWNED)[A-Z0-9_]*|"
    r"None|NULL|null|nullptr|undefined|int|unsigned|\w+_t)\b"
)
_COMPARISON = re.compile(r"([\w.]+)\s*(<=|>=|={2,3}|<|>)\s*([\w.]+)")
_REJECTION = re.compile(r"\b(?:return|raise|throw|goto|break|abort|continue)\b")
# With one of these, the comparison being true does not mean the branch is taken.
_CONDITIONAL = re.compile(r"\b(?:and|not|elif|else|unless)\b|&&|!\s*\(")
_NAMED_CONSTANT = re.compile(r"(?!NULL$)[A-Z][A-Z0-9_]*")
_RESERVED_NAME = re.compile(r"(?:INVALID|SENTINEL|NONE|UNOWNED)[A-Z0-9_]*")
_RESERVED_VALUE = re.compile(r"\b(?:0x[fF]{2,16}[uUlL]*|UINT\d+_MAX)\b")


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


def reserved_values(facts: list[Fact]) -> set[int]:
    """Return the reserved values that sentinel facts spell out as unsigned numbers.

    Without one, as in `memset(table, -1, size)`, assume the 16-bit all-ones value,
    which is wrong for a table of another width. An empty set would be worse: any
    comparison with a number would count as a guard.
    """

    spelled = {
        number
        for fact in facts
        if fact.kind == "sentinel_use"
        for name in _RESERVED_VALUE.findall(_text(fact))
        if (number := _number(name)) is not None
    }
    return spelled or {0xFFFF}


def rejects_reserved(
    guard: Fact, identifiers: set[str], reserved: set[int], *, trust_names: bool
) -> bool:
    """Return whether a guard turns away every reserved value of what a store writes.

    `trust_names` accepts a named limit, such as `MAX_SLICES`, whose value the
    facts do not give. A model may judge one; a mechanical rule may not.
    """

    text = _text(guard).replace("->", ".")
    leaves = guard.properties.get("control_effect") or _REJECTION.search(text)
    if not leaves or not re.search(r"\bif\b", text) or _CONDITIONAL.search(text):
        return False
    for left, operator, right in _COMPARISON.findall(text):
        if operator.startswith("<"):
            # `limit <= value` is the same test as `value >= limit`. After the flip
            # the value must be on the left, except for `==`, which has no direction.
            left, operator, right = right, operator.replace("<", ">"), left
        sides = [(left, right), (right, left)] if operator.startswith("=") else [(left, right)]
        for value, limit in sides:
            if identifiers <= set(_IDENTIFIER.findall(value)) and _covers(
                operator, limit, reserved, trust_names
            ):
                return True
    return False


def guards_by_store(
    stores: list[Fact],
    guards: list[Fact],
    reserved: set[int],
    scopes: GuardScopes,
    *,
    trust_names: bool = True,
) -> list[tuple[Fact, list[Fact]]]:
    """Pair each store of a live value with the effective guards in its function."""

    return [
        (
            store,
            [
                guard
                for guard in guards
                if scopes.same_function(guard, store)
                and rejects_reserved(guard, identifiers, reserved, trust_names=trust_names)
            ],
        )
        for store in stores
        if (identifiers := stored_identifiers(store))
    ]


def stores_left_open(candidate: Candidate, facts: list[Fact], cited: set[str]) -> list[Fact]:
    """Return the stores that a refutation resting on cited guards does not cover.

    Only a sentinel candidate covers stores in several functions. A refutation
    that cites no guard is not checked here.
    """

    own = [fact for fact in facts if fact.id in set(candidate.fact_ids)]
    guards = [fact for fact in own if fact.kind == "guard" and fact.id in cited]
    if candidate.suspected_mechanism != "live_identifier_aliases_reserved_sentinel" or not guards:
        return []
    pairs = guards_by_store(
        sentinel_stores(candidate, own), guards, reserved_values(own), GuardScopes(facts)
    )
    return [store for store, found in pairs if not found]


def sentinel_stores(candidate: Candidate, facts: list[Fact]) -> list[Fact]:
    """Return the assignments that write to the candidate's table."""

    return [
        fact
        for fact in facts
        if fact.kind == "assignment"
        and any(sink in str(fact.properties.get("lhs", "")) for sink in candidate.state_sinks)
    ]


def _covers(operator: str, limit: str, reserved: set[int], trust_names: bool) -> bool:
    """Return whether rejecting `value <operator> limit` rejects every reserved value."""

    number = _number(limit)
    if number is None:
        # `== NAME` turns away one value, so it helps only when NAME is the reserved
        # value itself. `== MAX_SLICES` would still let the reserved value through.
        trusted = _RESERVED_NAME if operator.startswith("=") else _NAMED_CONSTANT
        return trust_names and trusted.fullmatch(limit) is not None
    # A table can have several reserved values and one missed value is enough to alias.
    # `> 0xFFFF` lets 0xFFFF through, so `>` needs a limit below the reserved value.
    if operator == ">=":
        return all(number <= value for value in reserved)
    if operator == ">":
        return all(number < value for value in reserved)
    return all(number == value for value in reserved)


def _number(text: str) -> int | None:
    named = re.fullmatch(r"UINT(\d+)_MAX", text)
    if named:
        return 2 ** int(named.group(1)) - 1
    try:
        return int(text.rstrip("uUlL"), 0)
    except ValueError:
        return None


def _text(fact: Fact) -> str:
    return str(fact.properties.get("expression") or fact.properties.get("excerpt") or "")
