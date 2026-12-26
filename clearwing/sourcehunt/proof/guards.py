"""Rules for when a guard may count against a suspected operation."""

from __future__ import annotations

import re
from collections import Counter

from .c_types import unsigned_width
from .models import Candidate, Fact, SourceLocation
from .source_index import SourceIndex

_NAMED_CONSTANT = re.compile(r"(?!NULL$)[A-Z][A-Z0-9_]*")
_RESERVED_NAME = re.compile(r"\b(?:INVALID|SENTINEL|NONE|UNOWNED)[A-Z0-9_]*\b")
_RESERVED_VALUE = re.compile(r"\b(?:0x[fF]{2,16}[uUlL]*|U?INT\d+_MAX)\b")

_SENTINEL = "live_identifier_aliases_reserved_sentinel"
_INJECTION = "untrusted_data_reaches_interpreter_boundary"
_USE_AFTER_RELEASE = "dereference_after_release"
_AUTHORIZATION = "protected_operation_authorization_contrast"
_STATE = "security_state_transition"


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
        self._definitions = Counter(
            (fact.location.file, fact.location.function)
            for fact in facts
            if fact.kind == "function" and fact.location
        )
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
        if location.file in self._parsed_files:
            function = self._index.function_at(location.file, location.line)
            return function.id if function else None
        # The line-based name is the last definition seen above the line, so two
        # methods with one name, as in two Java classes, would count as one.
        if self._definitions[location.file, location.function] > 1:
            return None
        return location.function or None


def holds_at(guard: Fact, operation: Fact) -> bool:
    """Return whether an operation runs only after this guard's test was false.

    The operation must follow the guard in the same block of the same function, and
    the guard's own branch must leave. A guard whose structure is unknown, as in a
    language without a grammar, does not hold anywhere.
    """

    structure = guard.properties.get("structure")
    place = operation.location
    if not structure or guard.location is None or place is None:
        return False
    return (
        guard.location.file == place.file
        and structure["first_line"] <= place.line <= structure["last_line"]
        and not any(start <= place.line <= end for start, end in structure["nested_functions"])
    )


def reserved_values(facts: list[Fact], *, assume_width: bool = True) -> set[int] | None:
    """Return the reserved numbers of a table, or None when they are not known.

    A named sentinel, such as `INVALID_SLICE`, counts with the value the source gives
    it. One missed value is enough to alias, so an unknown name makes all of it unknown.

    C and C++ store `-1` as all ones, but the width of the table is not known here. A
    model may judge that, so `assume_width` takes 16 bits. A mechanical rule may not.
    Elsewhere, as in `[-1] * 8`, it stays -1, which `>= 0xFFFF` lets through.
    """

    found: set[int] = set()
    all_ones = False
    for fact in facts:
        if fact.kind != "sentinel_use":
            continue
        for text in _RESERVED_VALUE.findall(_text(fact)):
            found |= {number for number in [_number(text)] if number is not None}
        for name in _RESERVED_NAME.findall(_text(fact)):
            number = _number(name, fact.properties.get("constants", {}))
            if number is None:
                return None
            found.add(number)
        if "-1" in fact.properties.get("values", []):
            if fact.properties.get("language", "c") in {"c", "cpp"}:
                all_ones = True
            else:
                found.add(-1)
    if not found and all_ones and assume_width:
        return {0xFFFF}
    return found or None


def rejects_reserved(
    guard: Fact, store: Fact, reserved: set[int] | None, *, by_model: bool
) -> bool:
    """Return whether a guard turns away every reserved value of what a store writes.

    The guard must compare exactly the stored expression. `prev.slice_num` is not
    `slice_num`, and a store of `slice_num + 1` is not a store of `slice_num`.

    A model may judge a named limit whose value the source does not give, such as
    `MAX_SLICES`, and whether `==` is enough. A mechanical rule may not: `0x1FFFF`
    is not equal to `0xFFFF` but becomes it in a 16-bit table.
    """

    stored = store.properties.get("stored_value")
    if stored is None:
        return False
    structure = guard.properties.get("structure", {})
    if store.properties.get("language", "c") in {"c", "cpp"}:
        types_fit = _model_accepts_types if by_model else _types_are_known_to_fit
        if not types_fit(store, structure.get("tests", []), reserved):
            return False
    constants = structure.get("constants", {})
    for left, operator, right in structure.get("tests", []):
        if operator.startswith("<"):
            # `limit <= value` is the same test as `value >= limit`. After the flip
            # the value must be on the left, except for `==`, which has no direction.
            left, operator, right = right, operator.replace("<", ">"), left
        equality = operator.startswith("=")
        if equality and not by_model:
            continue
        for value, limit in [(left, right), (right, left)] if equality else [(left, right)]:
            if value != stored:
                continue
            if by_model and _is_unknown_name(limit, constants, equality=equality):
                return True
            number = _number(limit, constants)
            if number is not None and reserved and _covers(operator, number, reserved):
                return True
    return False


def _types_are_known_to_fit(
    store: Fact, _tests: list[list[str]], reserved: set[int] | None
) -> bool:
    """Return whether the C types show that a value below the reserved one stays below it.

    A negative value passes `>= 0xFFFF`, so the value must be unsigned. A wider table
    than the number needs, or a narrower one, means that the number is something else.
    """

    width = unsigned_width(store.properties.get("element_type"))
    unsigned = unsigned_width(store.properties.get("value_type")) is not None
    return bool(unsigned and width and reserved == {2**width - 1})


def _model_accepts_types(store: Fact, tests: list[list[str]], _reserved: set[int] | None) -> bool:
    """Return whether a model may accept a guard on this value.

    Unless the source shows that the value is unsigned, the guard must also turn away
    the negative ones. When nothing declares the name, the type is the model's judgment.
    """

    value_type = store.properties.get("value_type")
    if value_type is None or unsigned_width(value_type) is not None:
        return True
    return [store.properties["stored_value"], "<", "0"] in tests


def guards_by_store(
    stores: list[Fact],
    guards: list[Fact],
    reserved: set[int] | None,
    *,
    by_model: bool = True,
) -> list[tuple[Fact, list[Fact]]]:
    """Pair each store of a live value with the effective guards that hold there.

    A store that the syntax tree does not settle keeps an empty list.
    """

    return [
        (
            store,
            [
                guard
                for guard in guards
                if holds_at(guard, store)
                and rejects_reserved(guard, store, reserved, by_model=by_model)
            ],
        )
        for store in stores
        if not store.properties.get("stores_constant")
    ]


def refutation_gap(candidate: Candidate, facts: list[Fact], cited: set[str]) -> str:
    """Return why the cited facts cannot reject the candidate, or "" when they can.

    Every operation of the candidate needs a cited guard that holds there. Whether
    the guard asks the right question, such as whether `isdigit` is enough before
    `eval`, stays the model's judgment, except for a reserved value.
    """

    own = [fact for fact in facts if fact.id in set(candidate.fact_ids)]
    guards = [fact for fact in own if fact.kind == "guard" and fact.id in cited]
    if not guards:
        return "cites no guard of this candidate"
    if candidate.suspected_mechanism == _SENTINEL:
        pairs = guards_by_store(sentinel_stores(candidate, own), guards, reserved_values(own))
    else:
        pairs = [
            (operation, [guard for guard in guards if _protects(guard, operation, candidate)])
            for operation in _operations(candidate, own)
        ]
    if not pairs:
        return "does not show which operation the guard protects"
    for operation, found in pairs:
        if not found:
            return f"cites no effective guard for the operation at {fact_place(operation)}"
    return ""


def fact_place(fact: Fact) -> str:
    return f"{fact.location.file}:{fact.location.line}" if fact.location else fact.id


def _operations(candidate: Candidate, facts: list[Fact]) -> list[Fact]:
    """Return the candidate's facts that its sinks name: the suspected operations."""

    kinds = {"call", "assignment", "allocation", "memory_access", "memory_write"}
    if candidate.suspected_mechanism == "allocation_access_extent_contrast":
        # Here one sink names the allocation, which comes before any guard.
        kinds = {"memory_write"}
    sinks = {sink.lower() for sink in (*candidate.state_sinks, *candidate.impact_sinks) if sink}
    found: list[Fact] = []
    for fact in facts:
        written = [str(fact.properties.get(key) or "") for key in ("callee", "lhs", "target")]
        if fact.kind in kinds and sinks & {text.lower() for text in (_text(fact), *written)}:
            found.append(fact)
    return found


def _protects(guard: Fact, operation: Fact, candidate: Candidate) -> bool:
    """Return whether a guard holds at an operation and tests something it uses.

    An authorization check tests the caller, which the operation need not mention.
    Any earlier exit passes here, so its relevance is the model's judgment alone. No
    test of a pointer shows that it is still live, so a use after release has no guard.
    """

    mechanism = candidate.suspected_mechanism
    if not holds_at(guard, operation) or mechanism == _USE_AFTER_RELEASE:
        return False
    if mechanism == _AUTHORIZATION:
        return True
    names = set(guard.properties["structure"]["names"])
    if mechanism == _INJECTION:
        # One unchecked input is enough to inject. A test of `form` covers `form['id']`,
        # but one of `form['id']` does not cover `form['expr']`.
        tested = guard.properties["structure"].get("inputs", [])
        arguments = operation.properties.get("argument_names", [])
        return bool(candidate.source_symbols and arguments) and all(
            any(argument == item or argument.startswith(item + "[") for item in tested)
            for argument in arguments
        )
    if mechanism == _STATE:
        # `peer.verified` is about the peer in `peer.state = 2`.
        target = str(operation.properties.get("lhs", "")).replace("->", ".")
        changed = target.rpartition(".")[0].split("[")[0] or target
        return any(name == changed or name.startswith(changed + ".") for name in names)
    return any(_mentions(_text(operation), name) for name in names)


def _mentions(text: str, name: str) -> bool:
    """Return whether code contains a whole name: `n` is not part of `sl.n` or `index`."""

    return re.search(rf"(?<![\w.]){re.escape(name)}(?!\w)", text.replace("->", ".")) is not None


def sentinel_stores(candidate: Candidate, facts: list[Fact]) -> list[Fact]:
    """Return the assignments that write to the candidate's table."""

    return [
        fact
        for fact in facts
        if fact.kind == "assignment"
        and any(sink in str(fact.properties.get("lhs", "")) for sink in candidate.state_sinks)
    ]


def _is_unknown_name(limit: str, constants: dict[str, list[str]], *, equality: bool) -> bool:
    """Return whether a limit is a named constant that the source gives no value for.

    `== NAME` turns away one value, so it helps only when NAME is the reserved value
    itself. `== MAX_SLICES` would still let the reserved value through.
    """

    pattern = _RESERVED_NAME if equality else _NAMED_CONSTANT
    return (
        pattern.fullmatch(limit) is not None and not constants.get(limit) and _number(limit) is None
    )


def _covers(operator: str, limit: int, reserved: set[int]) -> bool:
    """Return whether rejecting `value <operator> limit` rejects every reserved value."""

    # `> 0xFFFF` lets 0xFFFF through, so `>` needs a limit below the reserved value.
    if operator == ">=":
        return all(limit <= value for value in reserved)
    if operator == ">":
        return all(limit < value for value in reserved)
    return all(limit == value for value in reserved)


def _number(text: str, constants: dict[str, list[str]] | None = None) -> int | None:
    """Return the number that a literal or a named constant stands for."""

    values = (constants or {}).get(text)
    if values:
        # A name with two definitions has no known value.
        text = values[0].strip("()") if len(values) == 1 else ""
    named = re.fullmatch(r"(U?)INT(\d+)_MAX", text)
    if named:
        return int(2 ** (int(named.group(2)) - (not named.group(1))) - 1)
    try:
        return int(text.rstrip("uUlL"), 0)
    except ValueError:
        return None


def _text(fact: Fact) -> str:
    return str(fact.properties.get("expression") or fact.properties.get("excerpt") or "")
