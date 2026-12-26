"""Read from the syntax tree what an early-exit guard tests and where it holds.

The line-based extractor can say that a line contains `if`. It cannot say which
statements belong to the branch, or which code is reached only after the test was
false. This module answers that for one shape of guard: an `if` whose own branch
leaves, so that the statements after it in the same block run only when the test
was false. It also finds where a tested value may have changed. Any other shape gets
no answer, and no answer means "not established".
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from typing import Any

from ..callgraph import _FUNCTION_DEF_NODE_TYPES

_IFS = {"if_statement", "if_expression"}
_BODIES = {"block", "statement_block", "compound_statement", "statement_list"}
# Nodes whose children run one after another. An `if` below anything else, such as
# an `else` or an `#ifdef`, may not run at all.
_BLOCKS = _BODIES | {"case_statement", "switch_case", "switch_default"}
_EXITS = {
    "return_statement",
    "raise_statement",
    "throw_statement",
    "break_statement",
    "continue_statement",
    "goto_statement",
    "co_return_statement",
    "return_expression",
    "break_expression",
    "continue_expression",
}
_COMMENTS = {"comment", "line_comment", "block_comment"}
# Code in a nested function runs when it is called, not where it is written.
_NESTED_FUNCTIONS = {
    "lambda",
    "lambda_expression",
    "func_literal",
    "closure_expression",
    "generator_function",
    "generator_function_declaration",
    "generator_expression",
}
_LOOPS = {
    "for_statement",
    "while_statement",
    "do_statement",
    "for_in_statement",
    "for_range_loop",
    "for_expression",
    "while_expression",
    "loop_expression",
}
_PLAIN_NAMES = {"identifier", "this", "self"} | {
    "shorthand_property_identifier",
    "shorthand_property_identifier_pattern",
}
_MEMBERS = {"attribute", "member_expression", "field_expression", "selector_expression"}
_SUBSCRIPTS = {"subscript", "subscript_expression", "index_expression"}
# Nodes that hand on the address in one of their parts.
_PASSES_ON = {
    "parenthesized_expression",
    "conditional_expression",
    "cast_expression",
    "binary_expression",
    "expression_list",
}
_COMPARISONS = {"comparison_operator", "binary_expression", "boolean_operator"}
_ASSIGNMENTS = {"assignment", "assignment_expression", "assignment_statement"}
_CALLS = {"call", "call_expression", "new_expression", "macro_invocation"}
# Tokens after which other code may run before this function goes on.
_PAUSES = {"await", "async", "yield", "co_await", "co_yield", "<-"}
# Nodes that run code without a call: `with lock:` waits, and a loop asks for each item.
_RUNS_CODE = {
    "with_clause",
    "for_in_clause",
    "for_in_statement",
    "for_range_loop",
    "range_clause",
    "delete_expression",
    "import_statement",
    "import_from_statement",
    "decorated_definition",
    "class_definition",
    "class_declaration",
    "spread_element",
    "array_pattern",
    "object_pattern",
    "template_substitution",
}
# What holds text that has to be compared as it is written.
_TEXT = {
    "string",
    "template_string",
    "regex",
    "string_literal",
    "raw_string_literal",
    "interpreted_string_literal",
    "char_literal",
    "rune_literal",
}
_ORDERINGS = {">=", ">", "<", "<="}
# A call directly below one of these is the last thing its statement does.
_ENDS_WITH_ITS_CHILD = {
    "expression_statement",
    "return_statement",
    "return_expression",
    "lexical_declaration",
    "variable_declarator",
    "declaration",
    "init_declarator",
    "let_declaration",
    "assignment",
    "assignment_expression",
    "await",
    "await_expression",
}
# Nothing but closing brackets and a comment.
_REST_OF_LINE = re.compile(rb"[\s;)\]}]*(?:(?:#|//)[^\n]*)?(?:\n|$)")
# Each node that gives a name a new value, and the field that holds the name.
# None means the name is a direct child.
_WRITES: dict[str, str | None] = {
    # Python
    "assignment": "left",
    "augmented_assignment": "left",
    "named_expression": "name",
    "as_pattern_target": None,
    "case_pattern": None,
    "delete_statement": None,
    "for_statement": "left",
    "for_in_clause": "left",
    "function_definition": "name",
    "class_definition": "name",
    "import_statement": None,
    "import_from_statement": "name",
    # JavaScript, C and C++
    "assignment_expression": "left",
    "augmented_assignment_expression": "left",
    "update_expression": "argument",
    "variable_declarator": "name",
    "for_in_statement": "left",
    "declaration": "declarator",
    "init_declarator": "declarator",
    "for_range_loop": "declarator",
    "parameter_declaration": "declarator",
    "catch_clause": "parameter",
    "gnu_asm_output_operand": "value",
    # Go
    "assignment_statement": "left",
    "short_var_declaration": "left",
    "var_spec": "name",
    "range_clause": "left",
    "receive_statement": "left",
    "type_switch_statement": "alias",
    "inc_statement": None,
    "dec_statement": None,
    # Rust
    "compound_assignment_expr": "left",
    "let_declaration": "pattern",
    "let_condition": "pattern",
    "match_arm": "pattern",
    "for_expression": "pattern",
}
# Python has no declarations: a name that a function writes is its own.
_DECLARATIONS = {
    "variable_declarator",
    "declaration",
    "for_range_loop",
    "short_var_declaration",
    "var_spec",
    "let_declaration",
    "let_condition",
    "match_arm",
    "for_expression",
}
# A declared name is visible to the end of the innermost of these.
_SCOPES = (
    _BLOCKS
    | _LOOPS
    | _IFS
    | {"match_arm", "expression_case", "default_case", "type_case", "communication_case"}
)
# Parts of a declaration that read names instead of declaring them.
_NOT_DECLARED = {"body", "value", "right", "type", "return_type", "size", "default_value"}

Span = tuple[int, int]


@dataclass(frozen=True)
class _Place:
    """Where a node is, as far as the order of execution matters."""

    function: Span = (-1, -1)  # Bytes of the innermost function or class.
    scope: Span = (-1, -1)  # Bytes in which a name declared here is visible.
    loops: tuple[int, ...] = ()  # First lines of the loops around it, outermost first.
    statement: int = 0  # First line of the statement it belongs to.
    ends_statement: bool = False  # Nothing else in the statement runs after it.


@dataclass(frozen=True)
class _Change:
    """A place where a value may change."""

    path: str  # Such as `n` or `sl.slice_num`.
    offset: int
    last_safe_line: int
    place: _Place
    written: bool = True  # False when only the object behind the name may change.
    by_call: bool = False


def _by_name() -> dict[Any, list[Any]]:
    return defaultdict(list)


@dataclass
class _Changes:
    """Everything in one file that can change a tested value, in source order.

    The lists are kept by the first part of a path: `sl` for `sl.slice_num`.
    """

    named: dict[str, list[_Change]] = field(default_factory=_by_name)
    aliases: dict[str, list[_Change]] = field(default_factory=_by_name)
    # Writes to memory under any name, by what is written: a field name, `[]` or `*`.
    memory: dict[str, list[_Change]] = field(default_factory=_by_name)
    calls: list[_Change] = field(default_factory=list)
    # Where each name that a function declares is visible.
    declared: dict[tuple[str, Span], list[Span]] = field(default_factory=_by_name)
    global_names: set[tuple[str, Span]] = field(default_factory=set)
    # Names that are given an address: `p` in `p = &n`.
    pointers: dict[str, list[_Change]] = field(default_factory=_by_name)
    # C and C++ names that are given a value, which can be the place of an element.
    assigned: dict[str, list[_Change]] = field(default_factory=_by_name)
    # Where JavaScript has a second name for each local: `arguments[0]` or `with (h)`.
    renamed: list[_Change] = field(default_factory=list)
    evals: list[_Change] = field(default_factory=list)  # These can change a local there.
    # `n` can stand for `this->n` in a C++ method, and for `globalThis.n` in JavaScript.
    implicit_this: bool = False
    # In JavaScript `h[key] = 1` can change any field.
    keys_are_fields: bool = False


@dataclass(frozen=True)
class _Read:
    """How a condition reads a name."""

    name: str
    number: bool  # Compared by order, so a call that is given it gets a copy.
    # What a write under another name could change: the fields it goes through, `[]`
    # for an element and `*` for any memory. Empty for a plain variable.
    memory: frozenset[str] = frozenset()
    whole: str = ""  # With the index: `rows[0].size`, where the name is `rows`.


def file_structures(root: Any, language: str) -> dict[int, dict[str, Any]]:
    """Return each understood guard of a parsed file by its line."""

    functions = _NESTED_FUNCTIONS | _FUNCTION_DEF_NODE_TYPES[language]
    ifs: list[tuple[Any, Any, Any, tuple[int, int]]] = []
    if_lines: Counter[int] = Counter()
    labels: list[int] = []
    switch_bodies: set[int] = set()
    function_lines: list[tuple[int, int]] = []
    stack: list[tuple[Any, Any, tuple[int, int] | None]] = [(root, None, None)]
    while stack:
        node, parent, function = stack.pop()
        if node.is_named and node.type in functions:
            function = (node.start_byte, node.end_byte)
            function_lines.append((first_line(node), last_line(node)))
        elif node.type in _IFS:
            if_lines[first_line(node)] += 1
            # Rust wraps an `if` in an expression statement, which adds no condition.
            wrapped = parent is not None and parent.type == "expression_statement"
            statement, block = (parent, parent.parent) if wrapped else (node, parent)
            if function is not None and _runs_in_order(block):
                ifs.append((node, statement, block, function))
        elif node.type == "switch_statement":
            switch_bodies.add(node.child_by_field_name("body").id)
        # `switch` can enter at a `case` in the middle of an inner block.
        elif node.type == "labeled_statement" or (
            node.type == "case_statement" and parent.id not in switch_bodies
        ):
            labels.append(first_line(node))
        stack.extend((child, node, function) for child in node.children)

    labels.sort()
    function_lines.sort()
    changes = _changes(root, language)
    structures: dict[int, dict[str, Any]] = {}
    for node, statement, block, function in ifs:
        line = first_line(node)
        # A guard fact names only its line, so two tests on one line are ambiguous.
        if if_lines[line] > 1 or not _branch_leaves(node) or _line_goes_on(statement):
            continue
        first, last = _lines_after(node, block)
        # A `goto` can enter at a label without passing the test.
        label = bisect_left(labels, first)
        if label < len(labels):
            last = min(last, labels[label] - 1)
        last = _unchanged_until(node, block, function, last, changes)
        if first <= last:
            inside = function_lines[
                bisect_left(function_lines, (first, 0)) : bisect_right(
                    function_lines, (last + 1, 0)
                )
            ]
            condition = node.child_by_field_name("condition")
            structures[line] = {
                "names": sorted(set(read_names(condition))),
                "inputs": sorted(set(read_inputs(condition))),
                "tests": _tests(condition),
                "first_line": first,
                "last_line": last,
                "nested_functions": [list(lines) for lines in inside],
            }
    return structures


def _runs_in_order(block: Any) -> bool:
    """Return whether a node runs the `if` below it as one of its own statements."""

    # After a syntax error the parser guesses where blocks begin and end.
    return block is not None and block.type in _BLOCKS and not block.has_error


def _branch_leaves(node: Any) -> bool:
    """Return whether the branch taken on a true test ends in an exit of its own."""

    statement = node.child_by_field_name("consequence")
    while statement is not None and statement.type not in _EXITS:
        if statement.type not in _BODIES | {"expression_statement"}:
            return False
        inner = [child for child in statement.named_children if child.type not in _COMMENTS]
        statement = inner[-1] if inner else None
    return statement is not None


def _line_goes_on(statement: Any) -> bool:
    """Return whether more code starts on the last line of a guard.

    The rules below compare lines, so they would miss a label, a loop or a nested
    function that starts there.
    """

    after = statement.next_named_sibling
    while after is not None and after.type in _COMMENTS:
        after = after.next_named_sibling
    return after is not None and first_line(after) == last_line(statement)


def _lines_after(node: Any, block: Any) -> tuple[int, int]:
    """Return the lines from the end of the `if` to the last statement of its block."""

    last = last_line(block.named_child(block.named_child_count - 1))
    closing = block.child(block.child_count - 1)
    if closing.type == "}" and first_line(closing) == last:
        last -= 1  # The same line may go on with code outside the block.
    return last_line(node) + 1, last


def _unchanged_until(guard: Any, block: Any, function: Span, last: int, changes: _Changes) -> int:
    """Return the last line on which everything the guard tested has its tested value.

    A change after the guard ends the lines there. If it is in a loop that starts
    after the guard, the lines end before the loop, which can run again.
    """

    condition = guard.child_by_field_name("condition")
    branch_end = guard.child_by_field_name("consequence").end_byte
    reads: dict[str, list[_Read]] = defaultdict(list)
    for read in _reads(condition):
        reads[read.name].append(read)
    for name, found in reads.items():
        named = changes.named.get(_root(name), [])
        private = _is_private(name, guard.start_byte, function, changes)
        memory = {key for read in found for key in read.memory}
        if changes.implicit_this and not private:
            memory |= {"*", name.split(".")[-1]}
        # In `if (n++ >= limit)` the test does not see the value that is stored.
        written_in_test = any(
            change.written and not change.by_call and _overlap(change.path, name)
            for change in _between(named, guard.start_byte, condition.end_byte)
        )
        # A nested function can run at any time, as a goroutine does.
        written_inside = any(
            change.written and change.place.function != function
            for change in _between(named, *function)
            if _overlap(change.path, name)
        )
        # Behind a pointer that was made here is a value with a name of its own.
        aliased = _is_aliased(name, private, function, changes.aliases) or (
            memory and _is_aliased(name, private, function, changes.pointers)
        )
        renamed = private and _between(changes.renamed, *function)
        if written_in_test or written_inside or aliased or renamed:
            return 0
        # After `s = h->slices + i`, a write to `h->slices[i]` changes `s->n`.
        by_element = _is_aliased(name, private, function, changes.assigned)
        if memory and (by_element or changes.keys_are_fields):
            memory.add("[]")
        number = all(read.number for read in found)
        relevant = [
            change
            for change in _between(named, branch_end, block.end_byte)
            if _overlap(change.path, name) and (change.written or not number)
        ]
        # A call changes a local variable only when it is given it. Members,
        # elements and globals can be reached by any code that runs.
        if not private or memory:
            relevant += _between(changes.calls, branch_end, block.end_byte)
        relevant += _between(changes.evals, branch_end, block.end_byte)
        # `p.n = 1` changes `self.n` when both name one object.
        for key in memory:
            relevant += _between(changes.memory[key], branch_end, block.end_byte)
        for change in relevant:
            loops = [line - 1 for line in change.place.loops if line > last_line(guard)]
            last = min([last, change.last_safe_line, *loops])
    return last


def _between(changes: list[_Change], start: int, end: int) -> list[_Change]:
    """Return the changes in a range of bytes, from a list sorted by offset."""

    first = bisect_left(changes, start, key=lambda change: change.offset)
    return changes[first : bisect_left(changes, end, key=lambda change: change.offset)]


def _is_aliased(name: str, private: bool, function: Span, found: dict[str, list[_Change]]) -> bool:
    """Return whether an address is taken of the name, or given to it, before or after."""

    aliases = found.get(_root(name), [])
    if private:
        aliases = _between(aliases, *function)
    return any(_overlap(alias.path, name) for alias in aliases)


def _is_private(name: str, offset: int, function: Span, changes: _Changes) -> bool:
    """Return whether only the function around an offset can give the name a new value.

    It must be a parameter or local of that function, declared where the offset can
    see it.
    """

    root = _root(name)
    if (root, function) in changes.global_names:
        return False
    return any(start <= offset < end for start, end in changes.declared.get((root, function), []))


def _overlap(one: str, other: str) -> bool:
    """Return whether two paths are the same or one is a part of the other."""

    return one == other or one.startswith(other + ".") or other.startswith(one + ".")


def _root(path: str) -> str:
    return path.split(".")[0]


def _changes(root: Any, language: str) -> _Changes:
    """Collect every place that may change a value, and which names are private."""

    found = _Changes(
        implicit_this=language in {"cpp", "javascript"},
        keys_are_fields=language == "javascript",
    )
    functions = _NESTED_FUNCTIONS | _FUNCTION_DEF_NODE_TYPES[language]
    source = root.text
    stack: list[tuple[Any, Any, _Place]] = [(root, None, _Place())]
    while stack:
        node, parent, place = stack.pop()
        place = _place(node, parent, place, functions)
        start = node.start_byte
        # A guard still holds in the last thing a statement does, such as the arguments
        # of the call it protects, when nothing else follows on that line.
        alone = place.ends_statement and _REST_OF_LINE.match(source, node.end_byte)
        safe = last_line(node) if alone else place.statement - 1
        for target in _written_to(node, language):
            for path in _targets(target):
                found.named[_root(path)].append(_Change(path, start, place.statement - 1, place))
            for key in _memory_written(target):
                found.memory[key].append(_Change("", start, safe, place))
        _add_second_names(found, node, place, language)
        for name in _declared(node, language, functions):
            found.declared[name, place.function].append(place.scope)
        if node.type in {"global_statement", "nonlocal_statement"}:
            found.global_names |= {(text_of(name), place.function) for name in node.named_children}
        loops = language == "python" and node.type == "for_statement"
        if node.type in _PAUSES | _RUNS_CODE or loops:
            found.calls.append(_Change("", start, place.statement - 1, place))
        if language == "cpp":
            _add_constructor(found, node, parent, place)
            _add_object(found, node, parent, place)
        if node.type in _CALLS:
            _add_call(found, node, safe, place, language)
        stack.extend((child, node, place) for child in node.children)
    _file_writes_as_memory(found)
    for changes in (
        found.calls,
        *found.named.values(),
        *found.aliases.values(),
        *found.memory.values(),
        *found.pointers.values(),
        *found.assigned.values(),
        found.renamed,
        found.evals,
    ):
        changes.sort(key=lambda change: change.offset)
    return found


def _add_second_names(found: _Changes, node: Any, place: _Place, language: str) -> None:
    """Add the names that a node gives a second name to, or makes a second name of."""

    start = node.start_byte
    for path in _made_reachable(node):
        found.aliases[_root(path)].append(_Change(path, start, 0, place))
    target, value = _assigned(node)
    for path in _targets(target) if value is not None else []:
        change = _Change(path, start, 0, place)
        if _is_address(value):
            found.pointers[_root(path)].append(change)
        if language in {"c", "cpp"}:
            found.assigned[_root(path)].append(change)
    is_arguments = node.type == "identifier" and node.text == b"arguments"
    if language == "javascript" and (is_arguments or node.type == "with_statement"):
        found.renamed.append(_Change("", start, 0, place))
    # `slice\u005fnum = raw` writes to `slice_num`.
    is_name = node.type in _PLAIN_NAMES or node.type == "property_identifier"
    if language == "javascript" and is_name and b"\\" in node.text:
        found.evals.append(_Change("", start, place.statement - 1, place))


def _add_call(found: _Changes, node: Any, safe: int, place: _Place, language: str) -> None:
    """Add what a call may change."""

    start = node.start_byte
    # In C and C++ a call may be a macro, and in Rust a macro looks like one. Both
    # can assign to an argument. C++ can also take it by reference.
    gives_name = language in {"c", "cpp", "rust"}
    found.calls.append(_Change("", start, safe, place))
    function = node.named_child(0)
    if language == "javascript" and function.type == "identifier" and function.text == b"eval":
        found.evals.append(_Change("", start, safe, place))
    for path in _receiver(node):
        found.named[_root(path)].append(_Change(path, start, safe, place, by_call=True))
    for path in call_arguments(node):
        change = _Change(path, start, safe, place, gives_name, by_call=True)
        found.named[_root(path)].append(change)


def _add_constructor(found: _Changes, node: Any, parent: Any, place: _Place) -> None:
    """Add the call that `Writer w(n);` or `Writer{n}` makes in C++."""

    arguments = _constructor_arguments(node, parent)
    if arguments is None:
        return
    last_safe = place.statement - 1
    found.calls.append(_Change("", node.start_byte, last_safe, place))
    for path in arguments:
        found.named[_root(path)].append(_Change(path, node.start_byte, last_safe, place))


def _add_object(found: _Changes, node: Any, parent: Any, place: _Place) -> None:
    """Add the constructor that `Guard g;` calls in C++.

    Its destructor runs at the end of the block. A guard above `Guard g;` has ended by
    then, and one below it holds only inside the block.
    """

    if node.type != "declaration" or parent.type != "compound_statement":
        return
    if node.child_by_field_name("type").type not in {"primitive_type", "sized_type_specifier"}:
        found.calls.append(_Change("", node.start_byte, place.statement - 1, place))


def _file_writes_as_memory(found: _Changes) -> None:
    """Add the writes to a plain name that also change `*p` or `this->n`."""

    for root, changes in found.named.items():
        taken = {alias.place.function for alias in found.aliases.get(root, [])}
        for change in changes:
            if not change.written or change.by_call:
                continue
            private = _is_private(root, change.offset, change.place.function, found)
            # After `p = &n`, `n = 1` changes `*p`, also when `p` was copied since.
            if change.place.function in taken or (taken and not private):
                found.memory["*"].append(change)
            if found.implicit_this and not private:
                found.memory[root].append(change)


def _place(node: Any, parent: Any, place: _Place, functions: set[str]) -> _Place:
    """Return the place of a node from the place of its parent."""

    span = (node.start_byte, node.end_byte)
    if parent is None or parent.type in _BLOCKS or parent.type in {"module", "program"}:
        place = replace(place, statement=first_line(node), ends_statement=True)
    elif parent.type not in _ENDS_WITH_ITS_CHILD or (
        # `rows[n] = refill()` still reads `n` after the call.
        parent.type in _ASSIGNMENTS and parent.child_by_field_name("left").type != "identifier"
    ):
        place = replace(place, ends_statement=False)
    if node.is_named and node.type in functions:
        place = replace(place, function=span, scope=span)
    elif node.type == "class_definition":
        place = replace(place, function=span, scope=span)
    elif node.type in _SCOPES:
        place = replace(place, scope=span)
    if node.type in _LOOPS:
        place = replace(place, loops=(*place.loops, first_line(node)))
    return place


def _written_to(node: Any, language: str) -> list[Any]:
    """Return the parts of a node that name what it writes."""

    if node.type in _WRITES:
        name = _WRITES[node.type]
        return list(node.children_by_field_name(name) if name else node.named_children)
    # C++ `in >> n` reads into `n`. A shift looks the same.
    if language == "cpp" and node.type == "binary_expression" and node.child(1).type == ">>":
        return [node.child_by_field_name("right")]
    return []


def _memory_written(target: Any) -> list[str]:
    """Return what kind of memory a target writes: a field name, `[]` or `*`."""

    keys: list[str] = []
    stack = [target]
    while stack:
        part = stack.pop()
        if part.type in _SUBSCRIPTS:
            keys.append("[]")
        elif part.type in _MEMBERS:
            keys.append(text_of(part.named_child(part.named_child_count - 1)))
        elif part.child_count > 0 and part.child(0).type == "*":
            keys.append("*")
        elif part.type not in _PLAIN_NAMES:
            stack.extend(part.named_children)
    return keys


def _made_reachable(node: Any) -> list[str]:
    """Return the names whose address a node takes, or that a C++ reference stands for."""

    if node.type in {"pointer_expression", "unary_expression"} and node.child(0).type == "&":
        return _targets(node.named_child(0))
    if node.type == "reference_expression" and node.named_child(0).type == "mutable_specifier":
        return _targets(node.child_by_field_name("value"))
    if node.type == "init_declarator" and node.named_child(0).type == "reference_declarator":
        return _targets(node.named_child(0)) + _targets(node.child_by_field_name("value"))
    if node.type == "reference_declarator":
        return _targets(node)
    if node.type == "lambda_expression":
        return _captured_by_reference(node)
    if node.type == "declaration" and _type_text(node) == "decltype(auto)":
        return [name for part in node.named_children[1:] for name in read_names(part)]
    return []


def _type_text(declaration: Any) -> str:
    kind = declaration.child_by_field_name("type")
    return text_of(kind) if kind is not None else ""


def _captured_by_reference(node: Any) -> list[str]:
    """Return the names in `[&n]` and `[&r = n]`, or all that the body of `[&]` reads."""

    captures = node.child_by_field_name("captures")
    names: list[str] = []
    for index, part in enumerate(captures.children if captures else []):
        if part.type == "lambda_capture_initializer" and part.child(0).type == "&":
            names += read_names(part.child_by_field_name("right"))
        elif part.type == "&":
            names.append(text_of(captures.child(index + 1)))
        elif part.type == "lambda_default_capture" and text_of(part) == "&":
            parameters = node.child_by_field_name("declarator")
            own = set(_targets(parameters)) if parameters else set()
            names += set(read_names(node.child_by_field_name("body"))) - own
    return names


def _assigned(node: Any) -> tuple[Any, Any]:
    """Return the target and the value of an assignment or a first value."""

    if node.type in _ASSIGNMENTS | {"short_var_declaration"}:
        target, value = node.child_by_field_name("left"), node.child_by_field_name("right")
    elif node.type in {"init_declarator", "var_spec", "let_declaration"}:
        target, value = node.child(0), node.child_by_field_name("value")
        target = node.child_by_field_name("pattern") or target
    else:
        return None, None
    return target, value


def _is_address(value: Any) -> bool:
    """Return whether a value is an address that is taken here, as in `p = &n`."""

    values = [value]
    while values:
        part = values.pop()
        if _made_reachable(part):
            return True
        if part.type in _PASSES_ON:
            values.extend(part.named_children)
    return False


def _constructor_arguments(node: Any, parent: Any) -> list[str] | None:
    """Return the names that C++ code gives to a constructor, or None.

    `Bump b(n);` is parsed as a function `b` that takes a type `n`.
    """

    if node.type == "compound_literal_expression":  # `Bump{n}`
        return read_names(node.child_by_field_name("value"))
    if parent is None or parent.type != "declaration":
        return None
    if parent.child_by_field_name("type").type in {"primitive_type", "sized_type_specifier"}:
        return None  # `int k(n);` copies `n`.
    if node.type == "function_declarator":
        return [text_of(part) for part in node.child_by_field_name("parameters").named_children]
    value = node.child_by_field_name("value") if node.type == "init_declarator" else None
    if value is not None and value.type in {"argument_list", "initializer_list"}:
        return read_names(value)
    return None


def _declared(node: Any, language: str, functions: set[str]) -> list[str]:
    """Return the names a node declares: its parameters, for a function."""

    if node.type in functions or node.type in _DECLARATIONS:
        # A `static` or `extern` variable is shared with other calls.
        if any(child.type == "storage_class_specifier" for child in node.children):
            return []
        parts = [node]
    elif node.type == "for_in_statement" and node.child_by_field_name("kind") is not None:
        parts = [node.child_by_field_name("left")]
    elif node.type == "range_clause" and any(child.type == ":=" for child in node.children):
        parts = [node.child_by_field_name("left")]
    elif language == "python" and node.type in _WRITES and node.type != "for_in_clause":
        parts = [part for part in _written_to(node, language) if part.type not in _MEMBERS]
    else:
        return []
    names: list[str] = []
    while parts:
        part = parts.pop()
        if part.type in _PLAIN_NAMES:
            names.append(text_of(part))
        elif part.type not in _MEMBERS | _SUBSCRIPTS | {
            "reference_declarator",
            "field_initializer_list",
        }:
            parts.extend(
                child
                for index, child in enumerate(part.children)
                if part.field_name_for_child(index) not in _NOT_DECLARED
            )
    return names


def _receiver(call: Any) -> list[str]:
    """Return the names of the object a call is made on: `sl` for `sl.advance()`."""

    function = call.named_child(0)
    if function.type in _PLAIN_NAMES:
        return []
    return read_names(function.named_child(0) if function.type in _MEMBERS else function)


def call_arguments(call: Any) -> list[str]:
    """Return the names whose values a call is given."""

    return [name for part in call.named_children[1:] for name in read_names(part)]


def _targets(node: Any) -> list[str]:
    """Return the names an assignment target changes: `t` for `t[i]`, both for `a, b`."""

    names: list[str] = []
    stack = [node]
    while stack:
        part = stack.pop()
        if part.type in _PLAIN_NAMES | _MEMBERS | _SUBSCRIPTS:
            names.append(path_of(part))
        elif part.type != "init_declarator":  # Handled as a node of its own.
            stack.extend(part.named_children)
    return names


def read_names(node: Any) -> list[str]:
    """Return the names whose values an expression reads, without called functions."""

    return [read.name for read in _reads(node)]


def read_inputs(node: Any) -> list[str]:
    """Return what an expression reads, with any index: `form['id']` is not `form`."""

    return [read.whole or read.name for read in _reads(node)]


def _reads(node: Any) -> list[_Read]:
    """Return every read of a name in an expression."""

    reads: list[_Read] = []
    direct: frozenset[str] = frozenset()
    stack = [(node, False, direct)]
    while stack:
        part, number, memory = stack.pop()
        if part.type in _CALLS:
            function, *arguments = part.named_children
            stack.extend((argument, False, direct) for argument in arguments)
            if function.type not in _PLAIN_NAMES:
                # `n.isdigit()` reads `n`.
                read = function.named_child(0) if function.type in _MEMBERS else function
                stack.append((read, False, direct))
        elif part.type in _PLAIN_NAMES:
            reads.append(_Read(text_of(part), number, memory))
        elif part.type in _MEMBERS | _SUBSCRIPTS:
            path, whole = path_of(part), text_of(part)
            through = {"*", *path.split(".")[1:]}
            # `rows[i].size` also reads `i`.
            while part.type in _MEMBERS | _SUBSCRIPTS:
                if part.type in _SUBSCRIPTS:
                    through.add("[]")
                    stack.extend((index, True, direct) for index in part.named_children[1:])
                else:
                    through.add(text_of(part.named_child(part.named_child_count - 1)))
                part = part.named_child(0)
            reads.append(_Read(path, number, frozenset(through), whole))
            if part.type not in _PLAIN_NAMES:
                stack.append((part, False, frozenset(through)))
        elif part.type == "keyword_argument":
            stack.append((part.child_by_field_name("value"), number, memory))
        else:
            number = number or any(child.type in _ORDERINGS for child in part.children)
            if part.child_count > 0 and part.child(0).type == "*":
                memory = memory | {"*", "[]"}
            stack.extend((child, number, memory) for child in part.named_children)
    return reads


def _tests(condition: Any) -> list[list[str]]:
    """Return the comparisons that take the branch on their own, as left, operator, right.

    In `a >= 1 or b == 2` each of the two is enough. Under `and` or `not` a true
    comparison does not mean the branch is taken, so those give nothing. Neither
    does a condition with a call. It may change a value that was compared before, and
    a second `ids.pop()` in the store gives another value than the first.
    """

    found: list[list[str]] = []
    if has_call(condition):
        return found
    stack = [condition]
    while stack:
        node = stack.pop()
        if node.type in {"parenthesized_expression", "condition_clause"}:
            stack.extend(node.named_children)
        # `a < b < c` has five children and is not a single comparison.
        elif node.type in _COMPARISONS and node.child_count == 3:
            left, operator, right = node.children
            if operator.type in {"or", "||"}:
                stack.extend((right, left))
            elif operator.type in {">=", ">", "<", "<=", "==", "==="}:
                sides = [text_of(without_parentheses(side)) for side in (left, right)]
                found.append([sides[0], operator.type, sides[1]])
    return found


def has_call(node: Any) -> bool:
    """Return whether other code runs while an expression is evaluated."""

    return node.type in _CALLS | _PAUSES or any(has_call(child) for child in node.children)


def path_of(node: Any) -> str:
    """Return a name as text, up to any index: `h.table` for `h->table[i]`."""

    return text_of(node).split("[")[0]


def without_parentheses(node: Any) -> Any:
    """Return what is inside `((n))`."""

    while node.type == "parenthesized_expression" and node.named_child_count == 1:
        node = node.named_child(0)
    return node


def text_of(node: Any) -> str:
    """Return code without spaces and with `.` for `->`, but strings as they are.

    `h['a b']` and `h['ab']` are two elements.
    """

    source = node.text
    if not any(quote in source for quote in (b"'", b'"', b"`", b"/")):
        return _joined(source)
    parts: list[str] = []
    end = 0
    stack = [node]
    while stack:
        part = stack.pop()
        if part.type in _TEXT:
            start = part.start_byte - node.start_byte
            parts += [_joined(source[end:start]), part.text.decode("utf-8", "replace")]
            end = part.end_byte - node.start_byte
        else:
            stack.extend(reversed(part.children))
    return "".join([*parts, _joined(source[end:])])


def _joined(source: bytes) -> str:
    text = "".join(source.decode("utf-8", "replace").split())
    return text.replace("->", ".").replace("?.", ".")


def first_line(node: Any) -> int:
    return int(node.start_point[0]) + 1


def last_line(node: Any) -> int:
    return int(node.end_point[0]) + 1
