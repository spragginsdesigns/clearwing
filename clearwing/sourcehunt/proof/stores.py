"""Read from the syntax tree what is written to a table, and what a name stands for.

The line-based extractor misses writes: `if (x) t[i] = n;`, `t[i] += n`, a second
statement on a line, or a write through another name. One missed write is enough to
store a reserved value, so a table is `settled` only when every place that uses it
is one of the few uses listed here. Anything else leaves it open.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..callgraph import CallGraphBuilder
from .c_types import (
    DeclaredTypes,
    Variable,
    is_number,
    is_plain,
    returns_a_copy,
    scopes_of,
    variable_of,
)
from .guard_structure import (
    _ASSIGNMENTS,
    _CALLS,
    _MEMBERS,
    _SUBSCRIPTS,
    _TEXT,
    _targets,
    _written_to,
    file_structures,
    first_line,
    has_call,
    read_inputs,
    text_of,
    without_parentheses,
)

_NAMES = {
    "identifier",
    "field_identifier",
    "property_identifier",
    "shorthand_property_identifier",
    "shorthand_property_identifier_pattern",
}
# Nodes that give a name its first value, with the fields for both.
_DECLARATORS = {
    "variable_declarator": ("name", "value"),
    "init_declarator": ("declarator", "value"),
    "let_declaration": ("pattern", "value"),
    "short_var_declaration": ("left", "right"),
    "var_spec": ("name", "value"),
    "const_spec": ("name", "value"),
    "const_item": ("name", "value"),
    "preproc_def": ("name", "value"),
    "enumerator": ("name", "value"),
}
_SIDES = ("left", "right")  # The same for an assignment.
# A name directly below one of these is declared, not used.
_DECLARES = {
    "declaration",
    "field_declaration",
    "parameter_declaration",
    "parameter",
    "parameters",
    "typed_parameter",
    "formal_parameters",
    "global_statement",
}
# `t[i] == n`, `t[i] + 1`, `return t[i]` and `other[t[i]]` only read an element.
_ELEMENT_READS = _SUBSCRIPTS | {
    "comparison_operator",
    "binary_expression",
    "binary_operator",
    "return_statement",
    "return_expression",
}
_RETURNS = {"return_statement", "return_expression"}
_FUNCTIONS = {"function_definition", "lambda_expression"}
_C_FAMILY = {"c", "cpp"}
# Python and JavaScript that can reach a table by a name that is computed.
_REACHES_ANY = {
    "globals",
    "locals",
    "vars",
    "exec",
    "eval",
    "__dict__",
    "__getattribute__",
    "attrgetter",
    "getmembers",
    "Reflect",
    "Function",
}
_REACHES_NAMED = {"getattr", "setattr", "delattr"}
_CHANGES_OBJECT = {"Object.assign", "Object.defineProperty", "Object.defineProperties"}
_LISTS_OBJECT = {"Object.values", "Object.entries"}
_LONGEST_NAME = 200
_CONSTANT_NAME = re.compile(r"(?!NULL$)[A-Z][A-Z0-9_]*")
# Names that hold no live value.
_RESERVED = re.compile(r"U?INT\d+_MAX|(?:INVALID|SENTINEL|NONE|UNOWNED)[A-Z0-9_]*|NULL|undefined")

# Files that describe the code, by extension and by name.
_DOCUMENT_SUFFIXES = {".md", ".rst", ".adoc"}
_DOCUMENT_NAMES = {"readme", "changelog", "license", "copying", "authors", "notice"}

Place = tuple[str, int]
# A node with the chain of nodes above it.
Chain = tuple[Any, Any]


@dataclass(frozen=True)
class Store:
    """One plain assignment to a table or a variable."""

    table: str
    value: str | None  # None for a C or C++ value that is computed.
    constant: bool
    language: str


@dataclass
class SyntaxFacts:
    """What the syntax trees add to the line-based facts, by file and line."""

    guards: dict[Place, dict[str, Any]] = field(default_factory=dict)
    stores: dict[Place, Store] = field(default_factory=dict)
    arguments: dict[Place, set[str]] = field(default_factory=lambda: defaultdict(set))
    open_tables: set[str] = field(default_factory=set)
    # A name with two values, or one that is not a number, has no known value.
    constants: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    types: DeclaredTypes = field(default_factory=DeclaredTypes)
    # Tables with an element that a Python or JavaScript function returns.
    returned: set[str] = field(default_factory=set)
    # For each table, whether each constant it is given shows that it holds numbers.
    elements: dict[str, set[bool]] = field(default_factory=lambda: defaultdict(set))
    # The value and the element of each C or C++ store.
    typed: dict[Place, tuple[Variable | None, Variable | None]] = field(default_factory=dict)
    # Parts of names that a C macro puts together, as in `slice_##x`.
    pasted: set[str] = field(default_factory=set)
    # The languages with code that can reach any table by a computed name.
    reaching: set[str] = field(default_factory=set)
    # What JavaScript uses a computed key on: the file and `x` in `x[k]`, or "".
    keyed: set[tuple[str, str]] = field(default_factory=set)
    # The file and the name of each table that is given a constant with only numbers.
    numbers: set[tuple[str, str]] = field(default_factory=set)
    # JavaScript names that belong to an object, and those declared as a variable.
    properties: set[str] = field(default_factory=set)
    variables: set[str] = field(default_factory=set)

    def open_words(self, words: set[str]) -> None:
        """Take every word as a use of a table and as a declaration."""

        self.open_tables |= words
        self.types.words |= words

    def open_file(self, path: Path) -> None:
        """Take every word of a file that is not parsed as a use and a declaration."""

        words = _words(path)
        self.open_words(words)
        self.types.unread |= words

    def types_at(self, place: Place) -> dict[str, str]:
        """Return the declared types that are known for a C or C++ store."""

        value, element = self.typed.get(place, (None, None))
        types = {"value_type": self.types.of(value), "element_type": self.types.of(element)}
        return {key: name for key, name in types.items() if name is not None}

    def values_of(self, names: Iterable[str]) -> dict[str, list[str]]:
        """Return what the source defines each of the names as."""

        return {name: sorted(self.constants[name]) for name in names if name in self.constants}


def read_syntax(
    root: Path, paths: list[Path], errors: list[dict[str, Any]] | None = None
) -> SyntaxFacts:
    """Read every file that has a grammar.

    A file that fails is reported and does not stop the others. Its stores are not
    known, and neither are those of a file without a grammar, so every table that
    such a file names is open. Documentation is left out unless C or C++ includes it.
    """

    builder = CallGraphBuilder()
    facts = SyntaxFacts()
    documents = {path for path in paths if _is_document(path)}
    # The documents come last, when every `#include` is known.
    for path in sorted(paths, key=documents.__contains__):
        if path in documents and path.name.lower() not in facts.types.included:
            continue
        relative = path.relative_to(root).as_posix()
        try:
            language, tree = _parse(builder, path)
            if language is None or tree is None:
                facts.open_file(path)
                continue
            if path.suffix.lower() == ".h" and tree.root_node.has_error:
                facts.open_words(_words(path))
            guards = file_structures(tree.root_node, language)
            _read_names(tree.root_node, relative, language, facts)
        except Exception as exc:
            if errors is None:
                raise
            errors.append({"file": relative, "stage": "tree_sitter_guards", "reason": str(exc)})
            if not isinstance(exc, OSError):
                facts.open_file(path)
            continue
        facts.guards.update({(relative, line): guard for line, guard in guards.items()})
    # In Python and JavaScript a returned element can be a list that the caller changes.
    facts.open_tables |= {name for name in facts.returned if facts.elements[name] != {True}}
    facts.open_tables |= _reached(facts)
    return facts


def _reached(facts: SyntaxFacts) -> set[str]:
    """Return the tables that code in any file can reach by a name it puts together.

    In JavaScript `x[k]` can be any property of `x`, unless the same file shows that
    `x` is itself a table of numbers. Only a `let`, a `const` or a parameter that is
    not also a property or an export is out of its reach.
    """

    by_key = any(
        (file, name) not in facts.numbers or facts.elements[name] != {True}
        for file, name in facts.keyed
    )
    return {
        store.table
        for store in facts.stores.values()
        if store.language in facts.reaching
        or any(part in store.table for part in facts.pasted)
        or (
            by_key
            and store.language == "javascript"
            and (store.table in facts.properties or store.table not in facts.variables)
        )
    }


def _is_document(path: Path) -> bool:
    """Return whether a file is prose, in which a word is not a use or a declaration.

    `LICENSE` and `LICENSE.txt` are prose, but `license.vue` is code.
    """

    suffix = path.suffix.lower()
    named = path.stem.lower() in _DOCUMENT_NAMES and suffix in {"", ".txt"}
    return named or suffix in _DOCUMENT_SUFFIXES


def _parse(builder: CallGraphBuilder, path: Path) -> tuple[str | None, Any]:
    """Return the language and the tree of a file, or None for each without a grammar.

    A `.h` file can hold C or C++. It is read as C++, which has more ways to give a
    value a second name, unless only C can parse it.
    """

    language = builder.language_of(str(path))
    parsed = builder.parse_file(str(path), language) if language else None
    if language is None or parsed is None:
        return None, None
    if path.suffix.lower() == ".h" and builder.language_of("header.hpp"):
        as_cpp = builder.parse_file(str(path), "cpp")
        if as_cpp and (parsed[1].root_node.has_error or not as_cpp[1].root_node.has_error):
            return "cpp", as_cpp[1]
    return language, parsed[1]


def _words(path: Path) -> set[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    return set(re.findall(r"\w+", text.replace("\0", "")))  # UTF-16 has a zero in each letter.


def _read_names(root: Any, file: str, language: str, facts: SyntaxFacts) -> None:
    """Add the stores, open tables, constants, types and call arguments of one file."""

    lines: Counter[int] = Counter()
    stack: list[Chain] = [(root, None)]
    while stack:
        chain = stack.pop()
        node = chain[0]
        if language in _C_FAMILY:
            facts.types.add(node, chain, file, language)
        elif language in {"python", "javascript"}:
            facts.open_tables |= _named_in_text(chain)
            if _reaches_any(node):
                facts.reaching.add(language)
        if language == "javascript":
            facts.keyed |= {(file, name) for name in _computed_keys(chain)}
            _add_owner(chain, facts)
        facts.constants.update(_unread_constants(node, language))
        if node.type in _CALLS and node.named_child_count > 1:
            place = (file, first_line(node.named_child(1)))
            for argument in node.named_children[1:]:
                facts.arguments[place].update(read_inputs(argument))
            # No guard has tested what another call returns, so this name matches none.
            if any(has_call(argument) for argument in node.named_children[1:]):
                facts.arguments[place].add("()")
        elif node.type in _DECLARATORS or node.type in _ASSIGNMENTS:
            name, value = _DECLARATORS.get(node.type, _SIDES)
            left, right = node.child_by_field_name(name), node.child_by_field_name(value)
            if left is not None and _CONSTANT_NAME.fullmatch(text_of(left)):
                facts.constants[text_of(left)].add(text_of(right) if right else "")
        elif node.type == "preproc_arg":  # A macro body is text, and it may be a store.
            text = node.text.decode("utf-8", "replace")
            facts.open_words(set(re.findall(r"\w+", text)))
            facts.pasted |= _pasted_parts(text, chain[1][0].child_by_field_name("parameters"))
        elif node.type == "type_identifier" and language == "cpp":
            # `View v(table);` is parsed as a function that takes a type `table`.
            facts.open_tables.add(text_of(node))
        elif node.type in _NAMES:
            _read_name(chain, file, language, facts, lines)
        stack.extend((child, chain) for child in node.children)


def _pasted_parts(body: str, parameters: Any) -> set[str]:
    """Return the fixed parts of the names that a macro puts together.

    These are `slice_` in `slice_##x` and `_table_` in `x##_table_##y`, without `x`.
    """

    parts = re.findall(r"\w+(?=\s*##)", body) + re.findall(r"##\s*(\w+)", body)
    names = {text_of(name) for name in parameters.named_children} if parameters else set()
    return set(parts) - names


def _named_in_text(chain: Chain) -> set[str]:
    """Return the words of a Python or JavaScript string, which may name a table.

    `globals()['state_table']` and `self['state_table']` do. A docstring does not.
    """

    node, above = chain
    if node.type not in _TEXT or above[0].type == "expression_statement":
        return set()
    return set(re.findall(r"\w+", text_of(node)))


def _reaches_any(node: Any) -> bool:
    """Return whether Python or JavaScript code can reach a table by a computed name.

    A JavaScript name can be written with an escape, as in `slice\\u005ftable`.
    """

    if node.type in _NAMES:
        return text_of(node) in _REACHES_ANY or b"\\" in node.text
    if node.type == "with_statement":
        return bool(node.child(1).type == "parenthesized_expression")  # Only JavaScript.
    if node.type not in _CALLS:
        return False
    called, arguments = node.named_child(0), node.named_child(1)
    if called.end_byte - called.start_byte > _LONGEST_NAME:  # Do not copy a long chain.
        return False
    function = text_of(called)
    if function in _REACHES_NAMED:
        given = arguments.named_children
        return len(given) < 2 or not _is_literal(given[1])
    return function in _CHANGES_OBJECT


def _is_literal(key: Any) -> bool:
    """Return whether a key is a number or a string in which every name can be read."""

    if key is None or key.type not in {"number", "string", "template_string"}:
        return False
    computed = {"interpolation", "template_substitution", "escape_sequence"}
    parts = [part for child in key.children for part in (child, *child.children)]
    return not any(part.type in computed for part in parts)


def _computed_keys(chain: Chain) -> set[str]:
    """Return what JavaScript uses a computed key on: `x` for `x[k]` and `h.x[k]`.

    It is "" for `this[k]`, `x[j][k]`, `Object.values(x)` and `const {[k]: t} = x`.
    """

    node, above = chain
    if node.type == "subscript_expression" and not _is_literal(node.child_by_field_name("index")):
        table = node.named_child(0)
        if table.type == "member_expression":
            table = table.child_by_field_name("property")
        return {text_of(table) if table.type in _NAMES else ""}
    in_pattern = node.type == "computed_property_name" and above[0].type == "pair_pattern"
    short = node.type == "member_expression" and node.end_byte - node.start_byte < _LONGEST_NAME
    return {""} if in_pattern or (short and text_of(node) in _LISTS_OBJECT) else set()


def _add_owner(chain: Chain, facts: SyntaxFacts) -> None:
    """Record whether a JavaScript name is a property of an object or a variable.

    An export is a property of its module, and a `var` can be one of `globalThis`.
    """

    node, above = chain
    if node.type == "property_identifier":
        facts.properties.add(text_of(node))
    elif node.type == "identifier" and above[0].type == "formal_parameters":
        facts.variables.add(text_of(node))
    elif node.type == "identifier" and above[0].type == "variable_declarator":
        declaration, further = above[1]
        private = (
            declaration.type == "lexical_declaration" and further[0].type != "export_statement"
        )
        if node == above[0].child_by_field_name("name"):
            (facts.variables if private else facts.properties).add(text_of(node))


def _unread_constants(node: Any, language: str) -> dict[str, set[str]]:
    """Return the named limits that a node gives a value in a way that is not read.

    In `MAX_COUNT, B = 0x20000, 1` the source gives a value, so a model may not take
    `MAX_COUNT` for a name without one. An import or `extern` gives no value.
    """

    if node.type in {"declaration", "import_statement", "import_from_statement"}:
        return {}
    plain = node.type in _DECLARATORS or node.type in _ASSIGNMENTS
    return {
        name: {""}  # Not a number.
        for target in _written_to(node, language)
        for name in _targets(target)
        if _CONSTANT_NAME.fullmatch(name) and not (plain and text_of(target) == name)
    }


def _read_name(
    chain: Chain, file: str, language: str, facts: SyntaxFacts, lines: Counter[int]
) -> None:
    """Add the store that a name is the target of, or open the table it may be."""

    name = text_of(chain[0])
    store = _store(chain)
    if store is None:
        if not _is_harmless(chain):
            facts.open_tables.add(name)
        elif _is_returned(chain) and language in {"python", "javascript"}:
            facts.returned.add(name)
        elif _is_returned(chain) and language in _C_FAMILY and not _returns_a_copy(chain):
            facts.open_tables.add(name)
        return
    statement, target, value = store
    place = (file, first_line(statement))
    lines[place[1]] += 1
    # A fact names only its line, so two stores on one line are ambiguous.
    if lines[place[1]] > 1:
        facts.open_tables |= {name, facts.stores[place].table}
        return
    constant = _is_constant(value)
    value = without_parentheses(value)
    computed = language in _C_FAMILY and not constant and not is_plain(value)
    facts.stores[place] = Store(name, None if computed else text_of(value), constant, language)
    if constant and text_of(value) not in {"None", "null"}:
        facts.elements[name].add(_holds_numbers(value))
        if _holds_numbers(value):
            facts.numbers.add((file, name))
    if language in _C_FAMILY:
        scopes = scopes_of(chain, file)
        facts.typed[place] = (
            variable_of(value, scopes, file),
            variable_of(target, scopes, file),
        )


def _whole_path(chain: Chain) -> Chain:
    """Climb from the last name of a path to the path: from `t` to `h->t`."""

    while chain[1] and chain[1][0].type in _MEMBERS and chain[1][0].named_child(0) != chain[0]:
        chain = chain[1]
    return chain


def _element(chain: Chain) -> Chain | None:
    """Climb from a table to its element, or return None when it is not indexed."""

    element = None
    while chain[1] and chain[1][0].type in _SUBSCRIPTS and chain[1][0].named_child(0) == chain[0]:
        chain = element = chain[1]
    return element


def _is_returned(chain: Chain) -> bool:
    """Return whether a function returns an element: `return t[i]`."""

    element = _element(_whole_path(chain))
    return element is not None and element[1][0].type in _RETURNS


def _returns_a_copy(chain: Chain) -> bool:
    """Return whether the C or C++ function around a node returns a plain number."""

    while chain and chain[0].type not in _FUNCTIONS:
        chain = chain[1]
    return bool(chain) and returns_a_copy(chain[0])


def _store(chain: Chain) -> tuple[Any, Any, Any] | None:
    """Return the statement, target and value of `t[i] = value` or `t = value`.

    An index with a call, as in `t[take()]`, can change the value before it is stored.
    In `t[i][j] = value` the element `t[i]` is a row, which can have another name.
    """

    target = _whole_path(chain)
    element = _element(target)
    if element and element[0].named_child(0) != target[0]:
        return None
    target = element or target
    if target[1] and target[1][0].type == "expression_list":  # Go wraps both sides.
        target = target[1]
        if target[0].named_child_count > 1:
            return None
    while target[1] and target[1][0].type in {"array_declarator", "pointer_declarator"}:
        target = target[1]
    parent = target[1][0] if target[1] else None
    if parent is None or has_call(target[0]):
        return None
    if parent.type in _ASSIGNMENTS and any(child.type == "=" for child in parent.children):
        left, value = parent.child_by_field_name("left"), parent.child_by_field_name("right")
    elif parent.type in _DECLARATORS:
        left, value = (parent.child_by_field_name(name) for name in _DECLARATORS[parent.type])
    else:
        return None
    return (parent, left, value) if left == target[0] and value is not None else None


def _is_harmless(chain: Chain) -> bool:
    """Return whether a use of a name can neither write to it nor give it another name."""

    chain = _whole_path(chain)
    element = _element(chain)
    if element:
        node, (above, further) = element
        if any(child.type in {"slice", "slice_expression"} for child in node.children):
            return False  # A slice may share the memory of the table.
        if above.type == "expression_list":  # Go wraps both sides.
            node, (above, _further) = above, further
        # C++ `in >> t[i]` writes, and in `int &r = t[i]` the element gets another name.
        if any(child.type in {">>", "reference_declarator"} for child in above.children):
            return False
        if above.type == "init_declarator" and not _copies(above, further[0]):
            return False
        if above.type in _DECLARATORS or above.type in _ASSIGNMENTS:
            _name, value = _DECLARATORS.get(above.type, _SIDES)
            return bool(above.child_by_field_name(value) == node)
        return above.type in _ELEMENT_READS
    while chain[1] and chain[1][0].type in {
        "array_declarator",
        "pointer_declarator",
        "parenthesized_expression",
    }:
        chain = chain[1]
    if chain[1] is None:
        return False
    node, (above, further) = chain
    if above.type in _DECLARES or above.type == "sizeof_expression":
        return True
    if above.type in _DECLARATORS:
        return bool(above.child_by_field_name(_DECLARATORS[above.type][0]) == node)
    if above.type in {"argument_list", "arguments"}:
        function, given = text_of(further[0].named_child(0)), above.named_children
        filled = function == "memset" and len(given) == 3 and _is_constant(given[1])
        return function == "len" or (filled and given[0] == node)
    if above.type in _MEMBERS:
        member = text_of(above.named_child(above.named_child_count - 1))
        call = further[0] if further else above
        filled = member == "fill" and call.type in _CALLS and _is_constant(call.named_child(1))
        return member in {"length", "len"} or filled
    return False


def _copies(declarator: Any, declaration: Any) -> bool:
    """Return whether `uint16_t n = t[i]` copies the element, as a number.

    `uint16_t *row = t[i]` and `uref r = t[i]` can give it a second name.
    """

    kind = declaration.child_by_field_name("type")
    is_name = declarator.child_by_field_name("declarator").type == "identifier"
    return is_name and kind is not None and (text_of(kind) == "auto" or is_number(text_of(kind)))


def _is_constant(value: Any) -> bool:
    """Return whether a stored value holds no live value, so that no guard is needed.

    In a new table such as `[0xFFFF] * SIZE` or `new Array(SIZE).fill(0xFFFF)` the name
    is a size, not a value in the table. A `Uint16Array` is left out: it cuts each
    number to its width, so that -1 and 0x1FFFF are stored as 0xFFFF.
    """

    if value.type == "binary_operator" and value.child(1).type == "*":
        return value.child(0).type == "list" and _is_constant(value.child(0))
    if value.type in _CALLS:
        function = value.named_child(0)
        return (
            function.type in _MEMBERS
            and function.named_child(0).type == "new_expression"
            and text_of(function.named_child(1)) == "fill"
            and text_of(function.named_child(0).named_child(0)) == "Array"
            and _is_constant(value.named_child(1))
        )
    if value.named_children:
        return all(_is_constant(child) for child in value.named_children)
    text = text_of(value)
    return (
        _is_number(value)
        or value.type.startswith("string")
        or value.type in {"primitive_type", "type_identifier"}  # The type of a cast.
        or text in {"[]", "{}", "None", "null", "nullptr", "true", "false", "True", "False"}
        or _RESERVED.fullmatch(text) is not None
    )


def _is_number(value: Any) -> bool:
    return text_of(value).lstrip("-")[:1].isdigit()


def _holds_numbers(value: Any) -> bool:
    """Return whether a constant shows that the elements of its table are numbers."""

    if value.type == "binary_operator":  # `[0xFFFF] * 8`
        value = value.child(0)
    elif value.type in _CALLS:  # `new Array(8).fill(0xFFFF)`
        value = value.named_child(1)
    parts = value.named_children or [value]
    return all(_is_number(part) or _RESERVED.fullmatch(text_of(part)) for part in parts)


def table_of(lhs: str) -> str:
    """Return the name of the table an assignment writes to: `t` for `h->t[i]`."""

    return re.split(r"\.|->", lhs.split("[")[0])[-1].strip()
