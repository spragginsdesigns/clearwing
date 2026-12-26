"""Read the declared types of C and C++ names from the syntax tree.

`-1` passes `n >= 0xFFFF` and is stored in a `uint16_t` table as 0xFFFF. So in these
languages a guard is judged with two types: that of the value and that of an element.
A type counts only when the source shows the declaration that the name refers to.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from posixpath import basename, dirname, join, normpath
from typing import Any

from .guard_structure import _SUBSCRIPTS, text_of, without_parentheses

DECLARATIONS = {
    "declaration",
    "field_declaration",
    "parameter_declaration",
    "optional_parameter_declaration",
    "for_range_loop",
}
_FUNCTIONS = {"function_definition", "lambda_expression"}
# Widths in bits, with 0 for a width that depends on the platform. Names have no spaces.
_UNSIGNED = {
    "uint8_t": 8,
    "uint16_t": 16,
    "uint32_t": 32,
    "uint64_t": 64,
    "unsignedchar": 8,
    "unsignedshort": 16,
    "unsignedshortint": 16,
    "unsigned": 32,
    "unsignedint": 32,
    "unsignedlonglong": 64,
    "unsignedlong": 0,
    "unsignedlongint": 0,
    "size_t": 0,
    "uintptr_t": 0,
}
# Only a type in the list above is known to be unsigned. These are other numbers.
_SIGNED = {
    "char",
    "signedchar",
    "short",
    "shortint",
    "int",
    "signed",
    "signedint",
    "long",
    "longint",
    "longlong",
    "longlongint",
    "int8_t",
    "int16_t",
    "int32_t",
    "int64_t",
    "ssize_t",
    "ptrdiff_t",
    "intptr_t",
}

# The value of a type that the source declares in a way these rules do not read.
UNKNOWN = "unknown"
_CLASSES = {"struct_specifier", "class_specifier", "union_specifier"}
# What `n`, `h->n`, `ids[k]` and `*p` are made of. Anything else is computed.
_PLAIN = _SUBSCRIPTS | {
    "identifier",
    "field_identifier",
    "this",
    "field_expression",
    "subscript_argument_list",
    "number_literal",
    "parenthesized_expression",
    "pointer_expression",
}

# Where a name is declared: a function, as `file:byte`, a class, as `struct S`, or "".
Scope = str
_FILE: Scope = ""
_CLASS = "struct "


@dataclass(frozen=True)
class Variable:
    """A name as an expression uses it."""

    name: str
    scopes: tuple[Scope, ...]  # The functions and classes around it, innermost first.
    steps: int = 0  # 1 for an element, as in `ids[k]` or `*p`.
    owner: Variable | None = None  # `h` in `h->n`.
    through_pointer: bool = False  # `h->n` and not `h.n`.
    file: str = ""


class DeclaredTypes:
    """The types that all files declare for each name.

    A type is known only when the declaration that a name refers to is found, in the
    file that uses the name or in one that it includes. A field needs the struct of
    its object: another struct may have a field of that name.
    """

    def __init__(self) -> None:
        # Each entry of these three starts with the file that declares it.
        # One `*` for each pointer or array level, as in `uint16_t*`.
        self._types: dict[tuple[str, Scope], set[tuple[str, str]]] = defaultdict(set)
        # Each body of a class: "plain", "derived", or "" when its fields are not known.
        self._classes: dict[Scope, list[tuple[str, str]]] = defaultdict(list)
        self._typedefs: dict[str, set[tuple[str, str]]] = defaultdict(set)
        # What each file includes, as it is written between the quotes.
        self._includes: dict[str, list[str]] = {}
        # The name of each file in any `#include`, also `<x.h>`, in lower case.
        self.included: set[str] = set()
        self._paths: dict[str, list[str]] = defaultdict(list)  # By the name of the file.
        self._visible: dict[str, set[str]] = {}
        self._declared: set[str] = set()
        # Names that something other than a declaration with a type can stand for.
        self._untyped: set[str] = set()
        # Words in macros and in files that are not parsed, which can declare a global.
        self.words: set[str] = set()
        # Words in files that are not parsed, which can also define a type or a macro.
        self.unread: set[str] = set()

    def add(self, node: Any, chain: Any, file: str, language: str) -> None:
        """Record what a node declares."""

        if chain[1] is None:  # The whole file.
            self._includes[file] = []
            self._paths[basename(file)].append(file)
        elif node.type == "preproc_include":
            path = node.child_by_field_name("path")
            self.included.add(re.split(r"[\\/]", text_of(path).strip('"<>'))[-1].lower())
            if path.type == "string_literal":  # `<x.h>` can be a file of the system.
                self._includes[file].append(text_of(path).strip('"'))
        elif node.type in DECLARATIONS:
            self._add_declaration(node, scopes_of(chain, file), file)
        elif node.type in _CLASSES and node.child_by_field_name("body") is not None:
            scope = _class_scope(node, file)
            self._classes[scope].append((file, _kind(node)))
            if language == "cpp":  # In C, `H` is not `struct H` without a typedef.
                self._typedefs[scope.removeprefix(_CLASS)].add((file, scope))
        elif node.type in {"type_definition", "alias_declaration"}:
            for name, levels in _declared_names(node):
                self._typedefs[name].add((file, _type_name(node, file) + levels))
        elif node.type in _UNTYPED:
            name = node.child_by_field_name(_UNTYPED[node.type])
            self._add_untyped([text_of(name)] if name is not None else [])
        elif node.type == "template_parameter_list":
            for parameter in node.named_children:
                self._add_untyped(name for name, _levels in _declared_names(parameter))
        elif node.type == "structured_binding_declarator":
            self._add_untyped(text_of(name) for name in node.named_children)

    def _add_untyped(self, names: Iterable[str]) -> None:
        for name in names:
            self._untyped.add(name)
            self._declared.add(name)

    def _add_declaration(self, node: Any, scopes: tuple[Scope, ...], file: str) -> None:
        scope = scopes[0] if scopes else _FILE
        if node.type not in {"declaration", "field_declaration"} and (
            scope == _FILE or scope.startswith(_CLASS)
        ):
            return  # A parameter of a prototype.
        bits = any(child.type == "bitfield_clause" for child in node.children)
        for name, levels in _declared_names(node):
            self._declared.add(name)
            type_name = "" if bits else _type_name(node, file) + levels
            self._types[name, scope].add((file, type_name))

    def of(self, variable: Variable | None) -> str | None:
        """Return the type of a name, or None when nothing declares that name.

        The type is `UNKNOWN` when there is a declaration that does not settle it.
        """

        if variable is None:
            return None
        found = "" if variable.name in self.unread else self._find(variable)
        base = found.rstrip("*")
        # `typedef int uint32_t` gives a standard name another meaning.
        redefined = base in self._typedefs or base in self._untyped or base in self.unread
        if base and not redefined and len(found) - len(base) == variable.steps:
            return base
        declared = variable.name in self._declared or variable.name in self.words
        return UNKNOWN if declared else None

    def _find(self, variable: Variable) -> str:
        """Return the type in the declaration of a name, or "" when it is not known."""

        name, file = variable.name, variable.file
        if name in self._untyped:
            return ""
        if variable.owner is not None:
            owner = self._class_of(variable.owner, variable.through_pointer)
            return self._only(name, owner, file) if self._class_kind(owner, file) else ""
        for scope in variable.scopes:
            # In a C++ method a plain name can be a field, which may be inherited.
            kind = self._class_kind(scope, file) if scope.startswith(_CLASS) else "plain"
            if not kind:
                return ""
            if (name, scope) in self._types:
                return self._only(name, scope, file)
            if kind == "derived":
                return ""
        return "" if name in self.words else self._only(name, _FILE, file)

    def _only(self, name: str, scope: Scope, file: str) -> str:
        types = {
            kind for place, kind in self._types.get((name, scope), ()) if self._sees(file, place)
        }
        return types.pop() if len(types) == 1 else ""

    def _class_kind(self, scope: Scope, file: str) -> str:
        """Return what is known of a class, or "" when it has no body or more than one."""

        kinds = [kind for place, kind in self._classes.get(scope, ()) if self._sees(file, place)]
        return kinds[0] if len(kinds) == 1 else ""

    def _sees(self, file: str, other: str) -> bool:
        """Return whether a file is, or includes, the other one.

        A `static` or a struct in another `.c` file has nothing to do with this file.
        """

        if file not in self._visible:
            seen: set[str] = set()
            left = [file]
            while left:
                current = left.pop()
                if current not in seen:
                    seen.add(current)
                    left += self._included(current)
            self._visible[file] = seen
        return other in self._visible[file]

    def _included(self, file: str) -> list[str]:
        """Return the files that a file includes, without those that are not certain.

        The include path of the compiler is not known. A name is looked up next to the
        file, and then it must match the end of just one path.
        """

        found: list[str] = []
        for name in self._includes.get(file, []):
            beside = normpath(join(dirname(file), name))
            same_name = self._paths.get(basename(name), [])
            matches = [path for path in same_name if f"/{path}".endswith(f"/{name}")]
            if beside in self._includes:
                found.append(beside)
            elif len(matches) == 1:
                found += matches
        return found

    def _class_of(self, owner: Variable, through_pointer: bool) -> Scope:
        """Return the class of the object that a field is read from, or ""."""

        if owner.name == "this":
            return next((scope for scope in owner.scopes if scope.startswith(_CLASS)), "")
        found = self._find(owner)
        seen: set[str] = set()
        while found.rstrip("*") in self._typedefs and found not in seen:
            seen.add(found)
            base = found.rstrip("*")
            meanings = {
                meaning for place, meaning in self._typedefs[base] if self._sees(owner.file, place)
            }
            found = meanings.pop() + found[len(base) :] if len(meanings) == 1 else ""
        base = found.rstrip("*")
        if base in self._untyped or len(found) - len(base) != owner.steps + through_pointer:
            return ""
        return base if base.startswith(_CLASS) else ""


# Other nodes that declare a name, with the field that holds it.
_UNTYPED = {
    "enumerator": "name",
    "preproc_def": "name",
    "preproc_function_def": "name",
    "lambda_capture_initializer": "left",
}


def _declared_names(node: Any) -> list[tuple[str, str]]:
    """Return each name that a declaration declares, with a `*` for each level."""

    if node.type == "alias_declaration":  # `using uref = uint16_t &;`
        return [(text_of(node.child_by_field_name("name")), "")]
    found: list[tuple[str, str]] = []
    for declarator in node.children_by_field_name("declarator"):
        levels = 0
        while declarator is not None and declarator.named_child_count:
            levels += declarator.type in {"pointer_declarator", "array_declarator"}
            inner = declarator.child_by_field_name("declarator")
            # A reference and a parenthesis do not name their child.
            declarator = inner or declarator.named_child(0)
        if declarator is not None:
            found.append((text_of(declarator), "*" * levels))
    return found


def _type_name(node: Any, file: str) -> str:
    """Return the type in a declaration, as `struct S` for any kind of class."""

    kind = node.child_by_field_name("type")
    if kind is None or node.type == "alias_declaration":
        return ""
    return _class_scope(kind, file) if kind.type in _CLASSES else text_of(kind)


def _class_scope(node: Any, file: str) -> Scope:
    name = node.child_by_field_name("name")
    return _CLASS + (text_of(name) if name is not None else f"{file}:{node.start_byte}")


def _kind(node: Any) -> str:
    """Return whether the tree shows every field of a class.

    A macro among the fields is a syntax error. The members of a union share memory.
    """

    if node.type == "union_specifier" or node.child_by_field_name("body").has_error:
        return ""
    derived = any(child.type == "base_class_clause" for child in node.children)
    return "derived" if derived else "plain"


def scopes_of(chain: Any, file: str) -> tuple[Scope, ...]:
    """Return the functions and classes around a node, innermost first."""

    scopes: list[Scope] = []
    while chain:
        node = chain[0]
        if node.type in _FUNCTIONS:
            scopes.append(f"{file}:{node.start_byte}")
            declarator = node.child_by_field_name("declarator")
            while declarator is not None and declarator.type != "qualified_identifier":
                inner = declarator.child_by_field_name("declarator")
                is_reference = declarator.type == "reference_declarator"
                declarator = declarator.named_child(0) if is_reference else inner
            if declarator is not None:  # `void S::put()`
                scopes.append(_CLASS + text_of(declarator).split("::")[-2])
        elif node.type in _CLASSES:
            scopes.append(_class_scope(node, file))
        chain = chain[1]
    return tuple(scopes)


def variable_of(node: Any, scopes: tuple[Scope, ...], file: str = "") -> Variable | None:
    """Return the name that `n`, `h->n`, `ids[k]` or `*p` reads, or None for other code."""

    node = without_parentheses(node)
    if node.type == "pointer_expression" and node.child(0).type == "*":
        name = without_parentheses(node.named_child(0))
        is_name = name.type == "identifier"
        return Variable(text_of(name), scopes, 1, file=file) if is_name else None
    steps = 0
    while node.type in _SUBSCRIPTS:
        node = without_parentheses(node.named_child(0))
        steps += 1
    if node.type in {"identifier", "this"}:
        return Variable(text_of(node), scopes, steps, file=file)
    if node.type != "field_expression":
        return None
    owner = variable_of(node.child_by_field_name("argument"), scopes, file)
    if owner is None:
        return None
    pointer = any(child.type == "->" for child in node.children)
    name = text_of(node.child_by_field_name("field"))
    return Variable(name, scopes, steps, owner, pointer, file)


def is_plain(value: Any) -> bool:
    """Return whether a stored value is only read from a variable, and not computed.

    `slice_num + 1`, `(int)n` and `k ? n : 1` can be negative when no name in them is.
    """

    parts = [value]
    while parts:
        part = parts.pop()
        if part.type not in _PLAIN:
            return False
        parts.extend(part.named_children)
    return variable_of(value, ()) is not None


def is_number(name: str) -> bool:
    """Return whether a type is a standard integer type."""

    return name.removeprefix("std::") in _SIGNED or unsigned_width(name) is not None


def unsigned_width(name: str | None) -> int | None:
    """Return the bits of an unsigned type, 0 when they vary, or None for other types."""

    return _UNSIGNED.get((name or "").removeprefix("std::"))


def returns_a_copy(function: Any) -> bool:
    """Return whether a C or C++ function returns a number and not a way to reach one.

    `uint16_t &slot(int i)` lets its caller write to what it returns. A name such as
    `reference` can stand for the same type, so in C++ only a visible number counts.
    """

    declarator = function.child_by_field_name("declarator")
    kind = function.child_by_field_name("type")
    if function.type == "function_definition" and declarator.type != "function_declarator":
        return False
    trailing = [
        child
        for child in (declarator.children if declarator else [])
        if child.type == "trailing_return_type"
    ]
    if trailing:
        result = trailing[0].named_child(0)
        kind = result.child_by_field_name("type")
        if kind is None or result.child_by_field_name("declarator") is not None:
            return False
    name = "auto" if kind is None else text_of(kind)  # A lambda without a type.
    return name == "auto" or is_number(name)
