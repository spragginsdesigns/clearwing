"""Guard: text from outside the program must not reach Rich as markup.

Rich reads "[...]" in a printed string as a style tag. "app/[slug]/page.tsx"
is shown as "app//page.tsx", and "[/etc/passwd]" raises MarkupError. This test
reads the source of clearwing/ui and fails on any value that is put into a
printed string without ``rich.markup.escape()``.

How it works:

1. Find each call that parses markup (``MARKUP_CALLS``).
2. Take its text arguments apart: f-strings, "+", "a if x else b", "".join(...).
3. Each value left over must be safe: a literal, ``escape(...)``, or a number.
   A local variable is safe when everything assigned to it is safe.

To fix a failure, wrap the value: ``{escape(str(value))}``. For a whole string
with no styling of its own, pass ``markup=False`` to ``print``.
"""

from __future__ import annotations

import ast
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1] / "clearwing"
UI = PACKAGE / "ui"

# Calls that parse their text arguments as markup.
MARKUP_CALLS = {
    "print",
    "log",
    "rule",
    "status",
    "ask",
    "Panel",
    "fit",
    "Table",
    "add_column",
    "add_row",
}
# Keyword arguments of those calls that are parsed as markup too.
MARKUP_KEYWORDS = {"title", "subtitle", "caption"}

# Calls whose result cannot be read as markup, with the reason.
SAFE_CALLS = {
    "escape": "the fix itself",
    "len": "a number",
    "sum": "a number",
    "Text": "Rich never parses markup in a Text",
    "Group": "a container; what it holds is checked where it is built",
    "strftime": "a date",
    "_fmt_ms": "a formatted number",
    "_fmt_tokens": "a formatted number",
    "_fmt_usd": "a formatted number",
    "_format_budget": "a formatted number",
    "_mode_banner": "returns a Panel, which is checked where it is built",
}

# Values that are literals elsewhere in clearwing, with the reason. Do not add
# text that comes from a target, a model, a file, an argument or an exception.
SAFE_VALUES = {
    "__version__": "our own version string",
    "section.title": "doctor's own section names",
    "check.glyph": "doctor's four status marks, which are meant to be markup",
    "p.key": "the built-in provider catalog",
    "preset.display_name": "the built-in provider catalog",
    "preset.docs_url": "the built-in provider catalog",
    "preset.api_key_env_var": "the built-in provider catalog",
}

NUMBER_TYPES = {"int", "float", "bool"}


def call_name(call: ast.Call) -> str:
    """``cli.console.print(...)`` -> "print"."""
    func = call.func
    return func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")


def is_literal_lookup(node: ast.expr) -> bool:
    """True for ``{...}.get(...)`` on a dict written out in place."""
    return (
        isinstance(node, ast.Call)
        and call_name(node) == "get"
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Dict)
    )


def number_fields() -> set[str]:
    """Field names that every class in clearwing declares as a number."""
    numbers, others = set(), set()
    for path in PACKAGE.rglob("*.py"):
        for cls in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(cls, ast.ClassDef):
                continue
            for field in cls.body:
                if isinstance(field, ast.AnnAssign) and isinstance(field.target, ast.Name):
                    is_number = ast.unparse(field.annotation) in NUMBER_TYPES
                    (numbers if is_number else others).add(field.target.id)
    return numbers - others


def local_values(function: ast.AST) -> dict[str, list[ast.expr | None]]:
    """Everything each local name can hold. None means "cannot tell"."""
    values: dict[str, list[ast.expr | None]] = {}
    for node in ast.walk(function):
        if isinstance(node, ast.arg):  # a parameter: the caller decides
            values.setdefault(node.arg, []).append(None)
            continue
        if isinstance(node, ast.ExceptHandler) and node.name:
            values.setdefault(node.name, []).append(None)
            continue
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            targets, value = [node.target], node.value
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            targets, value = [node.target], None
        elif isinstance(node, ast.withitem) and node.optional_vars:
            targets, value = [node.optional_vars], None
        elif isinstance(node, ast.Call) and call_name(node) in {"append", "extend", "insert"}:
            targets, value = [getattr(node.func, "value", node)], node.args[-1]
        else:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                values.setdefault(target.id, []).append(value)
            elif isinstance(target, (ast.Tuple, ast.List)):
                for name in ast.walk(target):
                    if isinstance(name, ast.Name):
                        values.setdefault(name.id, []).append(None)
    return values


def is_number_format(spec: ast.expr | None) -> bool:
    """True for ``{x:d}``, ``{x:.2f}`` and so on, which raise on a string."""
    return spec is not None and ast.unparse(spec).rstrip("'\"")[-1:] in set("df%,")


def parts_of(node: ast.expr) -> list[ast.expr] | None:
    """The values that ``node`` is built from, or None if it is not a mix."""
    if isinstance(node, (ast.JoinedStr, ast.BoolOp)):
        return node.values
    if isinstance(node, (ast.FormattedValue, ast.Starred)):
        return [node.value]
    if isinstance(node, ast.IfExp):
        return [node.body, node.orelse]
    if isinstance(node, ast.BinOp):
        return [node.left, node.right]
    if isinstance(node, (ast.List, ast.Tuple)):
        return node.elts
    if isinstance(node, (ast.GeneratorExp, ast.ListComp)):
        return [node.elt]
    if isinstance(node, ast.Call) and call_name(node) in {"str", "join"}:
        return node.args
    if is_literal_lookup(node):  # {"error": "red"}.get(status, "white")
        return [*node.func.value.values, *node.args[1:]]
    return None


class Checker:
    """Checks the values used in one function."""

    def __init__(self, function: ast.AST, numbers: set[str]) -> None:
        self.locals = local_values(function)
        self.numbers = numbers

    def is_safe(self, node: ast.expr) -> bool:
        """True when ``node`` on its own can never be read as markup."""
        if isinstance(node, ast.Constant) or ast.unparse(node) in SAFE_VALUES:
            return True
        if isinstance(node, ast.FormattedValue):
            return is_number_format(node.format_spec)
        if isinstance(node, ast.Attribute):
            return node.attr in self.numbers
        # A Panel(...) inside print(...) is checked as a call of its own.
        return isinstance(node, ast.Call) and call_name(node) in SAFE_CALLS.keys() | MARKUP_CALLS

    def unsafe(self, node: ast.expr | None, seen: frozenset[str] = frozenset()) -> list[str]:
        """The source text of each value in ``node`` that is not proven safe."""
        if node is None:
            return ["?"]
        if self.is_safe(node):
            return []
        parts = parts_of(node)
        if parts is not None:
            return [bad for part in parts for bad in self.unsafe(part, seen)]
        if isinstance(node, ast.Name) and node.id in self.locals and node.id not in seen:
            values = self.locals[node.id]
            if not any(self.unsafe(value, seen | {node.id}) for value in values):
                return []
        return [ast.unparse(node)]


def offenders(source: str, name: str, numbers: set[str]) -> list[str]:
    """One "file:line: value" for each unescaped value in ``source``."""
    found = set()
    tree = ast.parse(source)
    functions = [
        n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    # ast.walk() yields an outer function before the ones inside it, so each
    # call ends up with its outermost function, which also covers closures.
    owner: dict[ast.Call, ast.AST] = {}
    for scope in [*functions, tree]:
        for node in ast.walk(scope):
            if isinstance(node, ast.Call):
                owner.setdefault(node, scope)
    for call, scope in owner.items():
        builtin_print = isinstance(call.func, ast.Name) and call.func.id == "print"
        if call_name(call) not in MARKUP_CALLS or builtin_print:
            continue
        keywords = {k.arg: k.value for k in call.keywords}
        markup = keywords.get("markup")
        if isinstance(markup, ast.Constant) and markup.value is False:
            continue
        checker = Checker(scope, numbers)
        texts = [*call.args, *(v for k, v in keywords.items() if k in MARKUP_KEYWORDS)]
        for text in texts:
            found |= {(call.lineno, bad) for bad in checker.unsafe(text)}
    return [f"{name}:{line}: {bad}" for line, bad in sorted(found)]


def test_ui_escapes_text_from_outside():
    numbers = number_fields()
    found = []
    for path in sorted(UI.rglob("*.py")):
        name = path.relative_to(PACKAGE.parent).as_posix()
        found += offenders(path.read_text(encoding="utf-8"), name, numbers)
    assert not found, "Wrap these in rich.markup.escape():\n" + "\n".join(found)


def test_guard_finds_unescaped_text():
    """The guard itself works: it reports the bad lines below and no others."""
    source = """
def handle(cli, args):
    cli.console.print(f"[red]Error: {exc}[/red]")
    cli.console.print(f"  File: {path}")
    cli.console.print(Panel("\\n".join(lines), title=f"{name} config"))
    table.add_row(finding.id, "ok")
    line = f"{escape(name)}: {reply}"
    cli.console.print(line)
    cli.console.print(f"[{severity}]", markup=True)

    cli.console.print(f"[red]Error: {escape(str(exc))}[/red]")
    cli.console.print(f"{exc}", markup=False)
    cli.console.print(f"{len(items)} items, {total:d} hits, ${cost:.2f}")
    cli.console.print("[red]no[/red]" if failed else "[green]yes[/green]")
    shown = escape(name)
    cli.console.print(f"[dim]{shown}[/dim]")
    print(f"{exc}")

def reassigned(message, rows):
    if not message:
        message = "none"
    cli.console.print(message)
    lines = []
    lines.extend(rows)
    cli.console.print("\\n".join(lines))
"""
    assert offenders(source, "bad.py", numbers=set()) == [
        "bad.py:3: exc",
        "bad.py:4: path",
        "bad.py:5: lines",
        "bad.py:5: name",
        "bad.py:6: finding.id",
        "bad.py:8: line",
        "bad.py:9: severity",
        "bad.py:22: message",
        "bad.py:25: lines",
    ]
