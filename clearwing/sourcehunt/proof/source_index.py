"""Read-only lookups that join stored facts to the source lines behind them.

Context expansion uses this to answer "who calls this function, and what does
that code look like?". It only chooses what to show a model. It does not decide
what a model may conclude from it.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from ..paths import resolve_repo_file
from ..source_lines import split_source_lines
from .models import Candidate, Fact

_IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
_C_FAMILY = {"c", "cpp"}
# The call-graph builder skips files above the same size.
_MAX_FILE_BYTES = 2_000_000
_DECLARATION_KINDS = {"variable", "field", "parameter"}
# Generators attach these kinds by symbol name from anywhere in the repository,
# so their location does not say where the suspected operation happens.
_SUPPORTING_KINDS = {
    "guard",
    "call",
    "call_edge",
    "reachability",
    "taint_path",
    "function",
    "source_file",
    *_DECLARATION_KINDS,
}


@dataclass(frozen=True)
class CallSite:
    """One located call. `caller` is None for a call outside every function."""

    call: Fact
    caller: Fact | None


class SourceIndex:
    """Index one snapshot's facts. Without a source root it never reads files."""

    def __init__(self, facts: Iterable[Fact], source_root: str | Path | None = None):
        self.source_root = source_root
        self._digests: dict[str, str] = {}
        self._verified_lines: dict[str, list[str] | None] = {}
        self._ranges_by_file: dict[str, list[Fact]] = defaultdict(list)
        self._ranges_by_name: dict[str, list[Fact]] = defaultdict(list)
        self._calls: dict[str, list[Fact]] = defaultdict(list)
        self._edges_to: dict[str, list[Fact]] = defaultdict(list)
        self._guards: dict[str, list[Fact]] = defaultdict(list)
        self._declarations: dict[str, list[Fact]] = defaultdict(list)
        self._definition_lines: set[tuple[str, int, str]] = set()
        for fact in sorted(facts, key=lambda item: (_file(item), _line(item), item.id)):
            if fact.location is None:
                continue
            file = fact.location.file
            if fact.kind == "source_file":
                self._digests[file] = str(fact.properties.get("digest") or "")
            elif fact.kind == "function_range":
                self._ranges_by_file[file].append(fact)
                self._ranges_by_name[fact.subject].append(fact)
                self._definition_lines.add((file, fact.location.line, fact.subject))
            elif fact.kind == "function":
                self._definition_lines.add((file, fact.location.line, fact.subject))
            elif fact.kind == "call_edge":
                self._edges_to[str(fact.object)].append(fact)
            elif fact.kind == "call" and fact.properties.get("callee"):
                self._calls[file].append(fact)
            elif fact.kind == "guard":
                self._guards[file].append(fact)
            elif fact.kind in _DECLARATION_KINDS:
                self._declarations[fact.subject].append(fact)

    # -- functions and calls -------------------------------------------------

    def function_at(self, file: str, line: int) -> Fact | None:
        """Return the innermost function range that contains a line."""

        containing = [
            item for item in self._ranges_by_file.get(file, []) if _line(item) <= line <= _end(item)
        ]
        return max(containing, key=_line, default=None)

    def functions_named(self, name: str) -> list[Fact]:
        return list(self._ranges_by_name.get(name, []))

    def candidate_functions(self, candidate: Candidate, facts: Iterable[Fact]) -> list[Fact]:
        """Return the functions to show for a candidate, busiest first.

        Generators attach some operations by name from the whole repository, so
        this can include a caller.
        """

        identifiers = set(candidate.fact_ids)
        located = [fact for fact in facts if fact.id in identifiers and fact.location is not None]
        operations = [fact for fact in located if fact.kind not in _SUPPORTING_KINDS] or located
        functions: dict[str, Fact] = {}
        counts: Counter[str] = Counter()
        for fact in operations:
            function = self.function_at(_file(fact), _line(fact))
            if function is not None:
                functions[function.id] = function
                counts[function.id] += 1
        return sorted(
            functions.values(),
            key=lambda item: (-counts[item.id], _file(item), _line(item)),
        )

    def callers(self, function: Fact) -> tuple[list[CallSite], list[str]]:
        """Return located direct calls, plus calling files with no located call.

        The `call_edge` facts come from a parse tree and decide which files call
        the function. The line-level `call` facts only say where in the file.
        """

        sites: list[CallSite] = []
        unlocated: list[str] = []
        for edge in self._edges_to.get(function.subject, []):
            if _file(function) not in edge.properties.get("possible_target_files", []):
                continue
            file = _file(edge)
            found = [
                CallSite(call, self.function_at(file, _line(call)))
                for call in self._calls.get(file, [])
                if call.properties["callee"] == function.subject and self._is_call(call)
            ]
            sites.extend(found)
            if not found:
                unlocated.append(file)
        return sites, unlocated

    def callees(self, function: Fact) -> list[Fact]:
        """Return the repository functions a function calls, in call order."""

        file = _file(function)
        calls = [
            call
            for call in self._calls.get(file, [])
            if _line(function) <= _line(call) <= _end(function) and self._is_call(call)
        ]
        found: dict[str, Fact] = {}
        for call in calls:
            name = str(call.properties["callee"])
            targets = {
                target
                for edge in self._edges_to.get(name, [])
                if _file(edge) == file
                for target in edge.properties.get("possible_target_files", [])
            }
            for definition in self.functions_named(name):
                if _file(definition) in targets and definition.id != function.id:
                    found.setdefault(definition.id, definition)
        return list(found.values())

    def _is_call(self, call: Fact) -> bool:
        if (_file(call), _line(call), call.properties["callee"]) in self._definition_lines:
            return False
        # The line-based extractor also reports C prototypes as calls.
        in_function = self.function_at(_file(call), _line(call)) is not None
        return in_function or call.properties.get("language") not in _C_FAMILY

    # -- guards and declarations ---------------------------------------------

    def guards_between(self, file: str, start: int, end: int) -> list[Fact]:
        return [guard for guard in self._guards.get(file, []) if start <= _line(guard) <= end]

    def declarations(self, name: str) -> list[Fact]:
        return list(self._declarations.get(name, []))

    def in_function(self, fact: Fact) -> bool:
        return self.function_at(_file(fact), _line(fact)) is not None

    # -- source text ----------------------------------------------------------

    def read_lines(self, file: str, start: int, end: int) -> list[tuple[int, str]] | None:
        """Return numbered lines of a snapshot file, or None when it is refused.

        Only a path recorded by a `source_file` fact is readable, so an absolute
        or `..` path is refused before the filesystem is touched. The digest
        check refuses a file that changed after the facts were extracted.
        """

        if file not in self._verified_lines:
            self._verified_lines[file] = self._load(file)
        lines = self._verified_lines[file]
        if lines is None:
            return None
        first = max(1, start)
        return [(number, lines[number - 1]) for number in range(first, min(end, len(lines)) + 1)]

    def _load(self, file: str) -> list[str] | None:
        digest = self._digests.get(file)
        if self.source_root is None or not digest:
            return None
        path = resolve_repo_file(self.source_root, file)
        if path is None:
            return None
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                return None
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        if hashlib.sha256(text.encode("utf-8")).hexdigest() != digest:
            return None
        return split_source_lines(text)


def names_in(facts: Iterable[Fact]) -> set[str]:
    """Return every identifier that appears in the facts' normalized expressions."""

    return {
        name
        for fact in facts
        for name in _IDENTIFIER.findall(str(fact.properties.get("expression", "")))
    }


def _file(fact: Fact) -> str:
    return fact.location.file if fact.location else ""


def _line(fact: Fact) -> int:
    return fact.location.line if fact.location else 0


def _end(fact: Fact) -> int:
    return (fact.location.end_line or fact.location.line) if fact.location else 0
