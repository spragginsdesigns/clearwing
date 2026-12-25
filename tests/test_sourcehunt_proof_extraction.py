"""Fact extraction and repository snapshot tests."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from clearwing.sourcehunt.proof import (
    CompletenessStatus,
    ExtractionConfig,
    Fact,
    FactExtractor,
    ProofPreflightError,
    ProofStore,
    SourceIndex,
    capture_snapshot,
)
from clearwing.sourcehunt.proof.extractors import CommandResult

# main.ast.json is the output of Debian clang 14.0.6 for main.c, produced by
#   clang -std=c11 /workspace/main.c -fsyntax-only -Xclang -ast-dump=json
# with most of the top-level <stdint.h> typedefs removed. The remaining nodes are
# unedited, so "file" and "line" are missing wherever Clang left them out.
CLANG_AST_FIXTURES = Path(__file__).parent / "fixtures" / "clang_ast"


class _FakeClangRunner:
    sandboxed = True
    identity = "fake-isolated-runner"

    def __init__(self, root: Path, ast_json: str | None = None):
        self.root = root
        self.ast_json = ast_json
        self.commands: list[list[str]] = []

    def map_path(self, path: Path) -> str:
        return "/workspace/" + path.resolve().relative_to(self.root).as_posix()

    def run(
        self,
        arguments: list[str] | tuple[str, ...],
        *,
        cwd: Path,
        timeout: int,
    ) -> CommandResult:
        del cwd, timeout
        command = list(arguments)
        self.commands.append(command)
        if "--version" in command:
            return CommandResult(0, "clang version 22.1.0\n", "")
        if self.ast_json is not None:
            return CommandResult(0, self.ast_json, "")
        ast = {
            "kind": "TranslationUnitDecl",
            "inner": [
                {
                    "kind": "VarDecl",
                    "name": "slice_num",
                    "loc": {"file": "codec.c", "line": 2, "col": 14},
                    "type": {"qualType": "uint16_t"},
                }
            ],
        }
        return CommandResult(0, json.dumps(ast), "")


@pytest.mark.parametrize(
    ("filename", "source", "language"),
    [
        ("app.py", "def parse(data):\n    return decode(data)\n", "python"),
        ("app.js", "function parse(data) { return decode(data); }\n", "javascript"),
        ("app.ts", "function parse(data: Uint8Array) { return decode(data); }\n", "typescript"),
        ("app.php", "function parse($data) { return decode($data); }\n", "php"),
        ("App.java", "public int parse(byte[] data) { return decode(data); }\n", "java"),
        ("app.rb", "def parse(data)\n decode(data)\nend\n", "ruby"),
        ("app.go", "func parse(data []byte) int { return decode(data) }\n", "go"),
        ("app.rs", "pub fn parse(data: &[u8]) { decode(data); }\n", "rust"),
        ("App.cs", "public int Parse(byte[] data) { return Decode(data); }\n", "csharp"),
    ],
)
def test_language_adapters_emit_first_class_facts(
    tmp_path,
    filename: str,
    source: str,
    language: str,
) -> None:
    (tmp_path / filename).write_text(source)
    result = FactExtractor(tmp_path, "snapshot-1").extract()

    assert result.languages == {language: 1}
    assert any(
        fact.kind == "source_file" and fact.properties["language"] == language
        for fact in result.facts
    )
    assert any(fact.kind == "call" for fact in result.facts)
    assert (
        result.completeness.items["indirect_calls"].status
        == CompletenessStatus.UNRESOLVED
    )


def test_c_requires_sandbox_and_compilation_database(tmp_path) -> None:
    (tmp_path / "codec.c").write_text("int decode(void) { return 0; }\n")

    with pytest.raises(ProofPreflightError, match="command runner"):
        FactExtractor(tmp_path, "snapshot-1").extract()

    with pytest.raises(ProofPreflightError, match="isolated sandbox"):
        FactExtractor(
            tmp_path,
            "snapshot-1",
            command_runner=type(
                "UnsafeRunner",
                (),
                {"sandboxed": False, "identity": "unsafe"},
            )(),
        ).extract()


def test_clang_facts_and_coverage_are_persisted(tmp_path) -> None:
    source = tmp_path / "codec.c"
    source.write_text(
        "#include <stdint.h>\nuint16_t slice_num = 0xFFFF;\n"
        "int decode(void) { return slice_num; }\n"
    )
    (tmp_path / "compile_commands.json").write_text(
        json.dumps(
            [
                {
                    "directory": str(tmp_path),
                    "file": str(source),
                    "arguments": ["cc", "-c", str(source), "-o", "codec.o"],
                }
            ]
        )
    )
    store = ProofStore(tmp_path / "proof-session")
    runner = _FakeClangRunner(tmp_path)
    result = FactExtractor(
        tmp_path,
        "snapshot-1",
        store=store,
        config=ExtractionConfig(compile_commands=tmp_path / "compile_commands.json"),
        command_runner=runner,
    ).extract()

    clang_variable = next(
        fact
        for fact in result.facts
        if fact.provenance.producer == "clang-ast" and fact.subject == "slice_num"
    )
    assert clang_variable.properties["integer_width"] == 16
    assert (
        result.completeness.items["types"].status
        == CompletenessStatus.COMPLETE
    )
    coverage = json.loads(
        (store.root / "facts" / "extraction-coverage.json").read_text()
    )
    assert coverage["files_analyzed"] == 1
    ast_command = runner.commands[-1]
    assert ast_command[0] == "clang"
    assert "-ast-dump=json" in ast_command
    assert "-o" not in ast_command


def _extract_clang_fixture(root: Path, ast_json: str, *, directory: str = "."):
    """Run extraction over main.c and hdr.h with a recorded Clang AST."""

    for name in ("main.c", "hdr.h"):
        (root / name).write_text((CLANG_AST_FIXTURES / name).read_text())
    (root / directory).mkdir(exist_ok=True)
    (root / "compile_commands.json").write_text(
        json.dumps(
            [
                {
                    "directory": str(root / directory),
                    "file": str(root / "main.c"),
                    "arguments": ["cc", "-c", str(root / "main.c")],
                }
            ]
        )
    )
    store = ProofStore(root / "proof-session")
    result = FactExtractor(
        root,
        "snapshot-1",
        store=store,
        command_runner=_FakeClangRunner(root, ast_json),
    ).extract()
    clang_facts = [fact for fact in store.read_all(Fact) if fact.provenance.producer == "clang-ast"]
    return result, clang_facts


@pytest.mark.parametrize(
    ("path_prefix", "directory"),
    [("/workspace/", "."), ("../", "build")],
    ids=["container-absolute", "relative-to-build-directory"],
)
def test_clang_facts_keep_their_real_file_line_and_function(
    tmp_path,
    path_prefix: str,
    directory: str,
) -> None:
    ast_json = (CLANG_AST_FIXTURES / "main.ast.json").read_text()
    result, facts = _extract_clang_fixture(
        tmp_path,
        ast_json.replace("/workspace/", path_prefix),
        directory=directory,
    )

    places = {
        (
            fact.predicate,
            fact.subject,
            fact.location.file,
            fact.location.line,
            fact.location.function,
        )
        for fact in facts
    }
    # Header declarations stay in the header.
    assert ("FieldDecl", "slice_num", "hdr.h", 9, "") in places
    assert ("FunctionDecl", "decode", "hdr.h", 12, "decode") in places
    # Clang lists the children of a partly filled array under "array_filler".
    assert ("VarDecl", "slice_table", "main.c", 4, "") in places
    assert ("IntegerLiteral", "main.c:5", "main.c", 5, "") in places
    # Body nodes carry the enclosing function, and it does not leak past the end.
    assert ("ParmVarDecl", "index", "main.c", 9, "decode") in places
    assert ("ArraySubscriptExpr", "main.c:11", "main.c", 11, "decode") in places
    assert ("VarDecl", "after_decode", "main.c", 15, "") in places
    # SLOT() is defined in hdr.h, but its operation happens where it is expanded.
    assert ("BinaryOperator", "main.c:11", "main.c", 11, "decode") in places
    # __val is a field of __fsid_t in /usr/include/x86_64-linux-gnu/bits/types.h.
    assert "__val" not in {fact.subject for fact in facts}
    assert {fact.location.file for fact in facts} == {"main.c", "hdr.h"}
    assert result.completeness.items["types"].status == CompletenessStatus.COMPLETE


def test_unmapped_translation_unit_is_not_reported_complete(tmp_path) -> None:
    ast_json = (CLANG_AST_FIXTURES / "main.ast.json").read_text()
    result, facts = _extract_clang_fixture(
        tmp_path,
        ast_json.replace("/workspace/", "/elsewhere/"),
    )

    assert facts == []
    assert result.errors == [
        {
            "file": "main.c",
            "stage": "clang_ast",
            "reason": "source_outside_repository",
        }
    ]
    assert result.completeness.items["types"].status == CompletenessStatus.PARTIAL
    assert result.completeness.items["compilation_database"].unresolved == ["main.c"]


def test_tree_sitter_callgraph_and_taint_are_normalized_as_facts(
    tmp_path,
) -> None:
    (tmp_path / "handler.py").write_text(
        "import os\n"
        "def handle():\n"
        "    user_input = input()\n"
        "    os.system(user_input)\n"
    )

    result = FactExtractor(tmp_path, "snapshot-1").extract()

    taint = next(fact for fact in result.facts if fact.kind == "taint_path")
    assert taint.properties["source_function"] == "input"
    assert taint.properties["sink_function"] == "system"
    assert taint.properties["variable"] == "user_input"
    assert any(
        fact.kind == "call_edge" and fact.object == "system"
        for fact in result.facts
    )
    assert (
        result.completeness.items["taint_paths"].status
        == CompletenessStatus.PARTIAL
    )


_C_HANDLER = [
    "#include <string.h>",
    "",
    "int decode(char *out) {",
    "    char buf[64];",
    "    read(0, buf, 64);",
    "    memcpy(out, buf, 64);",
    "    return 0;",
    "}",
]
_PYTHON_HANDLER = [
    "import os",
    "",
    "def decode():",
    "    data = input()",
    "    os.system(data)",
]


def _assert_lines_match_the_file(root: Path, name: str, lines: list[str], newline: str) -> None:
    """Every extractor and the reader must place `decode` where `lines` does."""

    source = root / name
    source.write_bytes(newline.join([*lines, ""]).encode("utf-8"))
    (root / "compile_commands.json").write_text(
        json.dumps(
            [{"directory": str(root), "file": str(source), "arguments": ["cc", "-c", str(source)]}]
        )
    )
    facts = (
        FactExtractor(root, "snapshot-1", command_runner=_FakeClangRunner(root, "{}"))
        .extract()
        .facts
    )
    sink = "memcpy" if name.endswith(".c") else "system"
    source_line = next(n for n, text in enumerate(lines, 1) if "read(" in text or "input(" in text)
    sink_line = next(n for n, text in enumerate(lines, 1) if f"{sink}(" in text)

    function = next(fact for fact in facts if fact.kind == "function")
    call = next(f for f in facts if f.kind == "call" and f.properties["callee"].endswith(sink))
    function_range = next(fact for fact in facts if fact.kind == "function_range")
    taint = next(fact for fact in facts if fact.kind == "taint_path")
    assert function.location.line == 3
    assert call.location.line == sink_line
    assert (function_range.location.line, function_range.location.end_line) == (3, len(lines))
    assert (taint.location.line, taint.location.end_line) == (source_line, sink_line)

    index = SourceIndex(facts, root)
    assert index.read_lines(name, 1, 99) == list(enumerate(lines, 1))


@pytest.mark.parametrize(
    ("name", "lines", "second_line"),
    [
        ("codec.c", _C_HANDLER, "\f"),
        ("codec.c", _C_HANDLER, "\v"),
        ("codec.c", _C_HANDLER, "/* \x1c \x1d \x1e \x85 \u2029 */"),
        ("codec.c", _C_HANDLER, 'const char *separator = "\u2028";'),
        ("app.py", _PYTHON_HANDLER, "\f"),
        ("app.py", _PYTHON_HANDLER, 'separator = "\u2028"'),
    ],
)
def test_only_newlines_advance_the_line_number(tmp_path, name, lines, second_line) -> None:
    lines = [lines[0], second_line, *lines[2:]]
    _assert_lines_match_the_file(tmp_path, name, lines, "\n")


@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"], ids=["lf", "crlf", "cr"])
@pytest.mark.parametrize(
    ("name", "lines"), [("codec.c", _C_HANDLER), ("app.py", _PYTHON_HANDLER)], ids=["c", "python"]
)
def test_every_newline_style_gives_the_same_line_numbers(tmp_path, name, lines, newline) -> None:
    _assert_lines_match_the_file(tmp_path, name, lines, newline)


def test_snapshot_changes_when_dirty_content_changes(tmp_path) -> None:
    subprocess.run(["git", "init", "-q", tmp_path], check=True)
    subprocess.run(
        ["git", "-C", tmp_path, "config", "user.email", "test@example.com"],
        check=True,
    )
    subprocess.run(
        ["git", "-C", tmp_path, "config", "user.name", "Test"],
        check=True,
    )
    target = tmp_path / "example.py"
    target.write_text("safe = True\n")
    subprocess.run(["git", "-C", tmp_path, "add", "example.py"], check=True)
    subprocess.run(["git", "-C", tmp_path, "commit", "-qm", "initial"], check=True)
    clean = capture_snapshot(tmp_path)

    target.write_text("safe = False\n")
    dirty = capture_snapshot(tmp_path)

    assert clean.commit == dirty.commit
    assert clean.dirty_tree_digest is None
    assert dirty.dirty_tree_digest
    assert clean.id != dirty.id
