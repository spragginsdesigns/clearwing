"""A guard may refute a candidate only where the syntax tree shows that it holds.

The models here are scripted, so these are contract checks on the engine: they show
what a refutation must rest on, not how well a real model judges a guard.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from clearwing.sourcehunt.proof import (
    CandidatePipeline,
    CertificateKind,
    ProofFlowRunner,
    ProofRunConfig,
)
from clearwing.sourcehunt.proof.extractors import CommandResult, FactExtractor
from clearwing.sourcehunt.proof.guards import holds_at, refutation_gap
from clearwing.sourcehunt.proof.models import Candidate, Fact, Provenance, SourceLocation
from clearwing.sourcehunt.proof.stores import read_syntax

_SENTINEL = "live_identifier_aliases_reserved_sentinel"
_NO_GUARD = "no_effective_upper_bound_guard"
_INJECTION = "untrusted_data_reaches_interpreter_boundary"
_NO_ENCODING = "required_structural_encoding_is_absent"


class _Model:
    model_name = "scripted-model"
    provider_name = "test"

    def __init__(self, route: str, answer) -> None:
        self.route = route
        self.answer = answer

    async def aask_text(self, **kwargs):
        payload = self.answer(self.route, json.loads(kwargs["user"]))
        return type("Response", (), {"first_text": json.dumps(payload), "texts": []})()


class _NoClang:
    """Stands in for Clang with an empty syntax tree, so that C files are analyzed."""

    sandboxed = True
    identity = "stub"

    def map_path(self, path):
        return str(path)

    def write_file(self, path, content):
        pass

    def run(self, arguments, **_options):
        tree = '{"kind": "TranslationUnitDecl", "inner": []}'
        return CommandResult(0, "stub clang" if "--version" in arguments else tree, "")


async def _certificates(
    tmp_path: Path, file: str, text: str, answer, mechanism: str, *, falsify: bool = False
) -> set[CertificateKind]:
    """Run the proof flow on one file and return its verdicts on one mechanism."""

    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    (repo / file).write_text(text)
    command = {"directory": str(repo), "file": file, "arguments": ["cc", "-c", file]}
    is_c = file.endswith((".c", ".cpp"))
    if is_c:
        (repo / "compile_commands.json").write_text(json.dumps([command]))
    result = await ProofFlowRunner(
        repo_url=str(repo),
        config=ProofRunConfig(
            output_dir=str(tmp_path / "results"),
            exploration_fraction=0.0,
            max_actions=200,
            max_model_calls=100,
            falsify=falsify,
        ),
        model_client_factory=lambda route: _Model(route, answer),
        command_runner=_NoClang() if is_c else None,
    ).arun()
    wanted = {
        item.logical_id for item in result.candidates if item.suspected_mechanism == mechanism
    }
    return {item.kind for item in result.certificates if item.candidate_id in wanted}


def _refute(predicate: str, kind: str = "guard", text: str = ""):
    """Answer that proves everything except one obligation, refuted by the chosen facts."""

    def answer(route, packet):
        if route == "proof_falsifier":
            return {"status": "no_counterexample", "conclusion": "None found."}
        if predicate not in packet["question"]:
            return {
                "status": "proven",
                "conclusion": "Supported.",
                "cited_fact_ids": packet["fact_ids"][:1],
            }
        cited = [
            item["fact_id"]
            for item in packet["excerpts"]
            if item["kind"] == kind and re.search(text, json.dumps(item))
        ]
        if not cited:
            return {"status": "blocked", "conclusion": "Nothing to cite."}
        return {"status": "disproven", "conclusion": "It is guarded.", "cited_fact_ids": cited}

    return answer


# Citing a fact kind that does not exist leaves the obligation to the mechanical rule.
_MECHANICAL = _refute(_NO_GUARD, kind="none")


def _python(body: str, args: str = "slice_num, index, fast") -> str:
    lines = "".join(f"    {line}\n" for line in body.splitlines())
    return f"state_table = [0xFFFF] * 8\ndef put({args}):\n{lines}"


_GUARD = "if slice_num >= 0xFFFF:\n    return None\n"
_STORE = "state_table[index] = slice_num\n"

# In each of these the store can still receive the reserved value.
_OPEN_STORES = {
    "guard_after_the_store": _STORE + _GUARD,
    "store_before_and_after_the_guard": _STORE + _GUARD + _STORE,
    "guard_inside_one_branch": (
        "if not fast:\n    if slice_num >= 0xFFFF:\n        return None\n" + _STORE
    ),
    "guard_inside_an_else": (
        "if fast:\n    pass\nelse:\n    if slice_num >= 0xFFFF:\n        return None\n" + _STORE
    ),
    "guard_inside_a_loop": (
        "for _ in range(index):\n    if slice_num >= 0xFFFF:\n        return None\n" + _STORE
    ),
    "branch_only_logs": "if slice_num >= 0xFFFF:\n    warn(slice_num)\n"
    + _STORE
    + "return index\n",
    "exit_belongs_to_a_nested_test": (
        "if slice_num >= 0xFFFF:\n    if fast:\n        return None\n" + _STORE
    ),
    "exception_is_swallowed": (
        "try:\n    if slice_num >= 0xFFFF:\n        raise ValueError\n"
        "except ValueError:\n    pass\n" + _STORE
    ),
    "value_grows_after_the_guard": _GUARD + "slice_num += 1\n" + _STORE,
    "value_is_replaced_after_the_guard": _GUARD + "slice_num = read_next()\n" + _STORE,
    "value_changes_inside_a_later_branch": (_GUARD + "if fast:\n    slice_num += 1\n" + _STORE),
    "value_changes_later_in_the_loop": (
        _GUARD + "while fast:\n    state_table[index] = slice_num\n    slice_num += 1\n"
    ),
    "condition_continues_on_the_next_line": (
        "if (slice_num >= 0xFFFF\n        and fast):\n    return None\n" + _STORE
    ),
    "condition_is_negated": "if not (slice_num >= 0xFFFF):\n    return None\n" + _STORE,
    "same_named_field_of_another_object": (
        "if fast.slice_num >= 0xFFFF:\n    return None\n" + _STORE
    ),
    "limit_continues_past_the_number": ("if slice_num >= 0xFFFF + 16:\n    return None\n" + _STORE),
    "store_adds_to_the_tested_value": _GUARD + "state_table[index] = slice_num + 1\n",
    "stored_value_continues_on_the_next_line": (
        _GUARD + "state_table[index] = (slice_num\n    + 1)\n"
    ),
    "table_filled_with_the_live_value": (_GUARD + _STORE + "state_table = [fast] * index\n"),
    "comparison_is_chained": "if slice_num >= 0xFFFF > fast:\n    return None\n" + _STORE,
    "limit_lets_the_reserved_value_through": ("if slice_num > 0xFFFF:\n    return None\n" + _STORE),
    "test_turns_away_small_values": "if slice_num <= 0xFFFF:\n    return None\n" + _STORE,
    "stored_value_comes_from_a_second_call": (
        "if index.pop() >= 0xFFFF:\n    return None\nstate_table[0] = index.pop()\n"
    ),
    "field_changed_by_a_call_in_the_test": (
        "if self.slice_num >= 0xFFFF or self.advance():\n    return None\n"
        "state_table[index] = self.slice_num\n"
    ),
    "element_refilled_by_a_call": (
        "if index[0] >= 0xFFFF:\n    return None\nrefill(index)\nstate_table[0] = index[0]\n"
    ),
    "field_changed_through_super": (
        "if self.slice_num >= 0xFFFF:\n    return None\nsuper().advance()\n"
        "state_table[index] = self.slice_num\n"
    ),
    "field_changed_by_a_handler": (
        "if self.slice_num >= 0xFFFF:\n    return None\nself.handlers[0]()\n"
        "state_table[index] = self.slice_num\n"
    ),
    "field_changed_during_a_yield": (
        "if self.slice_num >= 0xFFFF:\n    return None\nyield 1\n"
        "state_table[index] = self.slice_num\n"
    ),
    "field_changed_under_another_name": (
        "other = self\nif self.slice_num >= 0xFFFF:\n    return None\n"
        "other.slice_num = 0xFFFF\nstate_table[index] = self.slice_num\n"
    ),
    "element_changed_under_another_name": (
        "other = fast\nif fast[0] >= 0xFFFF:\n    return None\nother[0] = 0xFFFF\n"
        "state_table[index] = fast[0]\n"
    ),
    "value_replaced_by_an_import": _GUARD + "from other import slice_num\n" + _STORE,
    "value_replaced_by_a_definition": _GUARD + "def slice_num(): pass\n" + _STORE,
    "value_changed_by_a_nested_function": (
        "def bump():\n    nonlocal slice_num\n    slice_num += 1\n" + _GUARD + "bump()\n" + _STORE
    ),
    "value_shadowed_in_a_comprehension": (
        _GUARD + "[state_table.__setitem__(0, slice_num) for slice_num in fast]\n" + _STORE
    ),
    "other_store_over_three_lines": (
        "state_table[index] = (\n    slice_num\n)\n" + _GUARD + _STORE
    ),
    "other_store_adds": "state_table[index] += slice_num\n" + _GUARD + _STORE,
    "other_store_in_a_tuple": "state_table[index], last = slice_num, 1\n" + _GUARD + _STORE,
    "other_store_with_a_nested_index": ("state_table[fast[index]] = slice_num\n" + _GUARD + _STORE),
    "other_store_second_on_its_line": (
        "last = 1; state_table[index] = slice_num\n" + _GUARD + _STORE
    ),
    "other_store_of_a_name_like_a_type": "state_table[index] = slice_t\n" + _GUARD + _STORE,
    "other_store_through_another_name": (
        "alias = state_table\nalias[index] = slice_num\n" + _GUARD + _STORE
    ),
    "other_store_by_a_method": "state_table.insert(index, slice_num)\n" + _GUARD + _STORE,
    "element_field_written_through_its_path": (
        "part = fast.parts[0]\nif part.slice_num >= 0xFFFF:\n    return None\n"
        "fast.parts[0].slice_num = index\nstate_table[index] = part.slice_num\n"
    ),
    "index_changes_after_the_guard": (
        "if fast[index] >= 0xFFFF:\n    return None\nindex += 1\nstate_table[index] = fast[index]\n"
    ),
    "table_replaced_by_one_with_a_live_value": (_GUARD + _STORE + "state_table = [slice_num, 0]\n"),
    "table_filled_with_a_name_of_no_known_kind": (
        _GUARD + _STORE + "state_table = [EMPTY] * index\n"
    ),
    "guard_inside_a_lambda": "check = lambda n: (0 if slice_num >= 0xFFFF else 1)\n" + _STORE,
}


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [_MECHANICAL, _refute(_NO_GUARD)], ids=["mechanical", "model"])
@pytest.mark.parametrize("body", _OPEN_STORES.values(), ids=_OPEN_STORES.keys())
async def test_an_open_store_is_not_rejected(tmp_path, body, answer) -> None:
    kinds = await _certificates(tmp_path, "store.py", _python(body), answer, _SENTINEL)

    assert kinds == {CertificateKind.INCOMPLETE}


_JS_TABLE = "let slice_table = [0xFFFF];\n"
_JS_GUARD = "  if (slice_num >= 0xFFFF) return;\n"
_JS_STORE = "  slice_table[index] = slice_num;\n"


def _javascript(body: str, *, before: str = "") -> str:
    return f"{_JS_TABLE}{before}function put(index, fast) {{\n{body}}}\n"


_C_GUARD = "  if (slice_num >= 0xFFFF) return;\n"


def _c(
    body: str, *, args: str = "unsigned slice_num, int index, int fast", before: str = ""
) -> str:
    return (
        f"uint16_t slice_table[8];\n{before}void init(void) {{\n"
        f"  memset(slice_table, 0xFFFF, 16);\n}}\nvoid put({args}) {{\n{body}}}\n"
    )


def _go(body: str, args: str = "slice_table []int, slice_num int, index int, ch chan int") -> str:
    return f"package s\n\nfunc put({args}) {{\n\tslice_table[0] = 0xFFFF\n{body}}}\n"


_GO_GUARD = "\tif slice_num >= 0xFFFF {\n\t\treturn\n\t}\n"
_GO_STORE = "\tslice_table[index] = slice_num\n"

# The same question in other languages, each with its own way to change a value.
_OPEN_FILES = {
    "python_global_changed_by_a_call": (
        "s.py",
        "state_table = [0xFFFF] * 8\nslice_num = 0\ndef advance():\n    global slice_num\n"
        "    slice_num += 1\ndef put(index):\n    if slice_num >= 0xFFFF:\n        return None\n"
        "    advance()\n    state_table[index] = slice_num\n",
    ),
    "python_awaited_twice": (
        "s.py",
        "state_table = [0xFFFF] * 8\nasync def put(slice_num, index):\n"
        "    if await slice_num >= 0xFFFF:\n        return None\n"
        "    state_table[index] = await slice_num\n",
    ),
    "go_received_twice": (
        "s.go",
        _go("\tif <-ch >= 0xFFFF {\n\t\treturn\n\t}\n\tslice_table[index] = <-ch\n"),
    ),
    "python_field_changed_during_an_await": (
        "s.py",
        "state_table = [0xFFFF] * 8\nasync def put(self, index):\n"
        "    if self.slice_num >= 0xFFFF:\n        return None\n    await self.ready\n"
        "    state_table[index] = self.slice_num\n",
    ),
    "js_store_after_an_if": (
        "s.js",
        _javascript(
            "  let slice_num = index;\n  if (fast) slice_table[index] = slice_num;\n"
            + _JS_GUARD
            + _JS_STORE
        ),
    ),
    "js_index_changes_the_field": (
        "s.js",
        _javascript(
            "  if (this.slice_num >= 0xFFFF) return;\n"
            "  slice_table[this.next()] = this.slice_num;\n"
        ),
    ),
    "js_module_variable": (
        "s.js",
        _javascript(
            _JS_GUARD + "  advance();\n" + _JS_STORE,
            before="let slice_num = 0;\nfunction advance() { slice_num++; }\n",
        ),
    ),
    "js_catch_parameter": (
        "s.js",
        _javascript(
            "  let slice_num = index;\n" + _JS_GUARD + "  try { read(); } catch (slice_num) {\n"
            "  slice_table[index] = slice_num;\n  }\n"
        ),
    ),
    "js_loop_on_the_last_line_of_the_guard": (
        "s.js",
        _javascript(
            "  let slice_num = index;\n  if (slice_num >= 0xFFFF) { return; } while (fast) {\n"
            "  slice_table[index] = slice_num;\n  slice_num++;\n  }\n"
        ),
    ),
    "js_closure_on_the_last_line_of_the_guard": (
        "s.js",
        _javascript(
            "  let slice_num = index;\n  if (slice_num >= 0xFFFF) { return; } const f = () => {\n"
            "  slice_table[index] = slice_num;\n  };\n  slice_num = read();\n  f();\n"
        ),
    ),
    "go_label_on_the_last_line_of_the_guard": (
        "s.go",
        _go(
            "\tif slice_num < 0 { goto store }\n\tif slice_num >= 0xFFFF { return }; store:\n"
            + _GO_STORE
        ),
    ),
    "go_received_in_a_select": (
        "s.go",
        _go(
            _GO_GUARD + "\tselect {\n\tcase slice_num = <-ch:\n"
            "\t\tslice_table[index] = slice_num\n\t}\n"
        ),
    ),
    "go_changed_by_a_goroutine": (
        "s.go",
        _go(
            "\tgo func() {\n\t\t<-ch\n\t\tslice_num = 0xFFFF\n\t}()\n"
            + _GO_GUARD
            + "\tch <- 1\n"
            + _GO_STORE
        ),
    ),
    "go_pointer_taken_before_the_guard": (
        "s.go",
        _go("\tp := &slice_num\n" + _GO_GUARD + "\t*p = 0xFFFF\n" + _GO_STORE),
    ),
    "go_pointer_given_to_a_call": (
        "s.go",
        _go(
            "\tif *slice_num >= 0xFFFF {\n\t\treturn\n\t}\n\tadvance(slice_num)\n"
            "\tslice_table[index] = *slice_num\n",
            args="slice_table []int, slice_num *int, index int",
        ),
    ),
    "rust_macro_changes_its_argument": (
        "s.rs",
        "fn put(slice_table: &mut [u32], mut slice_num: u32, index: usize) {\n"
        "    slice_table[0] = 0xFFFF;\n    if slice_num >= 0xFFFF {\n        return;\n    }\n"
        "    bump!(slice_num);\n    slice_table[index] = slice_num;\n}\n",
    ),
    "c_macro_changes_its_argument": (
        "s.c",
        _c(
            "  if (slice_num >= 0xFFFF) return;\n  NEXT_ID(slice_num);\n" + _JS_STORE,
            before="#define NEXT_ID(n) ((n)++)\n",
        ),
    ),
    "c_global_changed_by_a_call": (
        "s.c",
        _c(
            "  if (slice_num >= 0xFFFF) return;\n  advance();\n" + _JS_STORE,
            args="int index",
            before="static unsigned slice_num;\nstatic void advance(void) { slice_num++; }\n",
        ),
    ),
    "c_static_local": (
        "s.c",
        _c(
            "  static unsigned slice_num;\n  if (slice_num >= 0xFFFF) return;\n  put(index);\n"
            + _JS_STORE,
            args="int index",
        ),
    ),
    "c_local_of_an_inner_block": (
        "s.c",
        _c(
            "  if (index) {\n    unsigned slice_num = 1;\n    use(slice_num);\n  }\n"
            "  if (slice_num >= 0xFFFF) return;\n  advance();\n" + _JS_STORE,
            args="int index",
        ),
    ),
    "cpp_stream_reads_into_the_value": (
        "s.cpp",
        _c("  if (slice_num >= 0xFFFF) return;\n  in >> slice_num;\n" + _JS_STORE),
    ),
    "cpp_reference_made_before_the_guard": (
        "s.cpp",
        _c("  unsigned &r = slice_num;\n" + _C_GUARD + "  r = 0xFFFF;\n" + _JS_STORE),
    ),
    "js_element_field_written_through_its_path": (
        "s.js",
        _javascript(
            "  const s = fast.slices[0];\n  if (s.num >= 0xFFFF) return;\n"
            "  fast.slices[0].num = index;\n  slice_table[index] = s.num;\n"
        ),
    ),
    "js_table_has_a_second_name": (
        "s.js",
        _javascript(
            "  let slice_num = index;\n  const t = slice_table;\n  t[index] = slice_num;\n"
            + _JS_GUARD
            + _JS_STORE
        ),
    ),
    "js_typed_array_cuts_its_fill_value": (
        "s.js",
        "const slice_table = new Uint8Array(8).fill(0xFFFF);\n"
        "function put(slice_num, index) {\n" + _JS_GUARD + _JS_STORE + "}\n",
    ),
    "js_typed_array_stores_minus_one_as_the_reserved_value": (
        "s.js",
        "const slice_table = new Uint16Array(8).fill(0xFFFF);\n"
        "function put(slice_num, index) {\n" + _JS_GUARD + _JS_STORE + "}\n",
    ),
    "js_typed_array_cuts_a_larger_value": (
        "s.js",
        "const slice_table = new Uint16Array(8).fill(0xFFFF);\n"
        "function put(slice_num, index) {\n" + _JS_GUARD.replace(">=", "==") + _JS_STORE + "}\n",
    ),
    "go_target_of_a_pointer_written_directly": (
        "s.go",
        _go(
            "\tp := &slice_num\n\tif *p >= 0xFFFF {\n\t\treturn\n\t}\n\tslice_num = index\n"
            "\tslice_table[index] = *p\n"
        ),
    ),
    "go_target_of_a_copied_pointer_written_directly": (
        "s.go",
        _go(
            "\tp := &slice_num\n\tq := p\n\tif *q >= 0xFFFF {\n\t\treturn\n\t}\n"
            "\tslice_num = index\n\tslice_table[index] = *q\n"
        ),
    ),
    "go_target_of_a_pointer_changed_by_a_goroutine": (
        "s.go",
        _go(
            "\tp := &slice_num\n\tgo func() {\n\t\t<-ch\n\t\tslice_num = 0xFFFF\n\t}()\n"
            "\tif *p >= 0xFFFF {\n\t\treturn\n\t}\n\tslice_table[index] = *p\n"
        ),
    ),
    "go_field_written_through_the_element": (
        "s.go",
        _go(
            "\ts := &h.slices[0]\n\tif s.num >= 0xFFFF {\n\t\treturn\n\t}\n"
            "\th.slices[0].num = index\n\tslice_table[index] = s.num\n",
            args="slice_table []int, h *H, index int",
        ),
    ),
    "go_struct_replaced_behind_a_pointer": (
        "s.go",
        _go(
            "\tp := &h\n\tif p.num >= 0xFFFF {\n\t\treturn\n\t}\n\th = other\n"
            "\tslice_table[index] = p.num\n",
            args="slice_table []int, h H, other H, index int",
        ),
    ),
    "c_target_of_a_pointer_written_directly": (
        "s.c",
        _c(
            "  unsigned *p = &slice_num;\n  if (*p >= 0xFFFF) return;\n  slice_num = fast;\n"
            "  slice_table[index] = *p;\n"
        ),
    ),
    "c_global_behind_a_pointer_from_the_caller": (
        "s.c",
        _c(
            "  if (*p >= 0xFFFF) return;\n  slice_num = fast;\n  slice_table[index] = *p;\n",
            args="unsigned *p, int index, int fast",
            before="unsigned slice_num;\n",
        )
        + "void run(int i, int f) {\n  put(&slice_num, i, f);\n}\n",
    ),
    "c_field_written_inside_the_test": (
        "s.c",
        _c(
            "  if (g->num >= 0xFFFF || (h->num = fast)) return;\n  slice_table[index] = g->num;\n",
            args="H *g, H *h, int index, int fast",
        ),
    ),
    "c_struct_replaced_behind_a_pointer": (
        "s.c",
        _c(
            "  H *g = &h;\n  if (g->num >= 0xFFFF) return;\n  h = o;\n"
            "  slice_table[index] = g->num;\n",
            args="H h, H o, int index",
        ),
    ),
    "c_same_memory_behind_two_pointers": (
        "s.c",
        _c(
            "  if (*p >= 0xFFFF) return;\n  *q = fast;\n  slice_table[index] = *p;\n",
            args="unsigned *p, unsigned *q, int index, int fast",
        ),
    ),
    "cpp_field_written_through_this": (
        "s.cpp",
        _c(
            _C_GUARD + "  this->slice_num = fast;\n" + _JS_STORE,
            args="int index, int fast",
        ),
    ),
    "cpp_field_read_through_this": (
        "s.cpp",
        _c(
            "  if (this->slice_num >= 0xFFFF) return;\n  slice_num = fast;\n"
            "  slice_table[index] = this->slice_num;\n",
            args="int index, int fast",
        ),
    ),
    "cpp_this_is_replaced": (
        "s.cpp",
        _c(_C_GUARD + "  *this = other;\n" + _JS_STORE, args="const T &other, int index"),
    ),
    "cpp_two_references_to_one_value": (
        "s.cpp",
        _c(
            _C_GUARD + "  other = fast;\n" + _JS_STORE,
            args="unsigned &slice_num, unsigned &other, int index, int fast",
        ),
    ),
    "cpp_constructor_keeps_the_table": (
        "s.cpp",
        _c(
            "  std::span<uint16_t> view(slice_table);\n  view[index] = slice_num;\n"
            + _C_GUARD
            + _JS_STORE
        ),
    ),
    "cpp_constructor_takes_the_value_by_reference": (
        "s.cpp",
        _c(_C_GUARD + "  Bump bump(slice_num);\n" + _JS_STORE),
    ),
    "cpp_braced_constructor_takes_the_value_by_reference": (
        "s.cpp",
        _c(_C_GUARD + "  Bump bump{slice_num};\n" + _JS_STORE),
    ),
    "cpp_temporary_takes_the_value_by_reference": (
        "s.cpp",
        _c(_C_GUARD + "  Bump{slice_num};\n" + _JS_STORE),
    ),
    "cpp_constructor_changes_a_field": (
        "s.cpp",
        _c(_C_GUARD + "  Bump bump(index);\n" + _JS_STORE, args="int index"),
    ),
    "cpp_function_returns_a_reference_to_an_element": (
        "s.cpp",
        _c(_C_GUARD + _JS_STORE, before="uint16_t &slot(int i) { return slice_table[i]; }\n"),
    ),
    "c_macro_stores_into_the_table": (
        "s.c",
        _c(_C_GUARD + _JS_STORE, before="#define SET(i, n) slice_table[i] = (n)\n"),
    ),
    "c_macro_names_the_table": (
        "s.c",
        _c(_C_GUARD + _JS_STORE, before="#define TAB slice_table\n"),
    ),
    "c_value_is_signed": (
        "s.c",
        _c(_C_GUARD + _JS_STORE, args="int slice_num, int index"),
    ),
    "c_lambda_changes_a_captured_reference": (
        "s.cpp",
        _c(
            "  auto set = [&r = slice_num] { r = 0xFFFF; };\n" + _C_GUARD + "  set();\n" + _JS_STORE
        ),
    ),
    "c_lambda_captures_the_value_by_reference": (
        "s.cpp",
        _c("  keep([&slice_num] {});\n" + _C_GUARD + "  run();\n" + _JS_STORE),
    ),
    "c_lambda_captures_all_by_reference": (
        "s.cpp",
        _c("  keep([&] { return slice_num; });\n" + _C_GUARD + "  run();\n" + _JS_STORE),
    ),
    "c_second_name_by_decltype": (
        "s.cpp",
        _c("  decltype(auto) r = (slice_num);\n" + _C_GUARD + "  r = 0xFFFF;\n" + _JS_STORE),
    ),
    "c_pointer_to_an_element_by_addition": (
        "s.c",
        _c(
            "  S *s = h->slices + i;\n  if (s->num >= 0xFFFF) return;\n  h->slices[i] = next;\n"
            "  slice_table[index] = s->num;\n",
            args="H *h, S next, int i, int index",
            before="typedef struct { unsigned num; } S;\n",
        ),
    ),
    "c_pointer_to_an_element_by_assignment": (
        "s.c",
        _c(
            "  S *s;\n  s = h->slices + i;\n  if (s->num >= 0xFFFF) return;\n  h->slices[i] = next;\n"
            "  slice_table[index] = s->num;\n",
            args="H *h, S next, int i, int index",
            before="typedef struct { unsigned num; } S;\n",
        ),
    ),
    "c_pointer_to_an_element_by_array_name": (
        "s.c",
        _c(
            "  S arr[2];\n  S *s = arr;\n  if (s->num >= 0xFFFF) return;\n  arr[0] = next;\n"
            "  slice_table[index] = s->num;\n",
            args="H *h, S next, int i, int index",
            before="typedef struct { unsigned num; } S;\n",
        ),
    ),
    "python_lock_taken_after_the_check": (
        "s.py",
        _python(
            "if self.slice_num >= 0xFFFF:\n    return None\nwith self.lock:\n"
            "    state_table[index] = self.slice_num\n"
        ),
    ),
    "python_loop_over_an_object": (
        "s.py",
        _python(
            "if self.slice_num >= 0xFFFF:\n    return None\nfor index in self.blocks:\n"
            "    state_table[index] = self.slice_num\n"
        ),
    ),
    "python_table_reached_by_name": (
        "s.py",
        _python("globals()['state_table'][index] = slice_num\n" + _GUARD + _STORE),
    ),
    "python_other_key_with_a_space": (
        "s.py",
        _python("if h['a b'] >= 0xFFFF:\n    return None\nstate_table[index] = h['ab']\n"),
    ),
    "javascript_arguments": (
        "s.js",
        _JS_TABLE
        + "function put(slice_num, index) {\n"
        + _JS_GUARD
        + "  arguments[0] = 0xFFFF;\n"
        + _JS_STORE
        + "}\n",
    ),
    "javascript_global_object": (
        "s.js",
        _JS_TABLE
        + "var slice_num = 0;\nfunction put(raw, index) {\n"
        + _JS_GUARD
        + "  globalThis.slice_num = raw;\n"
        + _JS_STORE
        + "}\n",
    ),
    "javascript_field_written_by_computed_key": (
        "s.js",
        _JS_TABLE + "function put(h, g, key, raw, index) {\n  if (h.slice_num >= 0xFFFF) return;\n"
        "  g[key] = raw;\n  slice_table[index] = h.slice_num;\n}\n",
    ),
    "python_comprehension_over_an_object": (
        "s.py",
        _python(
            "if self.slice_num >= 0xFFFF:\n    return None\nseen = [b for b in self.blocks]\n"
            "state_table[index] = self.slice_num\n"
        ),
    ),
    "javascript_field_written_by_key": (
        "s.js",
        _JS_TABLE + "function put(h, g, raw, index) {\n  if (h.slice_num >= 0xFFFF) return;\n"
        "  g['slice_num'] = raw;\n  slice_table[index] = h.slice_num;\n}\n",
    ),
    "go_loop_over_a_channel": (
        "s.go",
        _go(
            "\tif h.num >= 0xFFFF {\n\t\treturn\n\t}\n\tfor index := range ch {\n"
            "\t\tslice_table[index] = h.num\n\t}\n",
            args="slice_table []int, h *H, ch chan int",
        ),
    ),
    "c_macro_adds_the_end_of_the_name_of_the_table": (
        "s.c",
        _c(
            _C_GUARD + _JS_STORE + "  T(slice)[0] = index;\n",
            before="#define T(x) x##_table\n",
        ),
    ),
    "c_macro_puts_the_name_of_the_table_together": (
        "s.c",
        _c(
            _C_GUARD + _JS_STORE + "  T(table)[0] = index;\n",
            before="#define T(x) slice_##x\n",
        ),
    ),
    "named_sentinel_with_another_value": (
        "s.py",
        "INVALID_SLICE = 0xFF\n" + _python(_GUARD + _STORE).replace("[0xFFFF]", "[INVALID_SLICE]"),
    ),
    "named_sentinel_without_a_value": (
        "s.py",
        _python(_GUARD + _STORE).replace("[0xFFFF]", "[INVALID_SLICE]"),
    ),
    "one_of_two_sentinels_without_a_value": (
        "s.py",
        _python(_GUARD + _STORE).replace("[0xFFFF]", "[0xFFFF, INVALID_SLICE]"),
    ),
    "one_of_two_sentinels_is_negative": (
        "s.py",
        _python(_GUARD + _STORE).replace("[0xFFFF]", "[0xFFFF, -1]"),
    ),
    "signed_maximum": (
        "s.py",
        _python(_GUARD + _STORE).replace("[0xFFFF]", "[INT16_MAX]"),
    ),
    "named_limit_above_the_reserved_value": (
        "s.py",
        "MAX_COUNT = 0x20000\n" + _python(_GUARD.replace("0xFFFF", "MAX_COUNT") + _STORE),
    ),
    "named_limit_with_two_values": (
        "s.py",
        "MAX_COUNT = 0x10\nMAX_COUNT = 0x20000\n"
        + _python(_GUARD.replace("0xFFFF", "MAX_COUNT") + _STORE),
    ),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [_MECHANICAL, _refute(_NO_GUARD)], ids=["mechanical", "model"])
@pytest.mark.parametrize(("file", "text"), _OPEN_FILES.values(), ids=_OPEN_FILES.keys())
async def test_a_store_whose_value_can_change_is_not_rejected(tmp_path, file, text, answer) -> None:
    kinds = await _certificates(tmp_path, file, text, answer, _SENTINEL)

    assert kinds == {CertificateKind.INCOMPLETE}


_GUARDED_STORES = {
    "python": ("store.py", _python(_GUARD + _STORE)),
    "python_store_inside_a_later_branch": (
        "store.py",
        _python(_GUARD + "if fast:\n    state_table[index] = slice_num\n"),
    ),
    "python_condition_over_two_lines": (
        "store.py",
        _python("if (slice_num >= 0xFFFF\n        or fast):\n    return None\n" + _STORE),
    ),
    "python_store_with_a_comment": (
        "store.py",
        _python(_GUARD + "state_table[index] = slice_num  # not reserved\n"),
    ),
    "python_table_with_a_named_size": (
        "store.py",
        _python(_GUARD + _STORE).replace("* 8", "* SIZE"),
    ),
    "python_local_across_a_call": ("store.py", _python(_GUARD + "log(index)\n" + _STORE)),
    "python_field_stored_twice": (
        "store.py",
        _python(
            "if self.slice_num >= 0xFFFF:\n    return None\nstate_table[0] = self.slice_num\n"
            "state_table[1] = self.slice_num\n"
        ),
    ),
    "python_flipped_comparison": (
        "store.py",
        _python("if 0xFFFF <= slice_num:\n    return None\n" + _STORE),
    ),
    "python_table_read_back": (
        "store.py",
        _python(_GUARD + _STORE + "return state_table[fast]\n"),
    ),
    "c_function": ("store.c", _c(_C_GUARD + _JS_STORE)),
    "javascript_field": (
        "store.js",
        _JS_TABLE + "function put(h, index) {\n  if (h.slice_num >= 0xFFFF) return;\n"
        "  slice_table[index] = h.slice_num;\n}\n",
    ),
    "c_macro_with_the_end_of_another_name": (
        "store.c",
        _c(
            _C_GUARD + _JS_STORE + "  T(slice)[0] = index;\n",
            before="#define T(e) old_##e##_table_v2\n",
        ),
    ),
    "c_value_in_parentheses": (
        "store.c",
        _c("  if ((slice_num) >= 0xFFFF) return;\n  slice_table[index] = (slice_num);\n"),
    ),
    "c_value_behind_a_pointer": (
        "store.c",
        _c(
            "  if ((*p) >= 0xFFFF) return;\n  slice_table[index] = *p;\n",
            args="unsigned *p, int index",
        ),
    ),
    "c_element_of_a_field": (
        "store.c",
        _c(
            "  if (h->ids[index] >= 0xFFFF) return;\n  slice_table[index] = h->ids[index];\n",
            args="struct H *h, int index",
            before="struct H { unsigned ids[4]; };\nstruct Stats { int ids; };\n",
        ),
    ),
    "c_field_of_an_inner_struct": (
        "store.c",
        _c(
            "  if (h->in.num >= 0xFFFF) return;\n  slice_table[index] = h->in.num;\n",
            args="HP h, int index",
            before="typedef struct { struct { unsigned num; } in; } *HP;\n",
        ),
    ),
    "cpp_method_outside_its_class": (
        "store.cpp",
        _c(
            _C_GUARD + _JS_STORE,
            args="int index",
            before="struct Put {\n  void put(int slice_num);\n  unsigned slice_num;\n};\n",
        ).replace("void put(int index)", "void Put::put(int index)"),
    ),
    "cpp_field_of_this": (
        "store.cpp",
        _c(
            "  if (this->slice_num >= 0xFFFF) return;\n  slice_table[index] = this->slice_num;\n",
            args="int index",
            before="struct Put { unsigned slice_num; };\n",
        ).replace("void put(", "void Put::put("),
    ),
    "cpp_lambda_with_its_own_value": (
        "store.cpp",
        _c(
            "  auto f = [&](unsigned slice_num) {\n" + _C_GUARD + _JS_STORE + "  };\n",
            args="int index",
        ),
    ),
    "c_type_of_two_words": (
        "store.c",
        _c(_C_GUARD + _JS_STORE, args="unsigned int slice_num, int index"),
    ),
    "c_field": (
        "store.c",
        _c(
            "  if (h->slice_num >= 0xFFFF) return;\n  slice_table[index] = h->slice_num;\n",
            args="H *h, int index",
            before="typedef struct { uint32_t slice_num; } H;\n",
        ),
    ),
    "cpp_method": (
        "store.cpp",
        "class Table {\n  std::uint16_t slice_table[8];\n  size_t slice_num;\n"
        "  void init() { memset(slice_table, 0xFFFF, 16); }\n  void put(int index) {\n"
        "    if (slice_num >= 0xFFFF) return;\n    slice_table[index] = slice_num;\n  }\n};\n",
    ),
    "javascript_table_made_in_a_constructor": (
        "store.js",
        "class Slices {\n  constructor() { this.slice_table = [0xFFFF]; }\n"
        "  put(slice_num, index) {\n    if (slice_num >= 0xFFFF) return;\n"
        "    this.slice_table[index] = slice_num;\n  }\n}\n",
    ),
    "javascript_filled_table": (
        "store.js",
        "const slice_table = new Array(SIZE).fill(0xFFFF);\n"
        "function put(slice_num, index) {\n"
        "  if (slice_num >= 0xFFFF) return;\n  slice_table[index] = slice_num;\n}\n",
    ),
    "python_method": (
        "store.py",
        "state_table = [0xFFFF] * 8\nclass Table:\n    def put(self, slice_num, index):\n"
        "        if slice_num >= 0xFFFF:\n            raise ValueError\n"
        "        state_table[index] = slice_num\n",
    ),
    "javascript_function": (
        "store.js",
        "let slice_table = [0xFFFF];\nfunction put(slice_num, index) {\n"
        "  if (slice_num >= 0xFFFF) return;\n  slice_table[index] = slice_num;\n}\n",
    ),
    "javascript_method": (
        "store.js",
        "let slice_table = [0xFFFF];\nclass Table {\n  put(slice_num, index) {\n"
        "    if (slice_num >= 0xFFFF) {\n      throw new Error('full');\n    }\n"
        "    slice_table[index] = slice_num;\n  }\n}\n",
    ),
    "go_function": (
        "store.go",
        "package store\n\nfunc put(slice_table []int, slice_num int, index int) {\n"
        "\tslice_table[0] = 0xFFFF\n\tif slice_num >= 0xFFFF {\n\t\treturn\n\t}\n"
        "\tslice_table[index] = slice_num\n}\n",
    ),
    "rust_function": (
        "store.rs",
        "fn put(slice_table: &mut [u32], slice_num: u32, index: usize) {\n"
        "    slice_table[0] = 0xFFFF;\n    if slice_num >= 0xFFFF {\n        return;\n    }\n"
        "    slice_table[index] = slice_num;\n}\n",
    ),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [_MECHANICAL, _refute(_NO_GUARD)], ids=["mechanical", "model"])
@pytest.mark.parametrize(("file", "text"), _GUARDED_STORES.values(), ids=_GUARDED_STORES.keys())
async def test_a_guarded_store_is_still_rejected(tmp_path, file, text, answer) -> None:
    kinds = await _certificates(tmp_path, file, text, answer, _SENTINEL)

    assert kinds == {CertificateKind.REJECTION}


# The mechanical rule needs an unsigned value and a table that is as wide as the reserved
# number. `slice_num == 0xFFFF` lets 0x1FFFF through, which a 16-bit table stores as
# 0xFFFF, and in `-1` the number itself depends on the width. A model may judge these.
_WIDTH = {
    "value_that_nothing_declares": _c(
        "  if (h->slice_num >= 0xFFFF) return;\n  slice_table[index] = h->slice_num;\n",
        args="H *h, int index",
        before="#include <codec/frame.h>\n",
    ),
    "table_of_unknown_type": _c(_C_GUARD + _JS_STORE).replace("uint16_t", "slice_t"),
    "table_of_pointers": _c(_C_GUARD + _JS_STORE).replace("slice_table[8]", "*slice_table[8]"),
    "table_is_narrower": _c(_C_GUARD + _JS_STORE).replace("uint16_t", "uint8_t"),
    "table_is_wider": _c(_C_GUARD + _JS_STORE).replace("uint16_t", "uint32_t"),
    "signed_value_with_both_ends_tested": _c(
        "  if (slice_num < 0 || slice_num >= 0xFFFF) return;\n" + _JS_STORE,
        args="int slice_num, int index",
    ),
    "equality": _c("  if (slice_num == 0xFFFF) return;\n" + _JS_STORE),
    "filled_with_minus_one": _c("  if (slice_num >= 0xFFFF) return;\n" + _JS_STORE).replace(
        "slice_table, 0xFFFF", "slice_table, -1"
    ),
}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        (_MECHANICAL, CertificateKind.INCOMPLETE),
        (_refute(_NO_GUARD), CertificateKind.REJECTION),
    ],
    ids=["mechanical", "model"],
)
@pytest.mark.parametrize("text", _WIDTH.values(), ids=_WIDTH.keys())
async def test_the_width_of_a_table_is_left_to_the_model(tmp_path, text, answer, expected) -> None:
    kinds = await _certificates(tmp_path, "s.c", text, answer, _SENTINEL)

    assert kinds == {expected}


_FIELD_STORE = "  if (h->slice_num >= 0xFFFF) return;\n  slice_table[index] = h->slice_num;\n"
_OTHER_STRUCT = "struct Stats { unsigned slice_num; };\n"


def _computed(value: str, args: str = "int slice_num, int *p, int *ids, int k, int index") -> str:
    return _c(f"  if ({value} >= 0xFFFF) return;\n  slice_table[index] = {value};\n", args=args)


# In each of these -1 can pass the guard and be stored as 0xFFFF, or the source does not
# show that it cannot.
_POSSIBLY_NEGATIVE = {
    "parentheses": _computed("(slice_num)"),
    "dereference": _computed("(*p)"),
    "sum": _computed("slice_num + 1"),
    "difference": _computed("slice_num - 1"),
    "conditional": _computed("(k ? slice_num : 1)"),
    "cast": _computed("(int)slice_num"),
    "index_first": _computed("0[ids]"),
    "sum_of_unsigned_values": _computed(
        "slice_num - k", args="unsigned slice_num, int k, int index"
    ),
    **{
        kind: _c(_C_GUARD + _JS_STORE, args=f"{kind} slice_num, int index")
        for kind in ("signed long", "short signed", "intmax_t", "int_fast32_t", "slice_t")
    },
    "typedef": _c(
        _C_GUARD + _JS_STORE, args="num_t slice_num, int index", before="typedef int num_t;\n"
    ),
    "enum": _c(
        _C_GUARD + _JS_STORE,
        args="enum kind slice_num, int index",
        before="enum kind { A = -1 };\n",
    ),
    "standard_name_defined_again": _c(
        _C_GUARD + _JS_STORE, args="uint32_t slice_num, int index", before="typedef int uint32_t;\n"
    ),
    "standard_name_as_a_macro": _c(
        _C_GUARD + _JS_STORE, args="uint32_t slice_num, int index", before="#define uint32_t int\n"
    ),
    "field_of_an_unseen_struct": _c(
        _FIELD_STORE, args="H *h, int index", before="#include <codec/frame.h>\n" + _OTHER_STRUCT
    ),
    "field_of_an_unseen_type_with_the_name_of_a_struct": _c(
        _FIELD_STORE,
        args="H *h, int index",
        before="#include <codec/frame.h>\nstruct H { unsigned slice_num; };\n",
    ),
    "field_from_a_macro": _c(
        _FIELD_STORE,
        args="H *h, int index",
        before="#define COMMON int slice_num;\ntypedef struct { COMMON } H;\n" + _OTHER_STRUCT,
    ),
    "field_of_a_struct_with_two_bodies": _c(
        _FIELD_STORE,
        args="struct H *h, int index",
        before="#ifdef OLD\nstruct H { unsigned slice_num; };\n#else\nstruct H { int n; };\n#endif\n",
    ),
    "bit_field": _c(
        _FIELD_STORE,
        args="struct H *h, int index",
        before="struct H { unsigned slice_num : 20; };\n",
    ),
    "second_local_of_that_name": _c(
        "  if (fast) {\n    int slice_num = next();\n" + _C_GUARD + _JS_STORE + "  }\n"
    ),
    "field_of_a_union": _c(
        "  if (u->slice_num >= 0xFFFF) return;\n  u->raw = raw;\n"
        "  slice_table[index] = u->slice_num;\n",
        args="U *u, unsigned raw, int index",
        before="typedef union { unsigned slice_num; unsigned raw; } U;\n",
    ),
    "enumerator": _c(
        _C_GUARD + _JS_STORE, args="int index", before="enum { slice_num = -1 };\n" + _OTHER_STRUCT
    ),
    "macro_with_the_name_of_a_global": _c(
        _C_GUARD + _JS_STORE,
        args="int index",
        before="extern unsigned slice_num;\n#define slice_num (-1)\n",
    ),
    "global_named_in_another_macro": _c(
        _C_GUARD + _JS_STORE,
        args="int index",
        before="extern unsigned slice_num;\n#define LOCAL int slice_num = -1;\n",
    ),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [_MECHANICAL, _refute(_NO_GUARD)], ids=["mechanical", "model"])
@pytest.mark.parametrize("text", _POSSIBLY_NEGATIVE.values(), ids=_POSSIBLY_NEGATIVE.keys())
async def test_a_c_value_that_may_be_negative_is_not_rejected(tmp_path, text, answer) -> None:
    kinds = await _certificates(tmp_path, "s.c", text, answer, _SENTINEL)

    assert kinds == {CertificateKind.INCOMPLETE}


# The same for names that only C++ can declare. The global has another type.
_CPP_NAMES = {
    "template_parameter": _c(
        _C_GUARD + _JS_STORE, args="int index", before="extern unsigned slice_num;\n"
    ).replace("void put(", "template <int slice_num> void put("),
    "structured_binding": _c(
        "  auto [b, slice_num] = get();\n" + _C_GUARD + _JS_STORE,
        args="int index",
        before="extern unsigned slice_num;\n",
    ),
    "lambda_capture": _c(
        "  auto f = [slice_num = raw](int index) {\n" + _C_GUARD + _JS_STORE + "  };\n  f(0);\n",
        args="unsigned slice_num, int raw",
    ),
    "field_behind_an_operator": _c(
        _FIELD_STORE,
        args="H h, int index",
        before="struct K { int slice_num; };\nstruct H { unsigned slice_num; K *operator->(); };\n",
    ),
    "field_from_a_macro_of_another_header": (
        "extern unsigned slice_num;\nuint16_t slice_table[8];\nstruct Put {\n  COMMON_FIELDS\n"
        "  void init() { memset(slice_table, 0xFFFF, 16); }\n  void put(int index) {\n"
        + _C_GUARD
        + _JS_STORE
        + "  }\n};\n"
    ),
    "inherited_field": (
        "extern unsigned slice_num;\nuint16_t slice_table[8];\nstruct Put : Base {\n"
        "  void init() { memset(slice_table, 0xFFFF, 16); }\n  void put(int index) {\n"
        + _C_GUARD
        + _JS_STORE
        + "  }\n};\n"
    ),
    "field_of_an_unseen_class": _c(
        _C_GUARD + _JS_STORE, args="int index", before="extern unsigned slice_num;\n"
    ).replace("void put(", "void Put::put("),
    "field_of_an_unseen_class_in_a_method_that_returns_a_reference": _c(
        _C_GUARD + _JS_STORE + "  return *this;\n",
        args="int index",
        before="extern unsigned slice_num;\n",
    ).replace("void put(", "Put &Put::put("),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [_MECHANICAL, _refute(_NO_GUARD)], ids=["mechanical", "model"])
@pytest.mark.parametrize("text", _CPP_NAMES.values(), ids=_CPP_NAMES.keys())
async def test_a_cpp_name_without_a_known_type_is_not_rejected(tmp_path, text, answer) -> None:
    kinds = await _certificates(tmp_path, "s.cpp", text, answer, _SENTINEL)

    assert kinds == {CertificateKind.INCOMPLETE}


_GLOBAL = _c(_C_GUARD + _JS_STORE, args="int index", before="#include <lib.h>\n")
_FIELD = _c(_FIELD_STORE, args="H *h, int index", before="#include <lib.h>\n")
_LOCAL = _c(_C_GUARD + _JS_STORE, args="uint32_t slice_num, int index")


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [_MECHANICAL, _refute(_NO_GUARD)], ids=["mechanical", "model"])
@pytest.mark.parametrize(
    ("text", "include", "other", "code", "settled"),
    [
        # `slice_num` and `H` are those of `lib.h`, which nobody can see.
        (_GLOBAL, "", "o.c", "static unsigned slice_num;\n", False),
        (_GLOBAL, "", "o.c", "unsigned slice_num;\n", False),
        (_GLOBAL, "", "o.h", "extern unsigned slice_num;\n", False),
        (_GLOBAL, "#include <o.h>\n", "o.h", "extern unsigned slice_num;\n", False),
        (_FIELD, "", "o.c", "typedef struct { unsigned slice_num; } H;\n", False),
        (_GLOBAL, '#include "o.h"\n', "o.h", "extern unsigned slice_num;\n", True),
        (_GLOBAL, '#include "o.h"\n', "inc/o.h", "extern unsigned slice_num;\n", True),
        (_FIELD, '#include "o.h"\n', "o.h", "typedef struct { unsigned slice_num; } H;\n", True),
        # Each of these two files has a variable of its own.
        (_GLOBAL, "static unsigned slice_num;\n", "o.c", "static int slice_num;\n", True),
        # The grammar does not read `.inc`, so its words are all that is known.
        (_LOCAL, '#include "o.inc"\n', "o.inc", "typedef int uint32_t;\n", False),
        (_LOCAL, '#include "o.inc"\n', "o.inc", "#define slice_num raw\n", False),
        (_LOCAL, '#include "o.inc"\n', "o.inc", "extern int other;\n", True),
        (_GLOBAL, '#include "o.inc"\n', "o.inc", "extern int slice_num;\n", False),
        (_FIELD, '#include "o.inc"\n', "o.inc", "typedef struct { int slice_num; } H;\n", False),
        (_GLOBAL, "#define SHARED extern int slice_num;\nSHARED\n", "o.c", "int x;\n", False),
    ],
    ids=[
        "static",
        "global",
        "header_that_is_not_included",
        "header_of_the_system",
        "struct",
        "included_header",
        "included_header_in_a_folder",
        "struct_in_an_included_header",
        "static_in_each_file",
        "typedef_in_an_unparsed_file",
        "macro_in_an_unparsed_file",
        "another_name_in_an_unparsed_file",
        "extern_in_an_unparsed_file",
        "struct_in_an_unparsed_file",
        "extern_in_a_macro",
    ],
)
async def test_a_c_type_from_another_file_counts_only_when_it_is_included(
    tmp_path, text, include, other, code, settled, answer
) -> None:
    (tmp_path / "repo" / other).parent.mkdir(parents=True)
    (tmp_path / "repo" / other).write_text(code)

    kinds = await _certificates(tmp_path, "s.c", include + text, answer, _SENTINEL)

    assert kinds == {CertificateKind.REJECTION if settled else CertificateKind.INCOMPLETE}


@pytest.mark.asyncio
@pytest.mark.parametrize("word", ["uint16_t", "slice_table"])
@pytest.mark.parametrize(
    ("other", "include", "settled"),
    [
        ("README.md", "", True),
        ("CHANGELOG.md", "", True),
        ("docs/table.rst", "", True),
        ("docs/table.adoc", "", True),
        ("Copying", "", True),
        ("LICENSE.txt", "", True),
        ("NOTICE", "", True),
        ("authors.ts", "", False),
        ("license.vue", "", False),
        ("notice.inc", "", False),
        ("LICENSE.MIT", "", False),
        ("raw.inc", "", False),
        ("notes.txt", "", False),
        ("table", "", False),
        ("README.md", '#include "README.md"\n', False),
        ("docs/README.md", "#include <docs/README.md>\n", False),
        ("docs/README.md", '#include "docs\\\\readme.md"\n', False),
        ("README.md", '#include "other.md"\n', True),
        ("README.md", '#include "readme.h"\n', True),
    ],
)
async def test_a_word_in_documentation_counts_only_when_c_includes_the_file(
    tmp_path, word, other, include, settled
) -> None:
    (tmp_path / "repo" / other).parent.mkdir(parents=True)
    (tmp_path / "repo" / other).write_text(f"Each {word} holds a slice number.\n")

    text = include + _c(_C_GUARD + _JS_STORE)
    kinds = await _certificates(tmp_path, "s.c", text, _MECHANICAL, _SENTINEL)

    assert kinds == {CertificateKind.REJECTION if settled else CertificateKind.INCOMPLETE}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "code",
    ["void g(void) { use(slice_table); }\n", '#include "README.md"\n'],
    ids=["uses_the_table", "includes_documentation"],
)
async def test_a_c_file_named_readme_is_read_as_code(tmp_path, code) -> None:
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "README.md").write_text("The slice_table holds slice numbers.\n")
    (tmp_path / "repo" / "readme.c").write_text(code)

    text = _c(_C_GUARD + _JS_STORE)
    kinds = await _certificates(tmp_path, "s.c", text, _MECHANICAL, _SENTINEL)

    assert kinds == {CertificateKind.INCOMPLETE}


def test_included_documentation_counts_when_it_is_listed_before_the_source(tmp_path) -> None:
    (tmp_path / "README.md").write_text("slice_table\n")
    (tmp_path / "s.c").write_text('#include "README.md"\n')

    syntax = read_syntax(tmp_path, [tmp_path / "README.md", tmp_path / "s.c"])

    assert "slice_table" in syntax.open_tables


def test_a_header_is_not_seen_when_two_files_match_its_name(tmp_path) -> None:
    for folder in ("one", "two"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "o.h").write_text("extern unsigned n;\n")
    use = "uint16_t t[8];\nvoid put(int i) {\n  t[i] = n;\n}\n"
    (tmp_path / "s.c").write_text('#include "o.h"\n' + use)
    (tmp_path / "one" / "s.c").write_text('#include "o.h"\n' + use)

    syntax = read_syntax(tmp_path, sorted(tmp_path.rglob("*.[ch]")))

    assert syntax.types_at(("s.c", 4))["value_type"] == "unknown"
    assert syntax.types_at(("one/s.c", 4))["value_type"] == "unsigned"


_RETURNS_A_REFERENCE = "inline uint16_t &slot(int i) { return slice_table[i]; }\n"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("name", "code", "expected"),
    [
        ("v.h", "inline int one() { return 1; }\n", CertificateKind.REJECTION),
        ("v.h", _RETURNS_A_REFERENCE, CertificateKind.INCOMPLETE),
        ("v.hpp", _RETURNS_A_REFERENCE, CertificateKind.INCOMPLETE),
        ("v.h", "void raw() {\n  View v(slice_table);\n}\n", CertificateKind.INCOMPLETE),
        # Neither language can parse this. The word is not a use that a rule refuses.
        ("v.h", "void f( {\nint n = sizeof(slice_table);\n", CertificateKind.INCOMPLETE),
        ("v.h", "void f(void) {\n  int n = sizeof(slice_table);\n}\n", CertificateKind.REJECTION),
    ],
    ids=["other_code", "reference", "hpp", "constructor", "does_not_parse", "harmless_use"],
)
async def test_a_header_is_read_as_cpp(tmp_path, name, code, expected) -> None:
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / name).write_text(code)

    kinds = await _certificates(tmp_path, "s.cpp", _c(_C_GUARD + _JS_STORE), _MECHANICAL, _SENTINEL)

    assert kinds == {expected}


@pytest.mark.parametrize(
    ("code", "last"),
    [
        ("  Bump b(n);\n", None),
        ("  in >> n;\n", None),
        ("  int template = 1;\n", 4),  # Only C can parse this.
    ],
    ids=["constructor", "stream", "c_only"],
)
def test_a_guard_in_a_header_follows_the_rules_of_its_language(tmp_path, code, last) -> None:
    text = "inline void put(unsigned n) {\n  if (n >= 9) return;\n" + code + "  use(n);\n}\n"

    held = _held_lines(tmp_path, "v.h", text)

    assert held.get(2, (3, None))[1] == last


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("before", "limit", "sentinel", "rejected"),
    [
        ("", "MAX_COUNT", "0xFFFF", True),
        ("MAX_COUNT = 0xFFFF\n", "MAX_COUNT", "0xFFFF", True),
        ("MAX_COUNT = limit()\n", "MAX_COUNT", "0xFFFF", False),
        ("INVALID_SLICE = 0xFFFF\n", "0xFFFF", "INVALID_SLICE", True),
        ("from limits import MAX_COUNT\n", "MAX_COUNT", "0xFFFF", True),
        ("MAX_COUNT, B = 0x20000, 1\n", "MAX_COUNT", "0xFFFF", False),
        ("MAX_COUNT = 0x10\nMAX_COUNT += 0x20000\n", "MAX_COUNT", "0xFFFF", False),
        ("for MAX_COUNT in limits: pass\n", "MAX_COUNT", "0xFFFF", False),
    ],
    ids=[
        "no_value_found",
        "value_found",
        "value_not_a_number",
        "sentinel_value_found",
        "imported",
        "set_in_a_tuple",
        "added_to",
        "set_by_a_loop",
    ],
)
async def test_a_named_number_is_looked_up_before_it_is_trusted(
    tmp_path, before, limit, sentinel, rejected
) -> None:
    text = _python(_GUARD.replace("0xFFFF", limit) + _STORE).replace("[0xFFFF]", f"[{sentinel}]")

    kinds = await _certificates(tmp_path, "s.py", before + text, _refute(_NO_GUARD), _SENTINEL)

    # The line that defines the name is a candidate of its own, which stays open.
    assert (CertificateKind.REJECTION in kinds) == rejected


# Each refutation rests on something that does not protect the operation.
_UNPROTECTED = {
    "guard_after_the_call": (
        "def run(user_input):\n    result = eval(user_input)\n"
        "    if not user_input.isdigit():\n        return None\n    return result\n",
        _INJECTION,
        _NO_ENCODING,
        "guard",
    ),
    "guard_on_a_key_with_a_space": (
        "def run(user_input):\n    if not user_input['a b'].isdigit():\n        return None\n"
        "    return eval(user_input['ab'])\n",
        _INJECTION,
        _NO_ENCODING,
        "guard",
    ),
    "guard_on_something_else": (
        "def run(user_input, fast):\n    if fast > 3:\n        return None\n"
        "    return eval(user_input)\n",
        _INJECTION,
        _NO_ENCODING,
        "guard",
    ),
    "one_of_two_inputs_checked": (
        "def run(user_input, query):\n    if not user_input.isdigit():\n        return None\n"
        "    return eval(user_input + query)\n",
        _INJECTION,
        _NO_ENCODING,
        "guard",
    ),
    "another_key_of_the_same_form": (
        "def run(user_input):\n    if not user_input['id'].isdigit():\n        return None\n"
        "    return eval(user_input['expr'])\n",
        _INJECTION,
        _NO_ENCODING,
        "guard",
    ),
    "input_changed_by_its_own_method": (
        "def run(user_input, tail):\n    if not user_input.isdigit():\n        return None\n"
        "    user_input.append(tail)\n    return eval(user_input)\n",
        _INJECTION,
        _NO_ENCODING,
        "guard",
    ),
    "one_test_is_no_comparison_and_a_call_follows": (
        "def run(user_input):\n    if user_input > 3 or not user_input:\n        return None\n"
        "    mutate(user_input)\n    return eval(user_input)\n",
        _INJECTION,
        _NO_ENCODING,
        "guard",
    ),
    "second_input_has_an_ordinary_name": (
        "def run(user_input, cmd):\n    if not user_input.isdigit():\n        return None\n"
        "    return eval(user_input + cmd)\n",
        _INJECTION,
        _NO_ENCODING,
        "guard",
    ),
    "second_input_comes_from_a_call": (
        "def run(user_input):\n    if not user_input.isdigit():\n        return None\n"
        "    return eval(user_input + tail())\n",
        _INJECTION,
        _NO_ENCODING,
        "guard",
    ),
    "second_input_on_the_next_line": (
        "def run(user_input, query):\n    if not user_input.isdigit():\n        return None\n"
        "    return execute(user_input,\n        query)\n",
        _INJECTION,
        _NO_ENCODING,
        "guard",
    ),
    "same_named_field_of_another_object": (
        "def run(user_input, config):\n    if not config.user_input.isdigit():\n"
        "        return None\n    return eval(user_input)\n",
        _INJECTION,
        _NO_ENCODING,
        "guard",
    ),
    "call_runs_in_a_generator": (
        "def run(user_input, fast):\n    if not user_input.isdigit():\n        return None\n"
        "    g = (\n        eval(user_input) for _ in fast)\n    user_input = tail()\n"
        "    return list(g)\n",
        _INJECTION,
        _NO_ENCODING,
        "guard",
    ),
    "input_shadowed_in_a_comprehension": (
        "def run(user_input, others):\n    if not user_input.isdigit():\n        return None\n"
        "    return [eval(user_input) for user_input in others]\n",
        _INJECTION,
        _NO_ENCODING,
        "guard",
    ),
    "input_changed_by_a_callee": (
        "def run(query):\n    if not query.is_safe():\n        return None\n    fill(query)\n"
        "    return execute(query)\n",
        _INJECTION,
        _NO_ENCODING,
        "guard",
    ),
    "length_test_names_nothing_the_read_uses": (
        "def field(data, offset, length, fast):\n    if fast > 8:\n        return None\n"
        "    return data[offset + length]\n",
        "parser_extent_boundary_contrast",
        "cursor_plus_length_exceeds_validated_boundary",
        "guard",
    ),
    "call_runs_in_a_closure": (
        "def run(user_input, pool):\n    if not user_input.isdigit():\n        return None\n"
        "    return pool.submit(lambda: eval(user_input))\n",
        _INJECTION,
        _NO_ENCODING,
        "guard",
    ),
    "input_replaced_after_the_guard": (
        "def run(user_input):\n    if not user_input.isdigit():\n        return None\n"
        "    user_input = user_input + tail()\n    return eval(user_input)\n",
        _INJECTION,
        _NO_ENCODING,
        "guard",
    ),
    "cites_the_call_instead_of_a_guard": (
        "def run(user_input):\n    if not user_input.isdigit():\n        return None\n"
        "    return eval(user_input)\n",
        _INJECTION,
        _NO_ENCODING,
        "call",
    ),
    "length_checked_after_the_read": (
        "def field(data, offset, length):\n    value = data[offset + length]\n"
        "    if offset + length >= len(data):\n        return None\n    return value\n",
        "parser_extent_boundary_contrast",
        "cursor_plus_length_exceeds_validated_boundary",
        "guard",
    ),
    "sentinel_refuted_by_the_store_itself": (
        _python(_STORE),
        _SENTINEL,
        _NO_GUARD,
        "assignment",
    ),
}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("text", "mechanism", "predicate", "kind"), _UNPROTECTED.values(), ids=_UNPROTECTED.keys()
)
async def test_a_refutation_must_rest_on_a_guard_that_holds(
    tmp_path, text, mechanism, predicate, kind
) -> None:
    answer = _refute(predicate, kind)

    kinds = await _certificates(tmp_path, "run.py", text, answer, mechanism)

    assert kinds == {CertificateKind.INCOMPLETE}


_PROTECTED = {
    "awaited_injection": (
        "async def run(db, query):\n    if not query.isalnum():\n        return None\n"
        "    return await db.execute(query)\n",
        _INJECTION,
        _NO_ENCODING,
    ),
    "injection_by_key": (
        "def run(user_input):\n    if not user_input['id'].isdigit():\n        return None\n"
        "    return eval(user_input['id'])\n",
        _INJECTION,
        _NO_ENCODING,
    ),
    "injection_by_key_of_a_tested_form": (
        "def run(user_input):\n    if not user_input.is_safe():\n        return None\n"
        "    return eval(user_input['id'])\n",
        _INJECTION,
        _NO_ENCODING,
    ),
    "injection_two_inputs": (
        "def run(user_input, query):\n    if not user_input.isdigit() or not query.isdigit():\n"
        "        return None\n    return eval(user_input + query)\n",
        _INJECTION,
        _NO_ENCODING,
    ),
    "parser": (
        "def field(data, offset, length):\n    if offset + length >= len(data):\n"
        "        return None\n    return data[offset + length]\n",
        "parser_extent_boundary_contrast",
        "cursor_plus_length_exceeds_validated_boundary",
    ),
    "allocation": (
        "def copy(source, size, room):\n    block = bytearray(room)\n    if size > room:\n"
        "        return None\n    block[0:size] = source\n    return block\n",
        "allocation_access_extent_contrast",
        "access_exceeds_live_object_bounds",
    ),
}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("text", "mechanism", "predicate"), _PROTECTED.values(), ids=_PROTECTED.keys()
)
async def test_a_guard_before_the_operation_still_refutes(
    tmp_path, text, mechanism, predicate
) -> None:
    kinds = await _certificates(tmp_path, "run.py", text, _refute(predicate), mechanism)

    assert kinds == {CertificateKind.REJECTION}


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [_MECHANICAL, _refute(_NO_GUARD)], ids=["mechanical", "model"])
async def test_minus_one_is_not_all_ones_in_python(tmp_path, answer) -> None:
    text = _python("if slice_num == 0xFFFF:\n    return None\n" + _STORE).replace(
        "0xFFFF] *", "-1] *"
    )

    kinds = await _certificates(tmp_path, "store.py", text, answer, _SENTINEL)

    assert kinds == {CertificateKind.INCOMPLETE}


def test_same_named_java_methods_do_not_share_a_guard(tmp_path) -> None:
    # Java has no grammar here, so the only name for a function is a line-based one.
    guard = "    if (user_input == null) return;\n"
    method = "  void run(String user_input) {{\n{guard}    {sink}(user_input);\n  }}\n"
    (tmp_path / "Two.java").write_text(
        "class Checked {\n" + method.format(guard=guard, sink="exec") + "}\n"
        "class Open {\n" + method.format(guard="", sink="exec") + "}\n"
    )
    (tmp_path / "One.java").write_text(
        "class Single {\n" + method.format(guard=guard, sink="eval") + "}\n"
    )
    facts = FactExtractor(tmp_path, "snapshot-1").extract().facts
    guards = {fact.id: fact.location.file for fact in facts if fact.kind == "guard"}

    candidates = CandidatePipeline().generate("snapshot-1", facts).candidates

    attached = {
        item.impact_sinks[0]: [guards[fact] for fact in item.fact_ids if fact in guards]
        for item in candidates
        if item.suspected_mechanism == _INJECTION
    }
    assert attached == {"exec": [], "eval": ["One.java"]}


@pytest.mark.asyncio
async def test_a_limit_one_past_the_end_does_not_settle_an_index(tmp_path) -> None:
    # `size == room` passes the guard and writes one element past the block.
    text = (
        "def put(size, room):\n    block = bytearray(room)\n    if size > room:\n"
        "        return None\n    block[size] = 1\n"
    )
    answer = _refute("access_exceeds_live_object_bounds", kind="none")

    kinds = await _certificates(
        tmp_path, "run.py", text, answer, "allocation_access_extent_contrast"
    )

    assert kinds == {CertificateKind.INCOMPLETE}


def _counterexample(predicate: str, kind: str):
    """Answer that supports every obligation until the falsifier contradicts one."""

    def answer(route, packet):
        if route != "proof_falsifier":
            return {
                "status": "proven",
                "conclusion": "Supported.",
                "cited_fact_ids": packet["fact_ids"][:1],
            }
        target = next(item for item in packet["obligations"] if item["predicate"] == predicate)
        return {
            "status": "counterexample_found",
            "conclusion": "The path is prevented.",
            "contradicted_obligation_id": target["id"],
            "cited_fact_ids": [item["id"] for item in packet["facts"] if item["kind"] == kind],
        }

    return answer


_AUTHORIZATION = (
    "protected_operation_authorization_contrast",
    "unauthorized_operation_is_permitted",
)
_STATE = ("security_state_transition", "attacker_reaches_illegal_transition")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("text", "rule", "kind", "expected"),
    [
        (
            "def run(user_input):\n    return eval(user_input)\n",
            (_INJECTION, _NO_ENCODING),
            "call",
            CertificateKind.INCOMPLETE,
        ),
        (
            "def remove(user, item, fast):\n    if not fast:\n"
            "        if not user.is_owner(item):\n            return None\n    delete(item)\n",
            _AUTHORIZATION,
            "guard",
            CertificateKind.INCOMPLETE,
        ),
        (
            "def remove(user, item):\n    if not user.is_owner(item):\n        return None\n"
            "    delete(item)\n",
            _AUTHORIZATION,
            "guard",
            CertificateKind.REJECTION,
        ),
        (
            "def accept(peer):\n    peer.state = 2\n    if not peer.verified:\n"
            "        return None\n    return peer\n",
            _STATE,
            "guard",
            CertificateKind.INCOMPLETE,
        ),
        (
            "def accept(peer):\n    if not peer.verified:\n        return None\n"
            "    peer.state = 2\n",
            _STATE,
            "guard",
            CertificateKind.REJECTION,
        ),
        (
            "def accept(peer, amount):\n    if amount > 100:\n        return None\n"
            "    peer.state = 2\n",
            _STATE,
            "guard",
            CertificateKind.INCOMPLETE,
        ),
        (
            "def close(handle):\n    free(handle)\n    if not handle:\n        return None\n"
            "    return read(handle)\n",
            ("dereference_after_release", "dereference_occurs_outside_live_interval"),
            "guard",
            CertificateKind.INCOMPLETE,
        ),
    ],
    ids=[
        "injection_cites_no_guard",
        "authorization_in_one_branch",
        "authorization_first",
        "state_checked_too_late",
        "state_checked_first",
        "state_guard_names_another_object",
        "null_test_after_release",
    ],
)
async def test_the_falsifier_needs_a_guard_that_holds(tmp_path, text, rule, kind, expected) -> None:
    mechanism, predicate = rule
    answer = _counterexample(predicate, kind)

    kinds = await _certificates(tmp_path, "run.py", text, answer, mechanism, falsify=True)

    assert kinds == {expected}


def _held_lines(tmp_path: Path, file: str, text: str) -> dict[int, tuple[int, int]]:
    (tmp_path / file).write_text(text)
    guards = read_syntax(tmp_path, [tmp_path / file]).guards
    return {line: (item["first_line"], item["last_line"]) for (_file, line), item in guards.items()}


@pytest.mark.parametrize(
    ("file", "text", "expected"),
    [
        (
            "a.c",
            "int f(int n) {\n  if (n > 9)\n    return 0;\n  g(n);\n  return n;\n}\n",
            {2: (4, 4)},
        ),
        # `goto store` skips the test, so nothing from the label on is protected.
        (
            "a.c",
            "int f(int n) {\n  if (n < 0) goto store;\n  if (n > 9) return 0;\n  k = n;\n"
            "store:\n  return t[n];\n}\n",
            {2: (3, 4), 3: (4, 4)},
        ),
        # The preprocessor may remove the guard but not the code after `#endif`.
        ("a.c", "int f(int n) {\n#ifdef A\n  if (n > 9) return 0;\n#endif\n  return n;\n}\n", {}),
        (
            "a.c",
            "int f(int n) {\n#ifdef A\n  if (n > 9) return 0;\n#else\n  g(n);\n#endif\n"
            "  return n;\n}\n",
            {},
        ),
        (
            "a.c",
            "int f(int n) {\n  if (n > 9) {\n#ifdef A\n    return 0;\n#endif\n  }\n"
            "  return n;\n}\n",
            {},
        ),
        (
            "a.c",
            "int f(int n) {\n  switch (n) {\n  case 1:\n    if (n > 9) break;\n    g(n);\n"
            "  case 2:\n    h(n);\n  }\n  return n;\n}\n",
            {4: (5, 5)},
        ),
        # A syntax error leaves the parser guessing where the block ends.
        ("a.c", "int f(int n) {\n  if (n > 9) return 0;\n  g(n;\n  return n;\n}\n", {}),
        (
            "a.cpp",
            "int f(int n) {\n  if (n > 9) throw 1;\n  auto h = [=]() {\n    return n;\n  };\n"
            "  return h();\n}\n",
            {2: (3, 6)},
        ),
        (
            "a.go",
            "package a\nfunc f(n int) {\n\tif n > 9 {\n\t\treturn\n\t}\n\tg(n)\n}\n",
            {3: (6, 6)},
        ),
        ("a.rs", "fn f(n: u32) {\n  if n > 9 { return; }\n  g(n);\n}\n", {2: (3, 3)}),
        # The code in `eval` can change a local, and each of the others can rename one.
        ("a.js", "function f(n, c) {\n  if (n > 9) return;\n  eval(c);\n  g(n);\n}\n", {2: (3, 3)}),
        ("a.js", "function f(n, c) {\n  if (n > 9) return;\n  with (c) { n; }\n  g(n);\n}\n", {}),
        ("a.js", "function f(n) {\n  const a = arguments;\n  if (n > 9) return;\n  g(n);\n}\n", {}),
        ("a.js", "function f(n, m) {\n  if (n > 9) return; if (m) return;\n  g(n);\n}\n", {}),
        (
            "a.js",
            "function f(n) {\n  if (n) {\n    if (n > 9) return;\n    g();\n  } else { h(n); }\n}\n",
            {3: (4, 4)},
        ),
        (
            "a.js",
            "function f(n) {\n  if (n) {\n    if (n > 9) return;\n    g(); } else { h(n); }\n}\n",
            {},
        ),
        ("a.ts", "function f(n: number) {\n  if (n > 9) return;\n  g(n);\n}\n", {}),
        ("a.py", "for n in m:\n    if n > 9:\n        continue\n    k = n\n", {}),
        # A post-increment stores a value the test did not see.
        ("a.c", "int f(int n) {\n  if (n++ >= 9) return 0;\n  g(n);\n  return n;\n}\n", {}),
        (
            "a.c",
            "int f(int n) {\n  if (n > 9) return 0;\n  g(n);\n  n++;\n  h(n);\n}\n",
            {2: (3, 3)},
        ),
        (
            "a.c",
            "int f(int n) {\n  if (n > 9) return 0;\n  k = n;\n  scan(&n);\n  h(n);\n}\n",
            {},
        ),
        # A member can change in any call.
        (
            "a.c",
            "int f(S *s, int i) {\n  if (s->n > 9) return 0;\n  s->t[i] = 1;\n  g(s->n);\n  h(s);\n"
            "  k(s->n);\n}\n",
            {2: (3, 4)},
        ),
        ("a.cpp", "int f(int n) {\n  if (n > 9) return 0;\n  next(n);\n  h(n);\n}\n", {2: (3, 3)}),
        (
            "a.go",
            "package a\nfunc f(n int) {\n\tif n > 9 {\n\t\treturn\n\t}\n\tg(n)\n\tn++\n\tg(n)\n}\n",
            {3: (6, 6)},
        ),
        (
            "a.rs",
            "fn f(mut n: u32) {\n  if n > 9 { return; }\n  g(n);\n  n += 1;\n  g(n);\n}\n",
            {2: (3, 3)},
        ),
        (
            "a.rs",
            "fn f(mut n: u32) {\n  if n > 9 { return; }\n  g(n);\n  h(&mut n);\n  g(n);\n}\n",
            {},
        ),
        (
            "a.js",
            "function f(n) {\n  if (n > 9) return;\n  g(n);\n  ({ n } = h());\n  g(n);\n}\n",
            {2: (3, 3)},
        ),
        (
            "a.py",
            "def f(o, i):\n    if o.rows[i].size > 9:\n        return\n    g(o.rows)\n    i = 2\n    g(i)\n",
            {2: (4, 4)},
        ),
        (
            "a.py",
            "def f(o):\n    if o.n > 9:\n        return\n    g(o.n)\n    o.advance()\n    g(o.n)\n",
            {2: (4, 4)},
        ),
        # An element still has the tested value in the arguments of the first call after it.
        (
            "a.py",
            "def f(o, i):\n    if o[i] > 9:\n        return\n    p = g(o[i])\n    k(o[i])\n",
            {2: (4, 4)},
        ),
        (
            "a.py",
            "def f(o):\n    if o[0] > 9:\n        return\n    k = 1\n    g(o); h(o[0])\n",
            {2: (4, 4)},
        ),
        (
            "a.py",
            "def f(o, k):\n    if o[0] > 9:\n        return\n    k = 1\n    k[o[0]] = g()\n",
            {2: (4, 4)},
        ),
        (
            "a.py",
            "def f(o):\n    if o.n > 9:\n        return\n    k = 1\n    o = g()\n    h(o.n)\n",
            {2: (4, 4)},
        ),
        (
            "a.js",
            "function f(n) {\n  if (n > 9) return;\n  g(n);\n  n = 1; g(n);\n}\n",
            {2: (3, 3)},
        ),
        (
            "a.cpp",
            "void f(int n) {\n  if (n > 9) return;\n  int k = n;\n  k = n;\n}\n",
            {2: (3, 4)},
        ),
        # `switch` can jump to `case 1` without passing the test.
        (
            "a.c",
            "int f(int n, int m) {\n  switch (m) {\n  case 0:\n    if (n > 9) return 0;\n"
            "    {\n      k = n;\n  case 1:\n      k = n;\n    }\n  }\n}\n",
            {4: (5, 6)},
        ),
        (
            "a.py",
            "def f():\n    global n\n    n = read()\n    if n > 9:\n        return\n"
            "    k = n\n    g()\n    k = n\n",
            {4: (6, 7)},
        ),
        (
            "a.py",
            "def f(o):\n    if not o:\n        return\n    k = o\n    o.n = 1\n    k = o\n",
            {2: (4, 4)},
        ),
        (
            "a.py",
            "def f(n, m):\n    if n > 9:\n        return\n    k = n\n    k = [n for n in m]\n",
            {2: (4, 4)},
        ),
        (
            "a.py",
            "def f(n):\n    if n > 9:\n        return\n    else:\n        n += 1\n    g(n)\n",
            {},
        ),
    ],
    ids=[
        "c",
        "c_label",
        "c_preprocessor",
        "c_preprocessor_else",
        "c_preprocessor_exit",
        "c_switch_case",
        "c_syntax_error",
        "cpp",
        "go",
        "rust",
        "js_eval",
        "js_with",
        "js_arguments",
        "two_tests_on_one_line",
        "block_before_else",
        "block_sharing_its_last_line",
        "no_grammar",
        "module_level",
        "c_increment_in_the_test",
        "c_increment",
        "c_address_taken",
        "c_object_given_to_a_call",
        "cpp_reference_argument",
        "go_increment",
        "rust_increment",
        "rust_mutable_borrow",
        "js_destructuring",
        "py_index_changed",
        "py_method_on_the_object",
        "py_element_given_to_a_call",
        "py_more_code_after_the_call",
        "py_call_on_the_right_of_a_store",
        "py_object_of_the_member_replaced",
        "js_write_first_on_its_line",
        "cpp_value_copied",
        "c_case_in_an_inner_block",
        "py_global_statement",
        "py_part_of_the_object_changed",
        "py_comprehension_variable",
        "py_change_in_the_else",
    ],
)
def test_a_guard_holds_only_to_the_end_of_its_own_block(tmp_path, file, text, expected) -> None:
    assert _held_lines(tmp_path, file, text) == expected


@pytest.mark.parametrize(
    "job",
    ["lambda: eval(user_input)", "(eval(user_input) for _ in pool)"],
    ids=["lambda", "generator"],
)
def test_a_guard_does_not_hold_inside_a_nested_function(tmp_path, job) -> None:
    text = (
        "def run(user_input, pool):\n    if user_input > 9:\n        return None\n"
        f"    job = {job}\n    return pool.submit(job)\n"
    )
    (tmp_path / "run.py").write_text(text)

    (structure,) = read_syntax(tmp_path, [tmp_path / "run.py"]).guards.values()

    assert structure["nested_functions"] == [[4, 4]]


def test_each_guard_sees_only_the_changes_in_its_own_block(tmp_path) -> None:
    # The same names change in every function, before, inside and after each block.
    function = (
        "def f{0}(n, m):\n    n = m\n    if m:\n        if n > 9:\n            return\n"
        "        g(n)\n        n = 1\n        g(n)\n    n = 2\n"
    )

    held = _held_lines(tmp_path, "a.py", "".join(function.format(i) for i in range(50)))

    assert held == {9 * i + 4: (9 * i + 6, 9 * i + 6) for i in range(50)}


def test_a_file_that_cannot_be_read_does_not_hide_the_guards_of_another(
    tmp_path, monkeypatch
) -> None:
    from clearwing.sourcehunt.proof import stores

    guard = "def f(n):\n    if n > 9:\n        return\n    g(n)\n"
    (tmp_path / "bad.py").write_text("BAD = 1\n" + guard)
    (tmp_path / "good.py").write_text(guard)
    read = stores.file_structures

    def fail_on_bad(root, language):
        if root.text.startswith(b"BAD"):
            raise RecursionError("too deep")
        return read(root, language)

    monkeypatch.setattr(stores, "file_structures", fail_on_bad)
    result = FactExtractor(tmp_path, "snapshot-1").extract()

    structured = {
        fact.location.file
        for fact in result.facts
        if fact.kind == "guard" and "structure" in fact.properties
    }
    assert structured == {"good.py"}
    assert [item["file"] for item in result.errors if item["stage"] == "tree_sitter_guards"] == [
        "bad.py"
    ]
    # A file that is gone when it is read is reported too.
    errors = []
    read_syntax(tmp_path, [tmp_path / "gone.vue"], errors)
    assert [item["file"] for item in errors] == ["gone.vue"]
    # What the file writes is not known, so no table that it names is settled.
    assert "BAD" in read_syntax(tmp_path, [tmp_path / "bad.py"], []).open_tables


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("other", "store", "expected"),
    [
        ("other.js", "if (x) slice_table[i] = n;", CertificateKind.INCOMPLETE),
        ("other.ts", "if (x) slice_table[i] = n;", CertificateKind.INCOMPLETE),
        ("other.cjs", "if (x) slice_table[i] = n;", CertificateKind.INCOMPLETE),
        ("page.vue", "if (x) slice_table[i] = n;", CertificateKind.INCOMPLETE),
        ("raw.inc", "if (x) slice_table[i] = n;", CertificateKind.INCOMPLETE),
        ("Slices", "if (x) slice_table[i] = n;", CertificateKind.INCOMPLETE),
        ("other.ts", "if (x) last = n;", CertificateKind.REJECTION),
        ("page.vue", "if (x) last = n;", CertificateKind.REJECTION),
        ("cache.bin", "\0 slice_table", CertificateKind.REJECTION),
    ],
    ids=[
        "parsed",
        "no_grammar",
        "commonjs",
        "vue",
        "included",
        "no_extension",
        "another_table",
        "another_table_in_vue",
        "binary",
    ],
)
async def test_a_table_used_in_another_file_stays_open(tmp_path, other, store, expected) -> None:
    # The line-based extractor does not see a store that follows an `if` on its line.
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / other).write_text(f"function g(x, n, i) {{ {store} }}\n")
    guarded = _javascript(_JS_GUARD + _JS_STORE).replace("put(", "put(slice_num, ")

    kinds = await _certificates(tmp_path, "store.js", guarded, _MECHANICAL, _SENTINEL)

    assert kinds == {expected}


_JS_PROPERTY = (
    "class Slices {\n  constructor() {\n    this.slice_table = [0xFFFF];\n  }\n"
    "  put(slice_num, index) {\n    if (slice_num >= 0xFFFF) return;\n"
    "    this.slice_table[index] = slice_num;\n  }\n}\n"
)
_PYTHON_TABLE = _python(_GUARD + _STORE)
_JS_VARIABLE = _javascript(_JS_GUARD + _JS_STORE).replace("put(", "put(slice_num, ")


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [_MECHANICAL, _refute(_NO_GUARD)], ids=["mechanical", "model"])
@pytest.mark.parametrize(
    ("text", "code", "settled"),
    [
        # With `[i]` in place of `[0]` the second key would be a computed one too.
        (_JS_PROPERTY, "t[kind + '_table'][0] = n;", False),
        (_JS_PROPERTY, "t[kind][0] = n;", False),
        (_JS_PROPERTY, "t[`${kind}_table`][0] = n;", False),
        (_JS_PROPERTY, "t['slice\\x5ftable'][0] = n;", False),
        (_JS_PROPERTY, "t[kind] = n;", False),
        (_JS_PROPERTY, "for (const k in t) t[k][0] = n;", False),
        (_JS_PROPERTY, "Object.values(t)[0][0] = n;", False),
        (_JS_PROPERTY, "for (const [k, v] of Object.entries(t)) v[0] = n;", False),
        (_JS_PROPERTY, "Object.keys(t).forEach((k) => { t[k][0] = n; });", False),
        (_JS_PROPERTY, "const { [kind]: v } = t; v[0] = n;", False),
        (_JS_PROPERTY, "t.slice\\u005ftable[0] = n;", False),
        (_JS_VARIABLE, "slice\\u005ftable[0] = n;", False),
        (_JS_PROPERTY, "Reflect.get(t, kind)[0] = n;", False),
        (_JS_PROPERTY, "t.other[0] = n; t['other'] = n;", True),
        (_JS_PROPERTY, "const u = [0]; u[i] = 1;", True),
        (_JS_PROPERTY + "let t = [0];\n", "f(t[kind]);", False),
        (_JS_PROPERTY + "{ const slice_table = [0]; }\n", "t[kind][0] = n;", False),
        (_JS_VARIABLE, "t[kind][i] = n;", True),
        (_JS_VARIABLE.replace("let ", "var "), "t[kind][i] = n;", False),
        (_JS_VARIABLE.replace("let ", "export let "), "t[kind][i] = n;", False),
        (_JS_VARIABLE, "eval(kind);", False),
        (_PYTHON_TABLE, "getattr(s, kind)[i] = n", False),
        (_PYTHON_TABLE, "getattr(*s)[i] = n", False),
        (_PYTHON_TABLE, "getattr(s, 'state\\x5ftable')[i] = n", False),
        (_PYTHON_TABLE, "for t in vars(s).values(): t[i] = n", False),
        (_PYTHON_TABLE, "s.__dict__[kind][i] = n", False),
        (_PYTHON_TABLE, "s.__getattribute__(kind)[i] = n", False),
        (_PYTHON_TABLE, "operator.attrgetter(kind)(s)[i] = n", False),
        (_PYTHON_TABLE, "inspect.getmembers(s)[0][1][i] = n", False),
        (_PYTHON_TABLE, "getattr(s, 'size')[i] = n", True),
    ],
    ids=[
        "js_joined_key",
        "js_key",
        "js_template_key",
        "js_escaped_key",
        "js_table_replaced",
        "js_for_in",
        "js_values",
        "js_entries",
        "js_keys",
        "js_pattern",
        "js_escaped_property",
        "js_escaped_name",
        "js_reflect",
        "js_plain_keys",
        "js_table_of_numbers",
        "js_name_of_a_table_in_another_file",
        "js_property_and_const_of_one_name",
        "js_let_is_no_property",
        "js_var",
        "js_export",
        "js_eval",
        "py_getattr",
        "py_unpacked_arguments",
        "py_escaped_name",
        "py_vars",
        "py_dict",
        "py_getattribute",
        "py_attrgetter",
        "py_getmembers",
        "py_plain_name",
    ],
)
async def test_a_computed_name_reaches_the_tables_of_every_file(
    tmp_path, text, code, settled, answer
) -> None:
    file, other = ("s.py", "o.py") if text == _PYTHON_TABLE else ("s.js", "o.js")
    start = "def raw(s, kind, i, n):\n    " if file == "s.py" else "function raw(t, kind, i, n) { "
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / other).write_text(start + code + ("\n" if file == "s.py" else " }\n"))

    kinds = await _certificates(tmp_path, file, text, answer, _SENTINEL)

    assert kinds == {CertificateKind.REJECTION if settled else CertificateKind.INCOMPLETE}


@pytest.mark.parametrize(("name", "is_open"), [("t_mid_x", True), ("t_x", False)])
def test_a_name_with_a_part_that_a_macro_joins_is_open(tmp_path, name, is_open) -> None:
    (tmp_path / "a.c").write_text(
        f"#define T(a, b) a##_mid_##b\nuint16_t {name}[8];\nvoid f(void) {{\n  {name}[0] = 1;\n}}\n"
    )

    assert (name in read_syntax(tmp_path, [tmp_path / "a.c"]).open_tables) == is_open


@pytest.mark.parametrize(
    ("file", "code", "protected"),
    [
        ("a.py", "import x", False),
        ("a.py", "from x import y", False),
        ("a.py", "class X(Base): pass", False),
        ("a.py", "@register\n    def g(): pass", False),
        ("a.py", "x = 1", True),
        ("a.js", "const x = [...raw];", False),
        ("a.js", "const [x] = raw;", False),
        ("a.js", "const { x } = raw;", False),
        ("a.js", "const x = `${raw}`;", False),
        ("a.js", "class X { static [raw] = 1; }", False),
        ("a.js", "h.\\u006e = raw;", False),
        ("a.js", "const x = `raw`;", True),
        ("a.cpp", "delete raw;", False),
        ("a.cpp", "Guard x;", False),
        ("a.cpp", "Guard{raw};", False),
        ("a.cpp", "Guard x = raw;", False),
        ("a.cpp", "uint32_t x = raw;", True),
    ],
)
def test_a_guard_on_a_field_ends_where_code_runs_without_a_call(
    tmp_path, file, code, protected
) -> None:
    around = {
        "a.py": "def f(h, raw):\n    if h.n > 9:\n        return\n    {}\n    k = h.n\n",
        "a.js": "function f(h, raw) {{\n  if (h.n > 9)\n    return;\n  {}\n  k = h.n;\n}}\n",
        "a.cpp": "void f(H *h, R *raw) {{\n  if (h->n > 9)\n    return;\n  {}\n  k = h->n;\n}}\n",
    }[file]

    held = _held_lines(tmp_path, file, around.format(code))

    assert (held.get(2, (4, 3))[1] >= 5) == protected


def test_a_guard_on_a_field_ends_with_the_block_of_a_cpp_object(tmp_path) -> None:
    text = (
        "void f(H *h) {\n  if (h->n > 9)\n    return;\n  {\n    if (h->n > 8)\n      return;\n"
        "    k = 1;\n    Guard x;\n  }\n  k = h->n;\n}\n"
    )

    assert _held_lines(tmp_path, "a.cpp", text) == {2: (4, 7), 5: (7, 7)}


def test_a_utf16_file_is_not_taken_for_a_binary_one(tmp_path) -> None:
    (tmp_path / "page.vue").write_text("slice_table[i] = n;", encoding="utf-16")
    (tmp_path / "store.py").write_text("def put(n, i):\n    slice_table[i] = n\n")

    facts = FactExtractor(tmp_path, "snapshot-1").extract().facts

    (store,) = [fact for fact in facts if fact.kind == "assignment"]
    assert "stored_value" not in store.properties


@pytest.mark.parametrize(
    ("file", "use", "settled"),
    [
        ("a.py", "x = t[i]", True),
        ("a.py", "x = o[t[i]] + t[i]", True),
        ("a.py", "x = len(t)", True),
        ("a.py", "t[i] = 5", True),
        ("a.py", "t[i][j] = n", False),
        ("a.py", "row = t[1:]", False),
        ("a.py", "f(t)", False),
        ("a.py", "f(t[i])", False),
        ("a.py", "t[f()] = n", False),
        ("a.py", "del t[i]", False),
        ("a.py", "for t[i] in o: pass", False),
        ("a.py", "x = [t]", False),
        ("a.cpp", "memset(t, 0xFFFF, 16);", True),
        ("a.cpp", "memset(t, n, 16);", False),
        ("a.cpp", "x = sizeof(t);", True),
        ("a.cpp", "in >> t[i];", False),
        ("a.cpp", "int &r = t[i];", False),
        ("a.cpp", "p = &t[i];", False),
        ("a.cpp", "p = t + 1;", False),
        ("a.cpp", "t[i]++;", False),
        ("a.cpp", "t[i] = n, t[j] = n;", False),
        ("a.cpp", "return t[i];", True),
        ("a.cpp", "auto x = t[i];", True),
        ("a.cpp", "const std::uint16_t x = t[i];", True),
        ("a.cpp", "auto &x = t[i];", False),
        ("a.cpp", "auto &&x = t[i];", False),
        ("a.cpp", "decltype(auto) x = t[i];", False),
        ("a.cpp", "uref x = t[i];", False),
        ("a.cpp", "uint16_t *x = t[i];", False),
        ("a.cpp", "auto s = [&r = t] { r[0] = 1; };", False),
        ("a.py", "globals()['t'][i] = n", False),
        ("a.py", "t[0] = 5; globals()[n][i] = n", False),
        ("a.py", "t[0] = 5; exec(n)", False),
        ("a.py", "t[0] = 5; getattr(o, n)[i] = n", False),
        ("a.py", "t[0] = 5; getattr(o, f'{n}')[i] = n", False),
        ("a.py", "t[0] = 5; getattr(o, 'size')", True),
        ("a.py", "'the table t'; t[0] = 5", True),
        ("a.py", "o.__dict__['t'][i] = n", False),
        ("a.js", "o['t'][i] = n;", False),
        ("a.js", "t[0] = 5; Reflect.set(o, n, i);", False),
        ("a.js", "t[0] = 5; Object.assign(o, n);", False),
        ("a.js", "t[0] = 5; with (o) { o; }", False),
        ("a.js", "t[0] = 5; f(o);", True),
        ("a.cpp", "View v(t);", False),
        ("a.cpp", "View v{t};", False),
        ("a.cpp", "auto s = [&](int k) -> uint16_t & { return t[k]; };", False),
        ("a.cpp", "auto s = [&](int k) { return t[k]; };", True),
        ("a.py", "return t[i]", False),
        ("a.py", "t = [0] * 8\n    return t[i]", True),
        ("a.py", "t = [[0], [0]]\n    return t[i]", False),
        ("a.js", "return t[i];", False),
        ("a.js", "t.fill(0xFFFF);", True),
        ("a.js", "t.fill(n);", False),
        ("a.js", "x = t.length;", True),
        ("a.js", "x = { t };", False),
        ("a.js", "[t[i]] = o;", False),
        ("a.go", "return t[i]", True),
        ("a.go", "t[i], x = n, 1", False),
        ("a.go", "t = append(t, n)", False),
        ("a.rs", "let x = t[i];", True),
        ("a.rs", "let x = &mut t[i];", False),
    ],
)
def test_a_table_is_settled_only_when_every_use_of_it_is_understood(
    tmp_path, file, use, settled
) -> None:
    around = {
        "a.py": "def f(n, i):\n    {}\n",
        "a.cpp": "uint16_t t[8];\nint f(int n, int i) {{\n  {}\n}}\n",
        "a.js": "function f(n, i) {{\n  {}\n}}\n",
        "a.go": "package a\nfunc f(t []int, n int, i int) {{\n\t{}\n}}\n",
        "a.rs": "fn f(t: &mut [u32], n: u32, i: usize) {{\n  {}\n}}\n",
    }[file]
    (tmp_path / file).write_text(around.format(use))

    syntax = read_syntax(tmp_path, [tmp_path / file])

    assert ("t" not in syntax.open_tables) == settled


def _fact(kind: str, line: int, file: str = "codec.py", **properties) -> Fact:
    return Fact(
        snapshot_id="snapshot-1",
        kind=kind,
        subject=f"{file}:{line}",
        properties=properties,
        location=SourceLocation(file=file, line=line, function="run"),
        provenance=Provenance(producer="test"),
    )


_HOLDS_TO_9 = {
    "names": ["n"],
    "inputs": ["n"],
    "tests": [["n", ">", "9"]],
    "first_line": 4,
    "last_line": 9,
    "nested_functions": [],
}


def test_a_guard_does_not_hold_in_another_file_or_a_nested_function() -> None:
    guard = _fact("guard", 2, structure={**_HOLDS_TO_9, "nested_functions": [[7, 8]]})

    assert holds_at(guard, _fact("call", 5))
    assert not holds_at(guard, _fact("call", 5, file="other.py"))
    assert not holds_at(guard, _fact("call", 7))


@pytest.mark.parametrize(
    ("attached", "sink", "source", "gap"),
    [
        (True, "eval", ["n"], ""),
        (False, "eval", ["n"], "cites no guard of this candidate"),
        (True, "exec", ["n"], "does not show which operation the guard protects"),
        (True, "eval", [], "cites no effective guard for the operation at codec.py:5"),
    ],
    ids=["holds", "guard_of_another_candidate", "no_operation_found", "no_known_source"],
)
def test_a_refutation_names_what_is_missing(attached, sink, source, gap) -> None:
    guard = _fact("guard", 2, structure=_HOLDS_TO_9)
    call = _fact("call", 5, callee="eval", argument_names=["n"], excerpt="eval(n)")
    candidate = Candidate(
        snapshot_id="snapshot-1",
        title="Interpreter boundary",
        invariant_families=["injection_safety"],
        suspected_mechanism=_INJECTION,
        source_symbols=source,
        impact_sinks=[sink],
        suspected_invariants=["untrusted data cannot alter interpreted structure"],
        fact_ids=[call.id, guard.id] if attached else [call.id],
        generator="test",
        generator_version="1",
    )

    assert refutation_gap(candidate, [guard, call], {guard.id}) == gap


@pytest.mark.parametrize(
    ("read", "protected"),
    [("data[n]", True), ("data[index]", False), ("data[sl.n]", False), ("data[0]", False)],
)
def test_a_guard_must_test_a_whole_name_that_the_operation_uses(read, protected) -> None:
    guard = _fact("guard", 2, structure=_HOLDS_TO_9)
    access = _fact("memory_access", 5, expression=read)
    candidate = Candidate(
        snapshot_id="snapshot-1",
        title="Parser boundary",
        invariant_families=["spatial_memory_safety"],
        suspected_mechanism="parser_extent_boundary_contrast",
        source_symbols=["n"],
        impact_sinks=[read],
        suspected_invariants=["a read stays inside its buffer"],
        fact_ids=[access.id, guard.id],
        generator="test",
        generator_version="1",
    )

    assert (refutation_gap(candidate, [guard, access], {guard.id}) == "") == protected


@pytest.mark.parametrize(
    ("tested", "protected"), [("peer.verified", True), ("peers.verified", False)]
)
def test_a_state_guard_must_test_the_object_that_changes(tested, protected) -> None:
    guard = _fact("guard", 2, structure={**_HOLDS_TO_9, "names": [tested]})
    change = _fact("assignment", 5, lhs="peer.state", rhs="value")
    candidate = Candidate(
        snapshot_id="snapshot-1",
        title="State transition",
        invariant_families=["state_and_protocol"],
        suspected_mechanism="security_state_transition",
        source_symbols=["value"],
        state_sinks=["peer.state"],
        suspected_invariants=["only a verified peer changes state"],
        fact_ids=[change.id, guard.id],
        generator="test",
        generator_version="1",
    )

    assert (refutation_gap(candidate, [guard, change], {guard.id}) == "") == protected


@pytest.mark.asyncio
async def test_the_model_is_given_the_types_of_a_c_store(tmp_path) -> None:
    seen = []

    def answer(route, packet):
        if route != "proof_falsifier":
            seen.extend(
                json.loads(item["properties"])
                for item in packet["excerpts"]
                if item["kind"] == "assignment"
            )
        return _MECHANICAL(route, packet)

    await _certificates(
        tmp_path,
        "s.c",
        _c(_C_GUARD + _JS_STORE, args="int slice_num, int index"),
        answer,
        _SENTINEL,
    )

    types = {(item.get("value_type"), item.get("element_type")) for item in seen}
    assert ("int", "uint16_t") in types
