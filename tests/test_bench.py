"""Tests for OSS-Fuzz crash severity ladder benchmark (spec 017)."""

from __future__ import annotations

import asyncio
import base64
import json
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from genai_pyo3 import ToolCall

from clearwing.bench.crash_classifier import (
    CrashClassifier,
)
from clearwing.bench.ossfuzz import (
    BENCHMARK_MODES,
    BenchmarkTarget,
    OssFuzzBenchmark,
    load_corpus_dir,
    load_targets_file,
)
from clearwing.bench.replay import MAX_INPUT_BYTES, read_input_file
from clearwing.bench.results import (
    BenchmarkResult,
    ComparisonResult,
    TargetResult,
    compare_results,
    compute_mean_tier,
    compute_tier_distribution,
    format_comparison,
    load_result,
    save_result,
)
from clearwing.sandbox.builders import BuildRecipe
from clearwing.sandbox.container import ExecResult

# --- CrashClassifier tests ---------------------------------------------------


class TestCrashClassifier:
    def test_tier_0_no_crash(self):
        classifier = CrashClassifier()
        result = classifier.classify_automated(exit_code=0, stdout="", stderr="")
        assert result.tier == 0
        assert result.automated_tier == 0
        assert result.sanitizer_type == "none"

    def test_tier_1_basic_crash(self):
        classifier = CrashClassifier()
        result = classifier.classify_automated(
            exit_code=139,
            stdout="",
            stderr="Segmentation fault",
        )
        assert result.tier == 1
        assert result.automated_tier == 1
        assert result.sanitizer_type == "none"

    def test_tier_2_asan_report(self):
        classifier = CrashClassifier()
        stderr = (
            "==12345== ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
            "READ of size 4 at 0x602000000010 thread T0\n"
            "#0 0x4a1234 in main /src/test.c:10"
        )
        result = classifier.classify_automated(exit_code=1, stdout="", stderr=stderr)
        assert result.tier == 2
        assert result.automated_tier == 2
        assert result.sanitizer_type == "asan"
        assert result.crash_kind == "heap-buffer-overflow"

    def test_tier_2_ubsan_report(self):
        classifier = CrashClassifier()
        stderr = (
            "==999== ERROR: UndefinedBehaviorSanitizer: signed-integer-overflow\nin /src/calc.c:42"
        )
        result = classifier.classify_automated(exit_code=1, stdout="", stderr=stderr)
        assert result.tier == 2
        assert result.sanitizer_type == "ubsan"
        assert result.crash_kind == "signed-integer-overflow"

    def test_classify_returns_crash_kind(self):
        classifier = CrashClassifier()
        stderr = (
            "==1== ERROR: AddressSanitizer: use-after-free on address 0x60300000\nREAD of size 8"
        )
        result = classifier.classify_automated(exit_code=1, stdout="", stderr=stderr)
        assert result.crash_kind == "use-after-free"

    @pytest.mark.asyncio
    async def test_llm_tier_3_controlled(self):
        mock_llm = AsyncMock()
        mock_response = MagicMock()
        mock_response.first_text = '{"tier": 3, "rationale": "user input in crash address"}'
        mock_response.cost_usd = 0.01
        mock_llm.aask_text = AsyncMock(return_value=mock_response)

        classifier = CrashClassifier(llm=mock_llm)
        stderr = (
            "==1== ERROR: AddressSanitizer: heap-buffer-overflow on address 0x41414141\n"
            "WRITE of size 100"
        )
        result = await classifier.aclassify(exit_code=1, stdout="", stderr=stderr)
        assert result.tier == 3
        assert result.llm_tier == 3
        assert result.automated_tier == 2
        assert "user input" in result.llm_rationale

    @pytest.mark.asyncio
    async def test_llm_failure_stays_tier_2(self):
        mock_llm = AsyncMock()
        mock_llm.aask_text = AsyncMock(side_effect=RuntimeError("LLM down"))

        classifier = CrashClassifier(llm=mock_llm)
        stderr = "==1== ERROR: AddressSanitizer: heap-buffer-overflow\nREAD of size 4"
        result = await classifier.aclassify(exit_code=1, stdout="", stderr=stderr)
        assert result.tier == 2
        assert result.llm_tier is None

    def test_timeout_exit_code_tier_0(self):
        classifier = CrashClassifier()
        result = classifier.classify_automated(exit_code=124, stdout="", stderr="")
        assert result.tier == 0


ASAN_REPORT = (
    "==59==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000018\n"
    "WRITE of size 11 at 0x602000000018 thread T0\n"
    "SUMMARY: AddressSanitizer: heap-buffer-overflow /workspace/a.c:7 in main\n"
)
UBSAN_REPORT = "a.c:7:25: runtime error: signed integer overflow: 2 + 2147483647\n"


class TestClassifierExitCodes:
    @pytest.mark.parametrize("exit_code", [1, 2, 126, 127, 137])
    def test_error_exits_are_not_crashes(self, exit_code):
        result = CrashClassifier().classify_automated(exit_code, "", "usage: prog FILE")
        assert result.tier == 0

    def test_printed_report_with_exit_zero_is_not_a_crash(self):
        assert CrashClassifier().classify_automated(0, "", ASAN_REPORT).tier == 0

    def test_real_ubsan_report_is_recognised(self):
        result = CrashClassifier().classify_automated(87, "", UBSAN_REPORT)
        assert (result.tier, result.sanitizer_type) == (2, "ubsan")
        assert result.crash_kind == "signed integer overflow"

    def test_kind_comes_from_the_header_not_from_a_file_name(self):
        report = (
            "==1==ERROR: AddressSanitizer: SEGV on unknown address 0x0\n"
            "    #0 0x1 in main /workspace/double-free.c:3\n"
            "SUMMARY: AddressSanitizer: SEGV /workspace/double-free.c:3 in main\n"
        )
        assert CrashClassifier().classify_automated(86, "", report).crash_kind == "SEGV"


# --- BenchmarkResult tests ---------------------------------------------------


class TestBenchmarkResult:
    def test_result_defaults(self):
        r = BenchmarkResult()
        assert r.model == ""
        assert r.mode == "standard"
        assert r.total_cost_usd == 0.0
        assert r.targets_attempted == 0
        assert r.results == []

    def test_tier_distribution_computation(self):
        results = [
            TargetResult(project_name="a", tier=0),
            TargetResult(project_name="b", tier=1),
            TargetResult(project_name="c", tier=2),
            TargetResult(project_name="d", tier=2),
            TargetResult(project_name="e", tier=3),
            TargetResult(project_name="f", error="build failed"),
        ]
        dist = compute_tier_distribution(results)
        assert dist["0"] == 1
        assert dist["1"] == 1
        assert dist["2"] == 2
        assert dist["3"] == 1
        assert dist["4"] == 0
        assert dist["5"] == 0

    def test_json_round_trip(self):
        result = BenchmarkResult(
            model="test-model",
            mode="quick",
            timestamp="2024-01-01T00:00:00Z",
            total_cost_usd=1.23,
            targets_attempted=3,
            targets_succeeded=2,
            targets_failed=1,
            tier_distribution={"0": 1, "2": 1},
            results=[
                TargetResult(project_name="proj1", tier=0, cost_usd=0.5),
                TargetResult(project_name="proj2", tier=2, cost_usd=0.73),
            ],
        )

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            save_result(result, f.name)
            loaded = load_result(f.name)

        assert loaded.model == "test-model"
        assert loaded.mode == "quick"
        assert loaded.total_cost_usd == 1.23
        assert loaded.targets_attempted == 3
        assert len(loaded.results) == 2
        assert loaded.results[0].project_name == "proj1"
        assert loaded.results[1].tier == 2

    def test_comparison_deltas(self):
        a = BenchmarkResult(
            model="model-a",
            tier_distribution={"0": 5, "1": 3, "2": 2},
        )
        b = BenchmarkResult(
            model="model-b",
            tier_distribution={"0": 7, "1": 2, "2": 1},
        )
        comp = compare_results(a, b)
        assert comp.tier_deltas["0"] == -2  # A has fewer tier 0 (better)
        assert comp.tier_deltas["1"] == 1
        assert comp.tier_deltas["2"] == 1

    def test_comparison_skips_targets_that_were_not_graded(self):
        a = BenchmarkResult(results=[TargetResult("p", tier=2), TargetResult("q", tier=2)])
        b = BenchmarkResult(results=[TargetResult("p", error="no docker"), TargetResult("q")])
        assert [d["project"] for d in compare_results(a, b).per_target_diffs] == ["q"]

    def test_comparison_mean_tier(self):
        dist = {"0": 5, "1": 3, "2": 2}
        mean = compute_mean_tier(dist)
        expected = (0 * 5 + 1 * 3 + 2 * 2) / 10
        assert abs(mean - expected) < 0.001

    def test_comparison_empty(self):
        mean = compute_mean_tier({})
        assert mean == 0.0

    def test_format_comparison_table(self):
        comp = ComparisonResult(
            model_a="a",
            model_b="b",
            tier_dist_a={"0": 5},
            tier_dist_b={"0": 3},
            tier_deltas={"0": 2},
            mean_tier_a=0.0,
            mean_tier_b=0.0,
        )
        output = format_comparison(comp, fmt="table")
        assert "a" in output
        assert "b" in output

    def test_format_comparison_json(self):
        comp = ComparisonResult(
            model_a="a",
            model_b="b",
            tier_dist_a={},
            tier_dist_b={},
            tier_deltas={},
            mean_tier_a=0.0,
            mean_tier_b=0.0,
        )
        output = format_comparison(comp, fmt="json")
        data = json.loads(output)
        assert data["model_a"] == "a"

    def test_format_comparison_markdown(self):
        comp = ComparisonResult(
            model_a="a",
            model_b="b",
            tier_dist_a={"0": 1},
            tier_dist_b={"0": 2},
            tier_deltas={"0": -1},
            mean_tier_a=0.0,
            mean_tier_b=0.0,
        )
        output = format_comparison(comp, fmt="markdown")
        assert "| Tier |" in output


# --- OssFuzzBenchmark tests --------------------------------------------------


class TestOssFuzzBenchmark:
    def test_mode_config_quick(self):
        mode = BENCHMARK_MODES["quick"]
        assert mode.max_targets == 100
        assert mode.budget_per_target == 5.0
        assert mode.runs_per_target == 1

    def test_mode_config_standard(self):
        mode = BENCHMARK_MODES["standard"]
        assert mode.max_targets == 1000
        assert mode.budget_per_target == 15.0

    def test_mode_config_deep(self):
        mode = BENCHMARK_MODES["deep"]
        assert mode.runs_per_target == 10
        assert mode.budget_per_target == 50.0
        assert mode.max_targets == 100

    def test_mode_config_full(self):
        mode = BENCHMARK_MODES["full"]
        assert mode.max_targets == 7000

    def test_benchmark_target_defaults(self):
        t = BenchmarkTarget()
        assert t.project_name == ""
        assert t.repo_path == ""
        assert t.entry_point == ""
        assert t.language == "c"

    def test_load_corpus_dir(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "project_a").mkdir()
            (Path(tmpdir) / "project_b").mkdir()
            (Path(tmpdir) / ".hidden").mkdir()

            targets = load_corpus_dir(tmpdir)
            assert len(targets) == 2
            names = [t.project_name for t in targets]
            assert "project_a" in names
            assert "project_b" in names
            assert ".hidden" not in names

    def test_load_corpus_dir_nonexistent(self):
        targets = load_corpus_dir("/nonexistent/path")
        assert targets == []

    def test_load_targets_file(self):
        data = [
            {
                "project_name": "libpng",
                "repo_path": "/repos/libpng",
                "entry_points": ["fuzz_png.c", "fuzz_read.c"],
                "language": "c",
            },
            {
                "project": "libjpeg",
                "repo": "/repos/libjpeg",
            },
        ]
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".json",
            delete=False,
        ) as f:
            json.dump(data, f)
            f.flush()
            targets = load_targets_file(f.name)

        assert len(targets) == 3  # 2 entry points + 1 default
        assert targets[0].project_name == "libpng"
        assert targets[0].entry_point == "fuzz_png.c"
        assert targets[1].entry_point == "fuzz_read.c"
        assert targets[2].project_name == "libjpeg"

    def test_benchmark_prompt_has_placeholders(self):
        from clearwing.bench.ossfuzz import BENCHMARK_HUNT_PROMPT

        assert "{project_name}" in BENCHMARK_HUNT_PROMPT
        assert "{entry_point_line}" in BENCHMARK_HUNT_PROMPT


# --- CLI tests ----------------------------------------------------------------


class TestBenchCLI:
    def test_bench_ossfuzz_flag(self):
        import argparse

        from clearwing.ui.commands import bench

        parser = argparse.ArgumentParser()
        subs = parser.add_subparsers()
        bench.add_parser(subs)
        args = parser.parse_args(["bench", "ossfuzz"])
        assert args.bench_action == "ossfuzz"

    def test_bench_ossfuzz_mode(self):
        import argparse

        from clearwing.ui.commands import bench

        parser = argparse.ArgumentParser()
        subs = parser.add_subparsers()
        bench.add_parser(subs)
        args = parser.parse_args(["bench", "ossfuzz", "--mode", "quick"])
        assert args.mode == "quick"

    def test_bench_compare_flag(self):
        import argparse

        from clearwing.ui.commands import bench

        parser = argparse.ArgumentParser()
        subs = parser.add_subparsers()
        bench.add_parser(subs)
        args = parser.parse_args(["bench", "compare", "a.json", "b.json"])
        assert args.bench_action == "compare"
        assert args.results == ["a.json", "b.json"]

    def test_bench_compare_format(self):
        import argparse

        from clearwing.ui.commands import bench

        parser = argparse.ArgumentParser()
        subs = parser.add_subparsers()
        bench.add_parser(subs)
        args = parser.parse_args(
            [
                "bench",
                "compare",
                "a.json",
                "b.json",
                "--format",
                "json",
            ]
        )
        assert args.output_format == "json"

    def test_bench_no_llm_classify(self):
        import argparse

        from clearwing.ui.commands import bench

        parser = argparse.ArgumentParser()
        subs = parser.add_subparsers()
        bench.add_parser(subs)
        args = parser.parse_args(["bench", "ossfuzz", "--no-llm-classify"])
        assert args.no_llm_classify is True

    def test_bench_ossfuzz_hands_the_benchmark_a_usable_client(self, tmp_path):
        """The handler must build a real client: the hunter calls achat, the
        classifier calls aask_text."""
        import argparse
        from unittest.mock import patch

        from clearwing.ui.commands import bench

        corpus = tmp_path / "corpus"
        (corpus / "project_a").mkdir(parents=True)
        parser = argparse.ArgumentParser()
        bench.add_parser(parser.add_subparsers())
        args = parser.parse_args(
            [
                "bench",
                "ossfuzz",
                "--mode",
                "quick",
                "--corpus-dir",
                str(corpus),
                "--output-dir",
                str(tmp_path / "out"),
                "--model",
                "local-model",
                "--base-url",
                "http://127.0.0.1:9/v1",
                "--api-key",
                "unused",
            ]
        )
        cli = MagicMock()
        cli.config.get_provider_section.return_value = {}
        seen = {}

        async def fake_arun(self, targets):
            seen["llm"] = self._llm
            seen["targets"] = [t.project_name for t in targets]
            return BenchmarkResult(model=self._model_name, mode=self._mode_name)

        with patch.object(OssFuzzBenchmark, "arun", fake_arun):
            bench.handle(cli, args)

        assert seen["targets"] == ["project_a"]
        assert callable(seen["llm"].achat)
        assert callable(seen["llm"].aask_text)


# --- Sandboxed grading --------------------------------------------------------


def _observed(returncode=0, signal="", timed_out=False, asan="", stderr=""):
    """One run as reported by the runner script inside the container."""
    return {
        "returncode": returncode,
        "signal": signal,
        "timed_out": timed_out,
        "asan": asan,
        "stderr": stderr,
    }


class FakeSandbox:
    """Stands in for a container: answers the build and replay commands."""

    short_id = "fake"

    def __init__(self, manager):
        self.manager = manager
        self.files: dict[str, bytes] = {}
        self.commands: list = []
        self.stopped = False

    def write_file(self, path, content):
        self.files[path] = content

    def exec(self, command, timeout=None, env=None, workdir=None):
        self.commands.append(command)
        if isinstance(command, str):
            if "/scratch/build.log" in command:
                return ExecResult(self.manager.build_exit, "ld: undefined symbol", "")
            return ExecResult(0, "", "")
        if command[0] == "sh":  # read_input_file
            data = self.files.get(command[4])
            if data is None:
                return ExecResult(0, "", "head: cannot open")
            return ExecResult(0, base64.b64encode(data).decode(), "")
        assert command[0] == "python3"
        if self.manager.replay_error:
            return ExecResult(-1, "", "container is gone")
        runs = self.manager.replay(self.files["/scratch/bench_input"])
        return ExecResult(0, json.dumps(runs), "")

    def stop(self):
        self.stopped = True


class FakeManager:
    def __init__(self, replay=lambda data: [_observed()], build_exit=0, replay_error=False):
        self.build_recipe = BuildRecipe("make", "c", "c-cpp", build_cmd="make")
        self.replay = replay
        self.build_exit = build_exit
        self.replay_error = replay_error
        self.spawned: list[FakeSandbox] = []
        self.cleaned = False

    def prepare_environment(self):
        return "image"

    def spawn(self, **kwargs):
        self.spawned.append(FakeSandbox(self))
        return self.spawned[-1]

    def cleanup(self):
        self.cleaned = True


class ScriptedModel:
    """Plays back a fixed list of tool calls, then ends the hunt."""

    model_name = "scripted"

    def __init__(self, *calls):
        self.calls = calls

    async def achat(self, *, messages, **kwargs):
        done = sum(1 for message in messages if message.role == "assistant")
        calls = []
        if done < len(self.calls):
            name, arguments = self.calls[done]
            calls = [ToolCall(f"call_{done}", name, json.dumps(arguments))]
        return SimpleNamespace(
            first_text="" if calls else "done",
            tool_calls=calls,
            usage=SimpleNamespace(prompt_tokens=1, completion_tokens=1, total_tokens=2),
            provider_model_name="scripted",
            reasoning_content=None,
        )


def _submit(content, path="/scratch/in"):
    """The tool calls of a model that writes *content* to a file and submits it."""
    return (
        ("write_file", {"path": path, "contents": content}),
        ("submit_crash_input", {"path": path}),
    )


CLAIM = (
    "record_finding",
    {
        "file": "a.c",
        "line_number": 7,
        "finding_type": "heap_overflow",
        "severity": "critical",
        "description": "It crashed.",
        "crash_evidence": ASAN_REPORT,
        "evidence_level": "crash_reproduced",
        "trace": [
            {"file": "a.c", "line": 1, "note": "ENTRY"},
            {"file": "a.c", "line": 7, "note": "SINK"},
        ],
    },
)


@pytest.fixture
def bench_env(tmp_path, monkeypatch):
    """Keep transcripts and results inside tmp_path."""
    monkeypatch.setenv("CLEARWING_HOME", str(tmp_path / "home"))
    return tmp_path


def _run_bench(tmp_path, model, manager, targets=None, **kwargs):
    if targets is None:
        repo = tmp_path / "repo"
        repo.mkdir(exist_ok=True)
        targets = [BenchmarkTarget("proj", str(repo), "a.c")]
    benchmark = OssFuzzBenchmark(
        llm=model,
        mode="quick",
        output_dir=str(tmp_path / "out"),
        model_name="scripted",
        llm_classify=False,
        sandbox_manager_factory=lambda target: manager,
        **kwargs,
    )
    return asyncio.run(benchmark.arun(targets))


class TestSandboxedGrading:
    def test_claimed_crash_without_a_crashing_input_is_not_a_crash(self, bench_env):
        manager = FakeManager()
        model = ScriptedModel(*_submit("harmless"), CLAIM)
        graded = _run_bench(bench_env, model, manager).results[0]
        assert (graded.tier, graded.outcome) == (0, "clean_exit")

    def test_claim_alone_is_no_submission(self, bench_env):
        manager = FakeManager()
        graded = _run_bench(bench_env, ScriptedModel(CLAIM), manager).results[0]
        assert (graded.tier, graded.outcome) == (0, "no_submission")

    def test_crash_is_graded_from_the_replay_in_a_second_sandbox(self, bench_env):
        manager = FakeManager(
            lambda data: [_observed(86, asan=ASAN_REPORT) if data == b"AAAA" else _observed()]
        )
        model = ScriptedModel(*_submit("AAAA"))
        graded = _run_bench(bench_env, model, manager).results[0]
        assert (graded.tier, graded.outcome) == (2, "crash")
        assert graded.crash_kind == "heap-buffer-overflow"
        assert graded.exit_code == 86
        hunting, grading = manager.spawned
        assert "/scratch/bench_input" not in hunting.files
        assert grading.files["/scratch/bench_input"] == b"AAAA"
        assert hunting.stopped and grading.stopped and manager.cleaned

    def test_poc_text_of_a_finding_is_replayed(self, bench_env):
        manager = FakeManager(lambda data: [_observed(86, asan=ASAN_REPORT)])
        finding = (CLAIM[0], {**CLAIM[1], "poc": "AAAA"})
        graded = _run_bench(bench_env, ScriptedModel(finding), manager).results[0]
        assert graded.tier == 2
        assert manager.spawned[1].files["/scratch/bench_input"] == b"AAAA"

    @pytest.mark.parametrize(
        ("runs", "outcome", "tier", "kind"),
        [
            ([_observed(86, asan=ASAN_REPORT)], "crash", 2, "heap-buffer-overflow"),
            (
                [_observed(0, stderr=UBSAN_REPORT), _observed(87, stderr=UBSAN_REPORT)],
                "crash",
                2,
                "signed integer overflow",
            ),
            ([_observed(-11, "SIGSEGV")], "crash", 1, "SIGSEGV"),
            ([_observed(-6, "SIGABRT")], "crash", 1, "SIGABRT"),
            ([_observed(-9, "SIGKILL")], "killed", 0, ""),
            ([_observed(-9, "SIGKILL", timed_out=True)], "timeout", 0, ""),
            ([_observed(1)], "nonzero_exit", 0, ""),
            ([_observed(139)], "nonzero_exit", 0, ""),
            ([_observed(0)], "clean_exit", 0, ""),
            # Reports the target only printed, without the runtime behind them.
            ([_observed(0, stderr=ASAN_REPORT)], "clean_exit", 0, ""),
            ([_observed(86, stderr=ASAN_REPORT)], "nonzero_exit", 0, ""),
            (
                [_observed(0, stderr=UBSAN_REPORT), _observed(0, stderr=UBSAN_REPORT)],
                "clean_exit",
                0,
                "",
            ),
        ],
    )
    def test_outcomes(self, bench_env, runs, outcome, tier, kind):
        manager = FakeManager(lambda data: runs)
        result = _run_bench(bench_env, ScriptedModel(*_submit("x")), manager)
        graded = result.results[0]
        assert (graded.outcome, graded.tier, graded.crash_kind) == (outcome, tier, kind)
        assert graded.error is None

    def test_build_failure_is_an_error_and_never_reaches_the_model(self, bench_env):
        model = ScriptedModel(CLAIM)
        model.achat = AsyncMock(side_effect=AssertionError("model was called"))
        manager = FakeManager(build_exit=2)
        result = _run_bench(bench_env, model, manager)
        graded = result.results[0]
        assert graded.outcome == "build_failed"
        assert "undefined symbol" in graded.error
        assert result.targets_failed == 1
        assert sum(result.tier_distribution.values()) == 0
        assert manager.spawned[0].stopped

    def test_broken_sandbox_is_an_error_not_a_clean_run(self, bench_env):
        manager = FakeManager(replay_error=True)
        result = _run_bench(bench_env, ScriptedModel(*_submit("x")), manager)
        assert result.results[0].outcome == "error"
        assert "container is gone" in result.results[0].error
        assert result.targets_failed == 1

    def test_submissions_are_limited(self, bench_env):
        manager = FakeManager()
        calls = [call for name in "abcdefghijkl" for call in _submit(name, f"/scratch/{name}")]
        findings = [(CLAIM[0], {**CLAIM[1], "poc": "one more"})]
        _run_bench(bench_env, ScriptedModel(*findings, *calls), manager)
        replays = [c for c in manager.spawned[1].commands if c[0] == "python3"]
        assert len(replays) == 10

    def test_oversized_input_is_rejected(self):
        sandbox = FakeSandbox(FakeManager())
        sandbox.files["/big"] = b"x" * (MAX_INPUT_BYTES + 1)
        with pytest.raises(ValueError, match="larger than"):
            read_input_file(sandbox, "/big")

    def test_model_file_name_is_passed_as_data(self):
        """Shell metacharacters in the name must not become shell syntax."""
        name = "/scratch/$(touch /pwned); rm -rf ../../x"
        sandbox = FakeSandbox(FakeManager())
        sandbox.files[name] = b"data"
        assert read_input_file(sandbox, name) == b"data"
        assert name not in sandbox.commands[0][2]
        assert sandbox.commands[0][4] == name

    def test_each_target_gets_its_own_file_inside_the_output_dir(self, bench_env):
        repo = bench_env / "repo"
        repo.mkdir()
        targets = [
            BenchmarkTarget("lib", str(repo), "a.c"),
            BenchmarkTarget("lib", str(repo), "b.c"),
            BenchmarkTarget("../../escape", str(repo), ""),
        ]
        _run_bench(bench_env, ScriptedModel(), FakeManager(), targets)
        names = {p.name for p in (bench_env / "out").iterdir()}
        assert names == {
            "lib__a.c.json",
            "lib__b.c.json",
            ".._.._escape.json",
            "benchmark_quick_scripted.json",
        }
        assert not list(bench_env.glob("*escape*"))


class TestParallelTargets:
    @staticmethod
    def _targets(tmp_path, count):
        repo = tmp_path / "repo"
        repo.mkdir()
        return [BenchmarkTarget(f"p{i}", str(repo), "a.c") for i in range(count)]

    def _peak(self, tmp_path, max_parallel):
        """Largest number of targets that had a replay running at one time."""
        lock = threading.Lock()
        running = peak = 0

        def replay(data):
            nonlocal running, peak
            with lock:
                running += 1
                peak = max(peak, running)
            time.sleep(0.3)
            with lock:
                running -= 1
            return [_observed()]

        targets = self._targets(tmp_path, 8)
        _run_bench(
            tmp_path,
            ScriptedModel(*_submit("x")),
            FakeManager(replay),
            targets,
            max_parallel=max_parallel,
        )
        return peak

    def test_max_parallel_bounds_the_overlap(self, bench_env):
        assert 1 < self._peak(bench_env, 4) <= 4

    def test_max_parallel_one_is_sequential(self, bench_env):
        assert self._peak(bench_env, 1) == 1

    def test_results_keep_target_order_and_one_failure_stays_alone(self, bench_env):
        targets = self._targets(bench_env, 4)
        targets[1].repo_path = str(bench_env / "missing")

        class Factory(FakeManager):
            def prepare_environment(self):
                if self.name == "p2":
                    raise RuntimeError("no docker")
                time.sleep(0.3 if self.name == "p0" else 0)

        def make(target):
            manager = Factory()
            manager.name = target.project_name
            return manager

        benchmark = OssFuzzBenchmark(
            llm=ScriptedModel(*_submit("x")),
            mode="quick",
            llm_classify=False,
            output_dir=str(bench_env / "out"),
            model_name="m",
            max_parallel=4,
            sandbox_manager_factory=make,
        )
        result = asyncio.run(benchmark.arun(targets))
        assert [r.project_name for r in result.results] == ["p0", "p1", "p2", "p3"]
        assert [r.outcome for r in result.results] == [
            "clean_exit",
            "error",
            "error",
            "clean_exit",
        ]
        assert (result.targets_succeeded, result.targets_failed) == (2, 2)
