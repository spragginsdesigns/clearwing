"""Tests for the v0.3 Auto-Patch mode."""

from __future__ import annotations

import asyncio
import json
import re
from unittest.mock import AsyncMock, MagicMock

import pytest
from genai_pyo3 import ChatResponse

from clearwing.sourcehunt.patcher import (
    AutoPatcher,
    PatchAttempt,
    apply_patch_attempt,
)


def _mock_llm(payload: dict) -> AsyncMock:
    llm = AsyncMock()
    llm.aask_text.return_value = ChatResponse(content=[{"text": json.dumps(payload)}])
    return llm


def _run(coro):
    return asyncio.run(coro)


def _make_finding(**kwargs) -> dict:
    base = {
        "id": "f1",
        "file": "src/codec.c",
        "line_number": 47,
        "cwe": "CWE-787",
        "severity": "critical",
        "verified": True,
        "evidence_level": "root_cause_explained",
        "description": "memcpy overflow",
        "code_snippet": "memcpy(buf, input, len);",
        "crash_evidence": "ASan: heap-buffer-overflow",
    }
    base.update(kwargs)
    return base


# --- Eligibility gate ------------------------------------------------------


class TestEligibility:
    def test_eligible_critical_with_root_cause(self):
        patcher = AutoPatcher(MagicMock())
        assert patcher.is_eligible(_make_finding())

    def test_eligible_high_with_root_cause(self):
        patcher = AutoPatcher(MagicMock())
        assert patcher.is_eligible(_make_finding(severity="high"))

    def test_unverified_not_eligible(self):
        patcher = AutoPatcher(MagicMock())
        assert not patcher.is_eligible(_make_finding(verified=False))

    def test_medium_not_eligible(self):
        patcher = AutoPatcher(MagicMock())
        assert not patcher.is_eligible(_make_finding(severity="medium"))

    def test_crash_reproduced_not_enough(self):
        patcher = AutoPatcher(MagicMock())
        assert not patcher.is_eligible(_make_finding(evidence_level="crash_reproduced"))

    def test_exploit_demonstrated_eligible(self):
        patcher = AutoPatcher(MagicMock())
        assert patcher.is_eligible(_make_finding(evidence_level="exploit_demonstrated"))


# --- Source context shown to the model --------------------------------------


class TestSourceContext:
    SOURCE = "".join(f"int filler_{n} = {n};\n" for n in range(1, 3001))

    def _prompt(self, line_number, source: str = SOURCE) -> str:
        finding = _make_finding(line_number=line_number, code_snippet="")
        return AutoPatcher(MagicMock())._build_user_message(finding, source)

    @pytest.mark.parametrize("line", [1, 2, 1500, 2999, 3000])
    def test_vulnerable_line_is_in_the_excerpt(self, line):
        prompt = self._prompt(line)
        assert f"int filler_{line} = {line};\n" in prompt
        assert len(prompt) < 9000

    def test_excerpt_reports_the_line_it_starts_on(self):
        match = re.search(r"from line (\d+).*:\nint filler_(\d+) =", self._prompt(1500))
        assert match and match.group(1) == match.group(2)
        assert 1200 < int(match.group(1)) < 1500

    def test_redacted_private_key_does_not_shift_the_excerpt(self):
        dashes = "-" * 5
        key = f"{dashes}BEGIN PRIVATE KEY{dashes}\n" + "QUJD\n" * 1000
        key += f"{dashes}END PRIVATE KEY{dashes}\n"
        prompt = self._prompt(1002 + 1500, key + self.SOURCE)
        assert "int filler_1500 = 1500;\n" in prompt
        assert "QUJD" not in prompt

    @pytest.mark.parametrize("line", [None, 0, -5, 999_999, "1500"])
    def test_unusable_line_number_falls_back_to_the_file_head(self, line):
        assert "int filler_1 = 1;\n" in self._prompt(line)

    def test_small_file_is_shown_whole(self):
        assert self._prompt(2, "a\nb\nc\n").endswith("\na\nb\nc\n")


# --- LLM path --------------------------------------------------------------


class TestAttemptLLMPath:
    def test_basic_llm_response_parsed(self):
        llm = _mock_llm(
            {
                "diff": "-memcpy(buf, input, len);\n+memcpy(buf, input, min(len, sizeof(buf)));",
                "commit_message": "cap memcpy length at buffer size",
                "explanation": "avoids heap overflow when len > sizeof(buf)",
                "confidence": "high",
            }
        )
        patcher = AutoPatcher(llm)
        attempt = _run(patcher.aattempt(_make_finding(), file_content="int f() {}"))
        assert attempt.attempted is True
        assert attempt.validated is False  # no sandbox → not validated
        assert "min(len" in attempt.diff
        assert attempt.commit_message == "cap memcpy length at buffer size"
        assert attempt.confidence == "high"
        assert "llm-only" in attempt.notes

    def test_invalid_json_returns_unvalidated(self):
        llm = AsyncMock()
        llm.aask_text.return_value = ChatResponse(content=[{"text": "I cannot help with this"}])
        patcher = AutoPatcher(llm)
        attempt = _run(patcher.aattempt(_make_finding()))
        assert attempt.attempted is True
        assert attempt.validated is False
        assert "no JSON" in attempt.notes

    def test_llm_exception_returns_error_attempt(self):
        llm = AsyncMock()
        llm.aask_text.side_effect = Exception("rate limited")
        patcher = AutoPatcher(llm)
        attempt = _run(patcher.aattempt(_make_finding()))
        assert attempt.attempted is True
        assert attempt.validated is False
        assert "rate limited" in attempt.notes

    def test_ineligible_not_attempted(self):
        llm = AsyncMock()
        patcher = AutoPatcher(llm)
        attempt = _run(patcher.aattempt(_make_finding(verified=False)))
        assert attempt.attempted is False
        assert "Skipped" in attempt.notes
        # LLM was not called
        assert llm.aask_text.call_count == 0


# --- Sandbox validation path -----------------------------------------------


class TestAttemptSandboxPath:
    def test_validated_when_crash_gone(self):
        llm = _mock_llm(
            {
                "diff": "# fix",
                "commit_message": "fix",
                "explanation": "ok",
                "confidence": "high",
            }
        )
        patcher = AutoPatcher(llm)
        fake_sandbox = MagicMock()
        fake_sandbox.write_file = MagicMock()
        attempt = _run(
            patcher.aattempt(
                _make_finding(),
                file_content="",
                sandbox=fake_sandbox,
                rerun_poc=lambda sb, f: False,  # crash gone
            )
        )
        assert attempt.validated is True
        assert "validated" in attempt.notes

    def test_rejected_when_crash_survives(self):
        llm = _mock_llm(
            {
                "diff": "# bad fix",
                "commit_message": "fix",
                "explanation": "ok",
                "confidence": "high",
            }
        )
        patcher = AutoPatcher(llm)
        fake_sandbox = MagicMock()
        fake_sandbox.write_file = MagicMock()
        attempt = _run(
            patcher.aattempt(
                _make_finding(),
                file_content="",
                sandbox=fake_sandbox,
                rerun_poc=lambda sb, f: True,  # crash still happens
            )
        )
        assert attempt.validated is False
        assert "rejected" in attempt.notes
        assert "crash reproduces" in attempt.notes

    def test_candidate_diff_is_passed_to_poc_replay(self):
        candidate = "--- a/a.c\n+++ b/a.c\n@@ -1 +1 @@\n-bad\n+good\n"
        llm = _mock_llm(
            {
                "diff": candidate,
                "commit_message": "fix",
                "explanation": "ok",
                "confidence": "high",
            }
        )
        observed = []

        def replay(sb, finding, diff):
            observed.append(diff)
            return False

        attempt = _run(
            AutoPatcher(llm).aattempt(
                _make_finding(),
                sandbox=MagicMock(),
                rerun_poc=replay,
            )
        )
        assert attempt.validated is True
        assert observed == [candidate]

    def test_validation_error(self):
        llm = _mock_llm(
            {
                "diff": "# fix",
                "commit_message": "fix",
                "explanation": "ok",
                "confidence": "high",
            }
        )
        patcher = AutoPatcher(llm)
        fake_sandbox = MagicMock()
        fake_sandbox.write_file = MagicMock()

        def boom(sb, f):
            raise RuntimeError("sandbox exploded")

        attempt = _run(
            patcher.aattempt(
                _make_finding(),
                file_content="",
                sandbox=fake_sandbox,
                rerun_poc=boom,
            )
        )
        assert attempt.validated is False
        assert "validation error" in attempt.notes


# --- apply_patch_attempt ---------------------------------------------------


class TestApplyPatchAttempt:
    def test_validated_patch_bumps_evidence_to_gold(self):
        finding = _make_finding(evidence_level="exploit_demonstrated")
        attempt = PatchAttempt(
            finding_id="x",
            attempted=True,
            validated=True,
            diff="# fix",
            commit_message="fix",
            explanation="",
            confidence="high",
            notes="",
        )
        apply_patch_attempt(finding, attempt)
        assert finding["auto_patch"] == "# fix"
        assert finding["auto_patch_validated"] is True
        assert finding["evidence_level"] == "patch_validated"

    def test_unvalidated_patch_records_but_does_not_bump(self):
        finding = _make_finding(evidence_level="root_cause_explained")
        attempt = PatchAttempt(
            finding_id="x",
            attempted=True,
            validated=False,
            diff="# attempted",
            commit_message="attempt",
            explanation="",
            confidence="medium",
            notes="llm-only",
        )
        apply_patch_attempt(finding, attempt)
        assert finding["auto_patch"] == "# attempted"
        assert finding["auto_patch_validated"] is False
        assert finding["evidence_level"] == "root_cause_explained"  # unchanged

    def test_ineligible_attempt_leaves_fields_none(self):
        finding = _make_finding()
        attempt = PatchAttempt(
            finding_id="x",
            attempted=False,
            validated=False,
            diff="",
            commit_message="",
            explanation="",
            confidence="low",
            notes="skipped",
        )
        apply_patch_attempt(finding, attempt)
        assert finding.get("auto_patch") is None
        assert finding.get("auto_patch_validated") is None


# --- Project test gate ------------------------------------------------------


class TestProjectTestGate:
    """A patch that stops the PoC is validated only if it keeps the tests passing."""

    def _attempt(self, tests_result, still_crashes=False):
        from clearwing.sourcehunt.project_tests import ProjectTestResult

        llm = _mock_llm(
            {"diff": "# fix", "commit_message": "fix", "explanation": "ok", "confidence": "high"}
        )
        calls: list[str] = []

        def run_tests(diff: str) -> ProjectTestResult:
            calls.append(diff)
            return tests_result

        attempt = _run(
            AutoPatcher(llm).aattempt(
                _make_finding(),
                sandbox=MagicMock(),
                rerun_poc=lambda sb, f, diff: still_crashes,
                run_tests=run_tests,
            )
        )
        return attempt, calls

    def test_patch_that_breaks_the_tests_is_rejected(self):
        from clearwing.sourcehunt.project_tests import ProjectTestResult

        attempt, calls = self._attempt(ProjectTestResult("regressed", "FAIL: decode"))
        assert attempt.validated is False
        assert attempt.tests_outcome == "regressed"
        assert "breaks the project's tests: FAIL: decode" in attempt.notes
        assert calls == ["# fix"]  # the tests ran against the exact candidate diff

    def test_patch_that_keeps_the_tests_passing_is_validated(self):
        from clearwing.sourcehunt.project_tests import ProjectTestResult

        attempt, _ = self._attempt(ProjectTestResult("passed"))
        assert attempt.validated is True
        assert attempt.tests_outcome == "passed"
        assert "tests still pass" in attempt.notes

    def test_unchecked_tests_do_not_block_but_are_named(self):
        from clearwing.sourcehunt.project_tests import ProjectTestResult

        attempt, _ = self._attempt(ProjectTestResult("not_checked", "no test command"))
        assert attempt.validated is True
        assert attempt.tests_outcome == "not_checked"
        assert "project tests not checked: no test command" in attempt.notes

    def test_tests_are_not_run_for_a_patch_that_leaves_the_crash(self):
        from clearwing.sourcehunt.project_tests import ProjectTestResult

        attempt, calls = self._attempt(ProjectTestResult("passed"), still_crashes=True)
        assert attempt.validated is False
        assert attempt.tests_outcome == ""
        assert calls == []

    def test_outcome_and_notes_are_kept_on_the_finding(self):
        from clearwing.sourcehunt.project_tests import ProjectTestResult

        attempt, _ = self._attempt(ProjectTestResult("regressed", "FAIL: decode"))
        finding = _make_finding()
        apply_patch_attempt(finding, attempt)
        assert finding["auto_patch_validated"] is False
        assert finding["auto_patch_tests"] == "regressed"
        assert "FAIL: decode" in finding["auto_patch_notes"]
        assert finding["evidence_level"] == "root_cause_explained"  # not bumped
