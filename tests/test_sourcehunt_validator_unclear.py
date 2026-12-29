"""An answer that contradicts itself or skips an axis is not a verdict."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from genai_pyo3 import ChatResponse

from clearwing.sourcehunt.dynamic_verification import ToolAssistedVerificationResult
from clearwing.sourcehunt.runner import SourceHuntRunner
from clearwing.sourcehunt.validator import (
    VALIDATOR_QUICK_PROMPT,
    VALIDATOR_SYSTEM_PROMPT,
    Validator,
)

ALL = ("real", "triggerable", "impactful", "general")
QUICK = ("real", "triggerable")


def _response(axes=ALL, failed=(), *, advance):
    body = {
        "axes": {
            name: {"passed": name not in failed, "confidence": "medium", "rationale": "r"}
            for name in axes
        },
        "advance": advance,
        "severity": "high",
        "evidence_level": "static_corroboration",
        "tie_breaker": "the length check",
        "tie_breaker_file": "a.c",
        "tie_breaker_line": 4,
    }
    return ChatResponse(content=[{"text": json.dumps(body)}])


def _finding(level="static_corroboration"):
    return {"id": "f1", "file": "a.c", "severity": "high", "evidence_level": level}


async def _validate(response, level="static_corroboration"):
    llm = AsyncMock()
    llm.aask_text.return_value = response
    return await Validator(llm).avalidate(_finding(level))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("response", "reason"),
    [
        (_response(advance=False), "advance=false although every axis passed"),
        (_response(failed=["real"], advance=True), "advance=true although real failed"),
        (_response(failed=["general"], advance=True), "advance=true although general failed"),
        (_response(QUICK, advance=True), "no answer for impactful, general"),
        (_response(ALL[:3], advance=True), "no answer for general"),
        (_response(QUICK, advance=False), "no answer for impactful, general"),
    ],
)
async def test_unclear_answer_is_inconclusive(response, reason):
    verdict = await _validate(response)

    assert verdict.outcome == "inconclusive"
    assert verdict.advance is False
    assert verdict.severity_validated is None
    assert reason in verdict.tie_breaker
    assert "the length check" in verdict.tie_breaker


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("response", "level", "outcome"),
    [
        (_response(advance=True), "static_corroboration", "confirmed"),
        (_response(failed=["general"], advance=False), "static_corroboration", "refuted"),
        # One failed axis settles a rejection, whatever the others would say.
        (_response(QUICK, ["real"], advance=False), "static_corroboration", "refuted"),
        # The quick pass asks for two axes only.
        (_response(QUICK, advance=True), "suspicion", "confirmed"),
        (_response(QUICK, ["real"], advance=False), "suspicion", "refuted"),
    ],
)
async def test_clear_answer_keeps_its_outcome(response, level, outcome):
    verdict = await _validate(response, level)

    assert verdict.outcome == outcome
    assert verdict.advance is (outcome == "confirmed")
    assert verdict.tie_breaker == "the length check"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response", [_response(failed=["real"], advance=False), _response(advance=False)]
)
async def test_reproduced_crash_confirms_whatever_the_model_answered(response):
    crash = {"completed": True, "qualifying_crash": True, "arguments": {}}
    module = "clearwing.sourcehunt.validator."
    with (
        patch(
            module + "run_tool_assisted_verification",
            AsyncMock(
                return_value=ToolAssistedVerificationResult(
                    response=response, attempted_dynamic_calls=1, completed_dynamic_calls=1
                )
            ),
        ),
        patch(module + "run_poc_driven_probe", AsyncMock(return_value=crash)),
    ):
        verdict = await Validator(AsyncMock()).avalidate(
            _finding(), verification_tools=[MagicMock()]
        )

    assert verdict.advance is True
    assert verdict.outcome == "confirmed"
    assert verdict.severity_validated == "high"


@pytest.mark.asyncio
async def test_runner_neither_verifies_nor_rejects_an_unclear_answer(tmp_path):
    runner = SourceHuntRunner(
        repo_url="fake", local_path=str(tmp_path), output_dir=str(tmp_path / "out")
    )
    runner._verification_resources = MagicMock(return_value=(None, None, [MagicMock()]))
    runner._stop_verification_sandbox = MagicMock()
    runner._record_calibration = MagicMock()
    finding = _finding()
    with (
        patch(
            "clearwing.sourcehunt.validator.run_tool_assisted_verification",
            AsyncMock(
                return_value=ToolAssistedVerificationResult(
                    response=_response(advance=False),
                    attempted_dynamic_calls=1,
                    completed_dynamic_calls=1,
                    qualifying_crash_calls=1,
                )
            ),
        ),
    ):
        verified, rejected = await runner._verify_v2(MagicMock(), [finding], str(tmp_path))

    assert (verified, rejected) == ([], [])
    assert finding["verified"] is False
    assert "every axis passed" in finding["verifier_tie_breaker"]
    assert runner._verification_incomplete is True
    runner._record_calibration.assert_not_called()


def test_prompts_ask_for_what_the_code_requires():
    assert "confidence >= medium" not in VALIDATOR_SYSTEM_PROMPT
    for prompt in (VALIDATOR_SYSTEM_PROMPT, VALIDATOR_QUICK_PROMPT):
        assert "tie_breaker_file" in prompt
        assert "tie_breaker_line" in prompt
