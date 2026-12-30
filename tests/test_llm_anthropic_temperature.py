"""Anthropic rejects a temperature other than its default while thinking is on.

Seen live on 2026-12-30 with claude-sonnet-5-6 and claude-opus-5-6: every call
from a role with temperature 0.2 and a reasoning effort failed with HTTP 400,
"`temperature` may only be set to 1 when thinking is enabled".
"""

from __future__ import annotations

import pytest
from genai_pyo3 import ChatOptions

from clearwing.llm.native import AsyncLLMClient


def client(provider: str, reasoning_effort: str | None) -> AsyncLLMClient:
    return AsyncLLMClient(
        model_name="claude-sonnet-5-6",
        provider_name=provider,
        api_key="not-a-real-key",
        reasoning_effort=reasoning_effort,
    )


@pytest.mark.parametrize("effort", ["low", "medium", "high"])
def test_anthropic_gets_no_temperature_while_thinking_is_on(effort):
    assert client("anthropic", effort)._supported_sampling_params(0.2, 4096) == (None, 4096)


@pytest.mark.parametrize("effort", [None, "none"])
def test_anthropic_keeps_its_temperature_when_thinking_is_off(effort):
    assert client("anthropic", effort)._supported_sampling_params(0.2, 4096) == (0.2, 4096)


def test_other_providers_keep_their_temperature_with_a_reasoning_effort():
    assert client("openai", "medium")._supported_sampling_params(0.2, 4096) == (0.2, 4096)


def test_a_rejected_fixed_thinking_budget_is_retried_without_a_reasoning_effort():
    # The body Anthropic returned for claude-haiku-5-5 on 2026-12-30.
    rejected = RuntimeError(
        'HTTP error. Status: 400 {"type":"invalid_request_error","message":'
        '"\\"thinking.type.enabled\\" is not supported for this model. Use '
        '\\"thinking.type.adaptive\\" and \\"output_config.effort\\" to control thinking behavior."}'
    )

    assert AsyncLLMClient._is_unsupported_reasoning_effort_error(rejected) is True


def test_an_unrelated_400_is_not_taken_for_a_rejected_reasoning_setting():
    assert AsyncLLMClient._is_unsupported_reasoning_effort_error(RuntimeError("HTTP 400")) is False


HAIKU_REJECTION = RuntimeError(
    'HTTP error. Status: 400 {"type":"invalid_request_error",'
    '"message":"`temperature` is deprecated for this model."}'
)


def test_a_deprecated_temperature_is_recognised_and_then_left_out():
    llm = client("anthropic", None)
    assert AsyncLLMClient._is_rejected_temperature_error(HAIKU_REJECTION) is True
    assert llm._supported_sampling_params(0.2, 4096) == (0.2, 4096)

    options = llm._drop_rejected_temperature(ChatOptions(temperature=0.2, top_p=0.9))

    assert options.temperature is None
    assert options.top_p == 0.9
    assert llm._supported_sampling_params(0.2, 4096) == (None, 4096)


def test_an_error_that_only_mentions_temperature_is_not_a_rejection():
    unrelated = RuntimeError("HTTP 429 rate limited (temperature=0.2)")
    assert AsyncLLMClient._is_rejected_temperature_error(unrelated) is False
