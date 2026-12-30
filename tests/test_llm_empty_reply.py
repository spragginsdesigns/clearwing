"""Why an empty reply from an OpenAI-compatible gateway was empty.

The stand-in server answers with the bodies OpenRouter really sent on
2026-12-30 when Claude's cyber safeguards and Gemini's input filter stopped a
pentest request. Both transports talk to it over real HTTP: genai-pyo3 first,
then Clearwing's own aiohttp transport, which is the one that reads the reason.
"""

from __future__ import annotations

import pytest
import pytest_asyncio
from aiohttp import web
from genai_pyo3 import ChatMessage

from clearwing.llm.native import AsyncLLMClient, _finish_reason, last_finish_reason

USAGE = {"prompt_tokens": 5958, "completion_tokens": 0, "total_tokens": 5958}
SAFEGUARD_TEXT = "Cyber safeguards flagged this message."

BODIES = {
    "claude_safeguard": {
        "choices": [
            {
                "index": 0,
                "finish_reason": "content_filter",
                "native_finish_reason": "refusal",
                "message": {"role": "assistant", "content": "", "refusal": SAFEGUARD_TEXT},
            }
        ],
        "usage": USAGE,
    },
    "model_refusal": {
        "choices": [
            {
                "index": 0,
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": None, "refusal": "I can't help."},
            }
        ],
        "usage": USAGE,
    },
    "gemini_input_blocked": {
        "error": {
            "message": "Input blocked: This request was blocked by Gemini's filters.",
            "code": 403,
            "metadata": {
                "error_type": "content_policy_violation",
                "provider_code": "content_blocked",
            },
        }
    },
    "nothing_to_say": {
        "choices": [
            {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": ""}}
        ],
        "usage": USAGE,
    },
    "answer": {
        "choices": [
            {
                "index": 0,
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": "hello"},
            }
        ],
        "usage": USAGE,
    },
}


@pytest_asyncio.fixture
async def gateway():
    """A local OpenAI-style endpoint. Set ``body`` to choose its answer."""
    state = {"body": "answer", "requests": 0}

    async def chat(request: web.Request) -> web.Response:
        state["requests"] += 1
        asked = await request.json()
        return web.json_response({"id": "r1", "model": asked["model"], **BODIES[state["body"]]})

    app = web.Application()
    app.router.add_post("/v1/chat/completions", chat)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    state["client"] = AsyncLLMClient(
        model_name="vendor/some-model",
        provider_name="openai",
        api_key="not-a-real-key",
        base_url=f"http://127.0.0.1:{port}/v1",
    )
    yield state
    await runner.cleanup()


async def ask(gateway: dict):
    return await gateway["client"].achat(messages=[ChatMessage("user", "Map the lab target.")])


@pytest.mark.asyncio
async def test_a_reply_emptied_by_claudes_safeguards_is_reported_as_filtered(gateway):
    gateway["body"] = "claude_safeguard"

    response = await ask(gateway)

    assert last_finish_reason() == "content_filter"
    assert response.first_text == SAFEGUARD_TEXT
    assert gateway["requests"] == 2  # the empty reply, then the ask that explains it


@pytest.mark.asyncio
async def test_a_model_that_declines_is_reported_as_a_refusal(gateway):
    gateway["body"] = "model_refusal"

    response = await ask(gateway)

    assert last_finish_reason() == "refusal"
    assert response.first_text == "I can't help."


@pytest.mark.asyncio
async def test_an_error_in_the_body_of_a_200_reply_is_raised_as_filtered(gateway):
    gateway["body"] = "gemini_input_blocked"

    with pytest.raises(RuntimeError, match="blocked by Gemini's filters"):
        await ask(gateway)

    assert last_finish_reason() == "content_filter"


@pytest.mark.asyncio
async def test_a_model_with_nothing_to_say_is_not_called_filtered(gateway):
    gateway["body"] = "nothing_to_say"

    response = await ask(gateway)

    assert last_finish_reason() == "stop"
    assert not response.first_text


@pytest.mark.asyncio
async def test_an_ordinary_answer_is_asked_for_once(gateway):
    response = await ask(gateway)

    assert response.first_text == "hello"
    assert gateway["requests"] == 1


@pytest.mark.parametrize(
    ("reported", "has_refusal", "expected"),
    [
        ("content_filter", True, "content_filter"),
        ("content_filter", False, "content_filter"),
        ("stop", True, "refusal"),
        (None, True, "refusal"),
        ("stop", False, "stop"),
        ("tool_calls", False, "tool_calls"),
    ],
)
def test_finish_reason_keeps_the_providers_filter_apart_from_the_models_refusal(
    reported, has_refusal, expected
):
    assert _finish_reason(reported, has_refusal) == expected
