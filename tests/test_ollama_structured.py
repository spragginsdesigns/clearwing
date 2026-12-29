"""Native response checks using a real loopback endpoint and harmless quiz data."""

import json
from types import SimpleNamespace

import pytest
import pytest_asyncio
from aiohttp import web
from genai_pyo3 import ChatResponse, Usage
from pydantic import BaseModel

from clearwing.llm import native
from clearwing.llm.native import AsyncLLMClient, response_text


class Score(BaseModel):
    score: int


class Scores(BaseModel):
    results: list[int]


@pytest_asyncio.fixture
async def endpoint(unused_tcp_port):
    requests = []
    replies = []

    async def chat(request):
        requests.append(await request.json())
        result = replies.pop(0)
        model = requests[-1]["model"]
        frames = [
            {"model": model, "message": {"role": "assistant", "content": result}, "done": False},
            {
                "model": model,
                "message": {"role": "assistant", "content": ""},
                "done": True,
                "done_reason": "stop",
                "prompt_eval_count": 12,
                "eval_count": 5,
            },
        ]
        return web.Response(
            text="".join(json.dumps(frame) + "\n" for frame in frames),
            content_type="application/x-ndjson",
        )

    app = web.Application()
    app.router.add_post("/api/chat", chat)
    runner = web.AppRunner(app)
    await runner.setup()
    try:
        await web.TCPSite(runner, "127.0.0.1", unused_tcp_port).start()
        client = AsyncLLMClient(
            provider_name="ollama",
            model_name="llama3.1:8b",
            api_key="",
            base_url=f"http://127.0.0.1:{unused_tcp_port}/",
            rate_limit_max_retries=0,
        )
        yield client, requests, replies
    finally:
        await runner.cleanup()


@pytest.mark.asyncio
async def test_ollama_valid_reply_and_plain_text_keep_usage(endpoint):
    client, requests, replies = endpoint
    replies.extend(['{"score":42}', "Hello"])
    scored = await client.aask_text(system="Score the quiz", user="40+2", response_schema=Score)
    assert json.loads(response_text(scored)) == {"score": 42}
    assert (scored.usage.prompt_tokens, scored.usage.completion_tokens) == (12, 5)
    plain = await client.aask_text(system="Say hello", user="Hello")
    assert response_text(plain) == "Hello"
    assert len(requests) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("reply", "reason"),
    [
        ("", "empty_response"),
        ("I cannot answer. Private example.", "invalid_json"),
        ('{"score":"Private example"}', "invalid_schema"),
    ],
)
async def test_ollama_does_not_pass_invalid_structured_text_to_the_caller(
    endpoint, reply, reason, caplog
):
    client, requests, replies = endpoint
    replies.append(reply)
    with pytest.raises(ValueError, match=reason) as exc:
        await client.aask_text(system="Score the quiz", user="40+2", response_schema=Score)
    assert len(requests) == 1
    assert "Private example" not in str(exc.value) + caplog.text


@pytest.mark.asyncio
async def test_json_helper_keeps_its_existing_parser(endpoint):
    client, requests, replies = endpoint
    replies.extend(['```json\n{"results":[1]}\n```', "[2]", "broken"])
    for number in (1, 2):
        data, _ = await client.aask_json(system="Quiz", user="Scores", schema_model=Scores)
        assert data == {"results": [number]}
    with pytest.raises(json.JSONDecodeError):
        await client.aask_json(system="Quiz", user="Scores", schema_model=Scores)
    assert len(requests) == 3


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stop", "reason"), [("length", "truncated"), ("content_filter", "refused")]
)
async def test_finish_signal_takes_precedence_over_valid_json(endpoint, monkeypatch, stop, reason):
    client, _, _ = endpoint
    reasons = iter([stop, None])

    async def dispatch(*args):
        if finish := next(reasons):
            native._LAST_FINISH_REASON.set(finish)
        return ChatResponse(content=[{"text": '{"score":42}'}], usage=Usage())

    monkeypatch.setattr(client, "_achat_provider_dispatch", dispatch)
    with pytest.raises(native.StructuredReplyError, match=reason):
        await client.aask_text(system="Quiz", user="Score", response_schema=Score)
    answer = await client.aask_text(system="Quiz", user="Score", response_schema=Score)
    assert response_text(answer) == '{"score":42}'


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("payload", "reason"),
    [
        (
            {
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {"content": '{"score":42}', "refusal": "Private example"},
                    }
                ]
            },
            "refused",
        ),
        (
            {
                "status": "incomplete",
                "incomplete_details": {"reason": "provider_limit"},
                "output": [],
            },
            "incomplete_response",
        ),
        (
            {
                "status": "incomplete",
                "incomplete_details": {"reason": "max_output_tokens"},
                "output": [],
            },
            "truncated",
        ),
        (
            {
                "status": "completed",
                "output": [
                    {
                        "type": "message",
                        "content": [
                            {"type": "refusal", "refusal": "Private example"},
                            {"type": "output_text", "text": '{"score":42}'},
                        ],
                    }
                ],
            },
            "refused",
        ),
    ],
)
async def test_terminal_metadata_survives_payload_parsing(endpoint, monkeypatch, payload, reason):
    client, _, _ = endpoint

    async def dispatch(*args):
        return client._chat_response_from_openai_payload(payload)

    monkeypatch.setattr(client, "_achat_provider_dispatch", dispatch)
    with pytest.raises(native.StructuredReplyError, match=reason):
        await client.aask_text(system="Quiz", user="Score", response_schema=Score)


@pytest.mark.asyncio
async def test_refusal_chunk_does_not_end_a_stream(endpoint):
    client, _, _ = endpoint

    async def chunks(done):
        yield b'data: {"choices":[{"delta":{"refusal":"no"}}]}\n'
        if done:
            yield b"data: [DONE]\n"

    with pytest.raises(RuntimeError, match="terminal event"):
        await client._collect_openai_sse_response(SimpleNamespace(content=chunks(False)), None)
    await client._collect_openai_sse_response(SimpleNamespace(content=chunks(True)), None)
    assert native.last_finish_reason() == "refusal"


def test_valid_first_segment_cannot_hide_more_text():
    reply = ChatResponse(content=[{"text": '{"score":42}'}, {"text": "Private example"}])
    with pytest.raises(native.StructuredReplyError, match="multiple_text_parts"):
        native.check_structured_reply(reply, Score)


@pytest.mark.asyncio
async def test_structured_retry_does_not_log_provider_body(endpoint, monkeypatch, caplog):
    client, _, _ = endpoint
    client.rate_limit_max_retries = 1
    monkeypatch.setattr(client, "_retry_delay_seconds", lambda *args: 0)
    attempts = []

    async def dispatch(*args):
        attempts.append(1)
        raise RuntimeError("HTTP 429 rate limit. Private example.")

    monkeypatch.setattr(client, "_achat_provider_dispatch", dispatch)
    with pytest.raises(RuntimeError, match="429"):
        await client.aask_text(system="Quiz", user="Score", response_schema=Score)
    assert len(attempts) == 2
    assert "Private example" not in caplog.text
