"""Native response checks using a real loopback endpoint and harmless quiz data."""

import json
from types import SimpleNamespace

import pytest
import pytest_asyncio
from aiohttp import web
from genai_pyo3 import ChatMessage, ChatResponse, ToolCall, Usage
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from pydantic import BaseModel

from clearwing.llm import native
from clearwing.llm.native import AsyncLLMClient, response_text
from clearwing.observability import otel
from clearwing.sourcehunt.dynamic_verification import run_tool_assisted_verification
from clearwing.sourcehunt.proof import CompletenessManifest, ExploratoryLane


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
        final = {
            "model": model,
            "message": {"role": "assistant", "content": result},
            "done": True,
            "done_reason": "stop",
            "prompt_eval_count": 12,
            "eval_count": 5,
        }
        if not requests[-1].get("stream", True):
            if isinstance(result, dict):
                final.update(result)
            return web.json_response(final)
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
    assert "format" in requests[0]
    assert "format" not in requests[1]


@pytest.mark.asyncio
async def test_schema_call_puts_the_schema_in_ollama_format(endpoint):
    client, requests, replies = endpoint
    replies.append('{"score":42}')
    await client.aask_text(system="Score the quiz", user="40+2", response_schema=Score)
    assert requests[-1]["format"] == Score.model_json_schema()
    assert requests[-1]["stream"] is False


@pytest.mark.asyncio
async def test_ollama_requires_proposals_and_preserves_missing_field_error(endpoint):
    client, requests, replies = endpoint
    replies.extend(["{}", '{"proposals":[]}'])
    lane = ExploratoryLane(client)
    manifest = CompletenessManifest(snapshot_id="quiz", items={})

    with pytest.raises(native.StructuredReplyError, match="^missing_proposals$"):
        await lane.explore("quiz", [], manifest)
    _, output, _ = await lane.explore("quiz", [], manifest)
    assert output.proposals == []
    assert len(requests) == 2
    for request in requests:
        assert request["format"].get("required") == ["proposals"]
        assert request["format"]["properties"]["proposals"]["type"] == "array"


@pytest.mark.asyncio
async def test_ollama_request_limits_families_to_the_recognized_names(endpoint):
    client, requests, replies = endpoint
    replies.append('{"proposals":[]}')
    manifest = CompletenessManifest(snapshot_id="quiz", items={})
    await ExploratoryLane(client).explore("quiz", [], manifest)
    proposal = requests[-1]["format"]["$defs"]["ExploratoryProposal"]
    allowed = proposal["properties"]["invariant_families"]["items"]["enum"]
    assert "spatial_safety" in allowed and len(allowed) == 10
    for name in allowed:
        assert name in requests[-1]["messages"][0]["content"]


@pytest.mark.asyncio
async def test_schema_call_traces_usage_without_prompt_or_reply(endpoint, monkeypatch):
    client, _, replies = endpoint
    replies.append('{"score":42}')
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(otel, "get_tracer", provider.get_tracer)
    try:
        await client.aask_text(system="Quiz", user="Private question", response_schema=Score)
        (span,) = exporter.get_finished_spans()
        assert span.attributes["openinference.span.kind"] == "LLM"
        assert span.attributes["gen_ai.provider.name"] == "ollama"
        assert span.attributes["gen_ai.response.model"] == client.model_name
        assert span.attributes["gen_ai.usage.input_tokens"] == 12
        assert span.attributes["gen_ai.usage.output_tokens"] == 5
        assert span.attributes["llm.token_count.total"] == 17
        assert "Private question" not in span.to_json()
        assert "score" not in span.to_json()
    finally:
        provider.shutdown()


@pytest.mark.asyncio
async def test_tool_round_offers_tools_and_pairs_results_by_name(endpoint):
    client, requests, replies = endpoint
    replies.extend(['{"score":42}', '{"score":42}'])
    tool = SimpleNamespace(
        name="probe",
        description="Read one file",
        schema={"type": "object", "properties": {"path": {"type": "string"}}},
    )
    history = [
        ChatMessage("user", "Check the parser"),
        ChatMessage(
            "assistant",
            "",
            tool_calls=[
                ToolCall("ollama_call_0", "read_source", json.dumps({"path": "parser.py"}))
            ],
        ),
        ChatMessage("tool", '{"ok":true}', tool_response_call_id="ollama_call_0"),
        # Ollama numbers calls per message, so a later round reuses the id.
        ChatMessage(
            "assistant",
            "",
            tool_calls=[ToolCall("ollama_call_0", "run_probe", json.dumps({"path": "parser.py"}))],
        ),
        ChatMessage("tool", '{"crash":true}', tool_response_call_id="ollama_call_0"),
        ChatMessage("tool", '{"orphan":true}', tool_response_call_id="no_such_call"),
    ]
    await client.achat(messages=history, system="Verify", tools=[tool], response_schema=Score)
    request = requests[-1]
    assert request["tools"] == [
        {
            "type": "function",
            "function": {
                "name": "probe",
                "description": "Read one file",
                "parameters": {"type": "object", "properties": {"path": {"type": "string"}}},
            },
        }
    ]
    # The schema grammar would reshape tool-call arguments, so tool rounds omit it.
    assert "format" not in request
    assert request["messages"][2]["tool_calls"] == [
        {
            "type": "function",
            "function": {"index": 0, "name": "read_source", "arguments": {"path": "parser.py"}},
        }
    ]
    assert request["messages"][3] == {
        "role": "tool",
        "content": '{"ok":true}',
        "tool_name": "read_source",
    }
    assert request["messages"][5] == {
        "role": "tool",
        "content": '{"crash":true}',
        "tool_name": "run_probe",
    }
    assert request["messages"][6] == {"role": "tool", "content": '{"orphan":true}'}

    # Once the caller drops tools for the synthesis round, the schema rides along.
    await client.achat(messages=history[:1], system="Verify", tools=None, response_schema=Score)
    final = requests[-1]
    assert final["format"] == Score.model_json_schema()
    assert "tools" not in final


@pytest.mark.asyncio
@pytest.mark.parametrize("uses_tool", [True, False])
async def test_early_tool_loop_answer_still_gets_a_schema_round(endpoint, uses_tool):
    client, requests, replies = endpoint
    tool = native.NativeToolSpec("execute", "Score the quiz", {"type": "object"}, lambda: 42)
    call = {"function": {"name": tool.name, "arguments": {}}}
    replies.extend(
        [
            {"message": {"role": "assistant", "content": "", "tool_calls": [call]}}
            if uses_tool
            else "No tool needed.",
            "The answer is 42.",
            '{"score":42}',
        ]
    )

    result = await run_tool_assisted_verification(
        client,
        system_prompt="Score the quiz",
        user_message="40+2",
        tools=[tool],
        response_schema=Score,
    )

    assert len(requests) == 3
    assert all("tools" in req and "format" not in req for req in requests[:2])
    assert "tools" not in requests[2]
    assert requests[2]["format"] == Score.model_json_schema()
    assert requests[2]["messages"] == requests[1]["messages"]
    assert result.completed_dynamic_calls == int(uses_tool)
    assert len(result.evidence) == int(uses_tool)
    assert Score.model_validate_json(result.response.first_text).score == 42


@pytest.mark.asyncio
async def test_ollama_tool_calls_without_ids_keep_a_stable_pairing_key(endpoint):
    client, _, _ = endpoint
    response = client._chat_response_from_ollama_payload(
        {
            "model": "llama3.1:8b",
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {"function": {"name": "probe", "arguments": {"path": "a.py"}}},
                    {"id": "call_9", "function": {"name": "note", "arguments": '{"text":"seen"}'}},
                ],
            },
            "done": True,
            "done_reason": "stop",
            "prompt_eval_count": 7,
            "eval_count": 3,
        }
    )
    assert [(call.call_id, call.fn_name, call.fn_arguments) for call in response.tool_calls] == [
        ("ollama_call_0", "probe", {"path": "a.py"}),
        ("call_9", "note", {"text": "seen"}),
    ]


@pytest.mark.asyncio
async def test_ollama_done_reason_reaches_the_completion_check(endpoint):
    client, _, _ = endpoint
    response = client._chat_response_from_ollama_payload(
        {
            "message": {"role": "assistant", "content": '{"score":42}'},
            "done": True,
            "done_reason": "length",
            "prompt_eval_count": 7,
            "eval_count": 3,
        }
    )
    with pytest.raises(native.StructuredReplyError, match="truncated"):
        native._check_completion(response, native.last_finish_reason())


@pytest.mark.asyncio
@pytest.mark.parametrize("timeout", [None, 10])
@pytest.mark.parametrize(
    ("metadata", "reason"),
    [({"done_reason": "length"}, "truncated"), ({"done": False}, "incomplete_response")],
)
async def test_role_timeout_preserves_ollama_finish_reason(endpoint, timeout, metadata, reason):
    client, requests, replies = endpoint
    client.timeout_seconds = timeout
    text = '{"score":42}'
    replies.extend([{"message": {"role": "assistant", "content": text}, **metadata}, text])

    with pytest.raises(native.StructuredReplyError, match=reason):
        await client.aask_text(system="Quiz", user="Score", response_schema=Score)

    # An incomplete answer must not poison the next successful call.
    answer = await client.aask_text(system="Quiz", user="Score", response_schema=Score)
    assert response_text(answer) == text
    assert native.last_finish_reason() == "stop"
    assert len(requests) == 2


@pytest.mark.asyncio
async def test_schema_error_does_not_echo_the_provider_body(unused_tcp_port):
    async def failing(request):
        return web.Response(status=500, text="Private example")

    app = web.Application()
    app.router.add_post("/api/chat", failing)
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
        with pytest.raises(RuntimeError, match="HTTP 500") as exc:
            await client.aask_text(system="Quiz", user="Score", response_schema=Score)
        assert "Private example" not in str(exc.value)
    finally:
        await runner.cleanup()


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
