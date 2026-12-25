"""last_finish_reason() must describe the latest completion, not an earlier one."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from genai_pyo3 import ChatMessage, ChatResponse, Usage

from clearwing.llm import native
from clearwing.llm.native import AsyncLLMClient, last_finish_reason


@pytest.mark.asyncio
async def test_native_completion_clears_the_previous_finish_reason(monkeypatch):
    async def dispatch(self, client, request, options):
        return ChatResponse(content=[{"text": "ok"}], usage=Usage())

    monkeypatch.setattr(AsyncLLMClient, "_build_client", lambda self, _cls: None)
    monkeypatch.setattr(AsyncLLMClient, "_achat_provider_dispatch", dispatch)
    client = AsyncLLMClient(model_name="m", provider_name="openai", api_key="k")
    native._LAST_FINISH_REASON.set("length")

    await client.achat(messages=[ChatMessage("user", "hello")])

    assert last_finish_reason() is None


@pytest.mark.asyncio
async def test_streamed_completion_clears_the_previous_finish_reason(monkeypatch):
    class StreamingClient:
        async def astream_chat(self, model, request, options):
            async def events():
                yield SimpleNamespace(kind="end", content=None, end=object())

            return events()

    reply = ChatResponse(content=[{"text": "ok"}], usage=Usage())
    monkeypatch.setattr(AsyncLLMClient, "_build_client", lambda self, _cls: StreamingClient())
    monkeypatch.setattr(AsyncLLMClient, "_chat_response_from_stream_end", lambda self, end: reply)
    client = AsyncLLMClient(model_name="m", provider_name="openai", api_key="k")
    native._LAST_FINISH_REASON.set("length")

    await client.achat_stream(
        messages=[ChatMessage("user", "hello")], on_text_delta=lambda text: None
    )

    assert last_finish_reason() is None
