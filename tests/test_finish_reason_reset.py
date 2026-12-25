"""last_finish_reason() must describe the latest completion, not an earlier one."""

from __future__ import annotations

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
