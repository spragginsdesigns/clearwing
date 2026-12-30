"""The agent recovers when a provider rejects the model's own tool call.

Groq checks a tool call before passing it on and answers HTTP 400 with the code
``tool_use_failed`` when the model named a tool it was not given or wrote
arguments that are not JSON. That used to end the run.
"""

from __future__ import annotations

import asyncio

import pytest
from genai_pyo3 import ChatResponse

from clearwing.agent.runtime import _MAX_REJECTED_TOOL_CALLS, NativeAgentGraph
from clearwing.llm.chat import HumanMessage

GROQ_UNKNOWN_TOOL = RuntimeError(
    "Web call failed for model 'openai/gpt-oss-120b (adapter: OpenAI)'.\n"
    "Cause: Request failed with status code '400 Bad Request'. Response body:\n"
    '{"error":{"message":"Tool call validation failed: tool call validation failed: '
    "attempted to call tool 'start_callback_listener' which was not in request.tools\","
    '"type":"invalid_request_error","code":"tool_use_failed"}}'
)
GROQ_BAD_JSON = RuntimeError(
    "Cause: Request failed with status code '400 Bad Request'. Response body:\n"
    '{"error":{"message":"Failed to parse tool call arguments as JSON",'
    '"type":"invalid_request_error","code":"tool_use_failed"}}'
)


class _Model:
    """Raises the queued errors in order, then replies."""

    provider_name = "openai"
    model_name = "m"

    def __init__(self, errors: list[Exception]):
        self.errors = list(errors)
        self.requests: list[list] = []

    async def achat_stream(self, *, messages, on_text_delta=None, **request):
        self.requests.append(list(messages))
        if self.errors:
            raise self.errors.pop(0)
        return ChatResponse(content=[{"text": "done"}])


def _graph(model: _Model, events: list[dict]) -> NativeAgentGraph:
    graph = NativeAgentGraph(
        llm=model,
        native_tools=[],
        tools=[],
        system_prompt_fn=lambda state: "sys",
        model_name="m",
        session_id=None,
        state_updater_fn=lambda *args, **kwargs: {},
        knowledge_graph_populator_fn=None,
        input_guardrail_tool_names=frozenset(),
        output_guardrail_tool_names=frozenset(),
        enable_cost_tracker=False,
        enable_episodic_memory=False,
        enable_audit=False,
        enable_knowledge_graph=False,
        enable_input_guardrail=False,
        enable_output_guardrail=False,
        enable_event_bus=False,
        enable_context_summarizer=False,
    )
    graph.on_trace = events.append
    return graph


def _step(model: _Model) -> tuple[dict, list[dict]]:
    events: list[dict] = []
    graph = _graph(model, events)
    state = graph._get_or_create_state("t")
    state["messages"].append(HumanMessage(content="scan the lab target"))
    asyncio.run(graph._aassistant_step(state))
    return state, events


@pytest.mark.parametrize("error", [GROQ_UNKNOWN_TOOL, GROQ_BAD_JSON])
def test_a_rejected_tool_call_is_explained_to_the_model_and_asked_again(error):
    model = _Model([error])

    state, events = _step(model)

    assert len(model.requests) == 2
    told = [m.content for m in state["messages"] if isinstance(m, HumanMessage)][-1]
    assert "Call only the tools you were given" in told
    assert "tool_use_failed" in told
    # The second request carried that explanation to the model.
    assert len(model.requests[1]) == len(model.requests[0]) + 1
    errors = [event for event in events if event["type"] == "llm_error"]
    assert [event["recovered"] for event in errors] == [True]
    assert [event["type"] for event in events].count("assistant") == 1


def test_a_model_that_keeps_sending_bad_tool_calls_still_fails():
    model = _Model([GROQ_BAD_JSON] * (_MAX_REJECTED_TOOL_CALLS + 1))

    events: list[dict] = []
    graph = _graph(model, events)
    state = graph._get_or_create_state("t")
    state["messages"].append(HumanMessage(content="scan the lab target"))
    with pytest.raises(RuntimeError, match="tool_use_failed"):
        asyncio.run(graph._aassistant_step(state))

    assert len(model.requests) == _MAX_REJECTED_TOOL_CALLS + 1
    recovered = [event["recovered"] for event in events if event["type"] == "llm_error"]
    assert recovered == [True] * _MAX_REJECTED_TOOL_CALLS + [False]


def test_any_other_provider_error_is_not_retried():
    model = _Model([RuntimeError("Request failed with status code '401 Unauthorized'")])

    events: list[dict] = []
    graph = _graph(model, events)
    state = graph._get_or_create_state("t")
    state["messages"].append(HumanMessage(content="scan the lab target"))
    with pytest.raises(RuntimeError, match="401"):
        asyncio.run(graph._aassistant_step(state))

    assert len(model.requests) == 1
    assert [event["recovered"] for event in events if event["type"] == "llm_error"] == [False]
