"""Context window summarizer for long-running penetration testing sessions."""

from __future__ import annotations

import dataclasses
import logging
import re
from typing import Any

from clearwing.llm import ChatMessage, extract_text_content

logger = logging.getLogger(__name__)

_FLAG_PATTERNS = re.compile(
    r"(flag\{[^}]*\}|FLAG\{[^}]*\}|HTB\{[^}]*\}|CTF\{[^}]*\})", re.IGNORECASE
)

_SUMMARIZE_PROMPT = (
    "Summarize these penetration testing findings concisely, preserving: "
    "discovered ports, services, vulnerabilities, exploit results, and any flags found."
)

# An old tool output longer than the threshold is cut down to its head.
_FOLD_THRESHOLD_CHARS = 2048
_FOLD_HEAD_CHARS = 500


def _field(msg: Any, name: str) -> Any:
    """Read *name* from a message that may be a dict or an object."""
    if isinstance(msg, dict):
        return msg.get(name)
    return getattr(msg, name, None)


def _text(msg: Any) -> str:
    return extract_text_content(_field(msg, "content"))


def _role(msg: Any) -> str:
    # The runtime's AIMessage has ``type="ai"`` and no ``role``.
    return str(_field(msg, "role") or _field(msg, "type") or "msg")


def _is_tool_result(msg: Any) -> bool:
    # The runtime's ToolMessage calls the id ``tool_call_id``; genai's
    # ChatMessage calls it ``tool_response_call_id``.
    call_id = _field(msg, "tool_call_id") or _field(msg, "tool_response_call_id")
    return bool(call_id) or _role(msg) == "tool"


def _fold(msg: Any, text: str) -> Any:
    """Copy tool result *msg* with its output cut down to the head of *text*.

    The copy keeps the call id, so the tool call it answers is still answered.
    """
    hidden = len(text) - _FOLD_HEAD_CHARS
    folded = (
        f"{text[:_FOLD_HEAD_CHARS]}\n[... {hidden} more chars folded into the session summary ...]"
    )
    if isinstance(msg, dict):
        return {**msg, "content": folded}
    if isinstance(msg, ChatMessage):
        return ChatMessage.from_python(
            {
                "role": msg.role,
                "content": folded,
                "tool_response_call_id": msg.tool_response_call_id,
            }
        )
    return dataclasses.replace(msg, content=folded)


class ContextSummarizer:
    """Compresses message history, keeping tool calls and flags verbatim.

    With *fold_tool_outputs*, old tool outputs over 2 KB are shortened and their
    full text goes into the summary instead. It is off by default because the
    sourcehunt hunter relies on tool results (source it has read) staying intact.
    """

    def __init__(self, *, fold_tool_outputs: bool = False) -> None:
        self.fold_tool_outputs = fold_tool_outputs

    @staticmethod
    def _estimate_tokens(messages: list) -> int:
        total_chars = 0
        for msg in messages:
            content = getattr(msg, "content", None) or str(msg)
            total_chars += len(content)
            for tc in getattr(msg, "tool_calls", None) or []:
                total_chars += len(getattr(tc, "fn_arguments_json", None) or "")
        return total_chars // 4

    def should_summarize(self, messages: list, max_tokens: int = 150_000) -> bool:
        return self._estimate_tokens(messages) > int(max_tokens * 0.8)

    async def summarize(self, messages: list, llm: Any) -> list:
        """Compress the oldest 70% of *messages* into one summary message.

        Tool calls, tool results and flag-bearing messages stay in the history,
        in their original order, so every tool call keeps the result that
        answers it. Everything else in the old part is replaced by the summary.

        Returns [summary, ...kept, ...recent_messages], or *messages* unchanged
        when the old part holds nothing to summarize.
        """
        if not messages:
            return messages

        total = len(messages)
        split_idx = int(total * 0.7)
        recent_messages = messages[split_idx:]

        kept: list = []
        to_summarize: list = []

        for msg in messages[:split_idx]:
            text = _text(msg)
            has_flag = bool(_FLAG_PATTERNS.search(text))
            if _is_tool_result(msg):
                if self.fold_tool_outputs and len(text) > _FOLD_THRESHOLD_CHARS and not has_flag:
                    kept.append(_fold(msg, text))
                    to_summarize.append(msg)
                else:
                    kept.append(msg)
            elif has_flag or _field(msg, "tool_calls"):
                kept.append(msg)
            else:
                to_summarize.append(msg)

        text_block = "\n\n".join(f"[{_role(m)}]: {_text(m)}" for m in to_summarize if _text(m))
        if not text_block:
            return messages

        from clearwing.llm.native import response_text

        summary_response = await llm.aask_text(
            system=_SUMMARIZE_PROMPT,
            user=text_block,
        )
        summary_text = response_text(summary_response)

        # A user turn, not a system one. A system-role message is merged into
        # the system prompt (by the agent runtime, and by the Anthropic adapter),
        # which would change the prefix the provider's prompt cache matches on.
        summary = ChatMessage("user", f"[Session Summary]\n{summary_text}")
        result: list = [summary, *kept, *recent_messages]

        logger.info(
            "context summarizer: %d msgs → %d (kept=%d, recent=%d)",
            total,
            len(result),
            len(kept),
            len(recent_messages),
        )
        return result
