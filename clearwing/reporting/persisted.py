"""Credential redaction for history kept between sessions.

Reports quote source code, so ``safety.redact_text`` must leave ordinary lines
such as ``token = next_token(parser);`` alone. Saved history has no such need,
and a later session can read it back, so these rules hide more.
"""

from __future__ import annotations

import ast
import dataclasses
import json
import re
from typing import Any

from .safety import redact_text

_MARKER = "[REDACTED-SECRET]"

_NAME_PATTERN = (
    r"[\w-]*(?:password|passwd|passphrase|pwd|secret|token|credential|jwt|cookie|authorization|"
    r"api[_-]?key|access[_-]?key|private[_-]?key|session[_-]?id)"
)
_SECRET_KEY = re.compile(_NAME_PATTERN, re.IGNORECASE)
# Plural keys hold lists or maps of secrets. Counts such as total_tokens also
# match, which is why numbers are kept.
_SECRET_GROUP = re.compile(_NAME_PATTERN + r"s|[\w-]*auth(?:orization)?[_-]?headers", re.IGNORECASE)
_VALUE_KEYS = frozenset({"value", "values"})
_LABEL_KEYS = ("name", "header", "key")
_COOKIE_FIELDS = frozenset({"domain", "expires", "httponly", "path", "samesite", "secure"})

_AUTH_SCHEME = re.compile(
    r"(?i)(authorization\\*['\"`]?\s*[:=]\s*\\*['\"`]?(?:Bearer|Basic)\s+)"
    r"(?!\[REDACTED)[^\s'\"`,;\\]+"
)
# A header value runs to the end of its line and can hold several secrets.
_HEADER_LINE = re.compile(
    r"(?i)(?<![\w-])((?:set-)?cookie|(?:proxy-)?authorization)(\s*:)"
    r"(?!\s*(?:(?:Bearer|Basic)\s|\[REDACTED))[^\r\n]+"
)
_ASSIGNMENT = re.compile(
    rf"(?i)(?<![\w-])(?P<key>{_NAME_PATTERN})"
    r"(?P<separator>\\*['\"`]?\s*(?:=>|[:=](?!=))\s*(?:\\+['\"`])?)"
    r"(?!['\"`]?(?:(?:Bearer|Basic)\s+)?\[REDACTED)"
    r"(?P<value>\"(?:[^\"\\]|\\.)*\"?|'(?:[^'\\]|\\.)*'?|(?:(?!&[\w-]+=)[^\s'\"`,;])+)"
)


def redact_persisted_text(text: str) -> str:
    """Hide credentials in one saved string, which may be serialized JSON."""
    parsed = _parse(text)
    if parsed is not None:
        try:
            return json.dumps(redact_persisted_tree(parsed), default=str, ensure_ascii=False)
        except (RecursionError, TypeError):
            pass  # Nested too deeply, or a Python dict with keys JSON lacks.
    return _redact_unstructured(text)


def redact_persisted_tree(value: Any) -> Any:
    """Return a copy of *value* with its credentials hidden."""
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        value = dataclasses.asdict(value)
    if isinstance(value, dict):
        return _redact_mapping(value)
    if isinstance(value, (list, tuple)):
        return [redact_persisted_tree(item) for item in value]
    if isinstance(value, str):
        return redact_persisted_text(value)
    return value


def _redact_mapping(value: dict[Any, Any]) -> dict[Any, Any]:
    hide_value = _is_credential_record(value)
    redacted: dict[Any, Any] = {}
    for key, item in value.items():
        name = str(key)
        if _SECRET_KEY.fullmatch(name) or (hide_value and name.lower() in _VALUE_KEYS):
            redacted[key] = _hide(item)
        elif _SECRET_GROUP.fullmatch(name):
            redacted[key] = _redact_group(item)
        else:
            redacted[key] = redact_persisted_tree(item)
    return redacted


def _is_credential_record(value: dict[Any, Any]) -> bool:
    """Recognise a browser cookie or a ``{"name": ..., "value": ...}`` header."""
    fields = {str(key).lower() for key in value}
    if "name" in fields and fields & _COOKIE_FIELDS:
        return True
    return any(_SECRET_KEY.fullmatch(str(value.get(label, ""))) for label in _LABEL_KEYS)


def _redact_group(value: Any) -> Any:
    """Redact the contents of a key such as ``cookies`` or ``bearer_tokens``."""
    if isinstance(value, (list, tuple)):
        return [_redact_group(item) for item in value]
    if not isinstance(value, dict):
        return _hide(value) if isinstance(value, str) else value
    if any(str(key).lower() in _VALUE_KEYS or _SECRET_KEY.fullmatch(str(key)) for key in value):
        # A record says which field is secret, so its URL and name can stay.
        return {
            key: _hide(item) if str(key).lower() in _VALUE_KEYS else item
            for key, item in _redact_mapping(value).items()
        }
    return {key: _redact_group(item) for key, item in value.items()}


def _hide(value: Any) -> Any:
    return value if value is None or isinstance(value, bool) else _MARKER


def _redact_unstructured(text: str) -> str:
    text = _AUTH_SCHEME.sub(r"\1[REDACTED-AUTHORIZATION]", text)
    text = _HEADER_LINE.sub(rf"\1\2 {_MARKER}", text)
    text = redact_text(text)

    def hide_assignment(match: re.Match[str]) -> str:
        quote = match["value"][0] if match["value"][0] in "\"'" else ""
        return f"{match['key']}{match['separator']}{quote}{_MARKER}{quote}"

    return _ASSIGNMENT.sub(hide_assignment, text)


def _parse(text: str) -> dict[Any, Any] | list[Any] | None:
    if not text.lstrip().startswith(("{", "[")):
        return None
    for parser in (json.loads, ast.literal_eval, _parse_cut_json):
        try:
            parsed = parser(text)
        except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
            continue
        if isinstance(parsed, (dict, list)):
            return parsed
    return None


def _parse_cut_json(text: str) -> Any:
    """Parse JSON that an older version cut off at its size limit.

    Closes whatever was left open. If the cut fell inside a key or a number,
    drops that last item instead.
    """
    closers: list[str] = []
    in_string = escaped = False
    last_comma: tuple[int, list[str]] | None = None
    for index, char in enumerate(text):
        if escaped:
            escaped = False
        elif in_string:
            escaped = char == "\\"
            in_string = char != '"'
        elif char == '"':
            in_string = True
        elif char in "{[":
            closers.append("}" if char == "{" else "]")
        elif char in "}]" and closers:
            closers.pop()
        elif char == ",":
            last_comma = (index, closers.copy())
    if not closers:
        raise ValueError("the text was not cut off inside JSON")
    closed = text[:-1] if escaped else text
    closed += ('"' if in_string else "") + "".join(reversed(closers))
    try:
        return json.loads(closed)
    except ValueError:
        if last_comma is None:
            raise
        index, closers = last_comma
        return json.loads(text[:index] + "".join(reversed(closers)))
