"""Proof bar for findings on a live target.

A live finding is a plain dict in the agent's state. This module gives it two
things the source-hunting side already has in its own form:

- an evidence level, so a report can say how strongly the finding was proven;
- a replayable HTTP check, so the proof can be sent again and compared.

The level is never taken from what the model says. It only moves when a check
is actually sent and its expectation matches the response.

Nothing here sends a request itself. The caller passes a ``send`` function, so
the agent tools can route every request through the logging proxy and the tests
can point the same code at a local server.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal
from urllib.parse import urlsplit

from .types import _coerce_severity

# The source-hunt ladder in ``types.py`` names its upper rungs after crashes,
# root causes and patches, none of which exist for a request sent to a running
# server. The live ladder shares its bottom rung, "suspicion", and adds the two
# rungs an HTTP check can earn.
LiveEvidenceLevel = Literal["suspicion", "observed", "reproduced"]

LIVE_EVIDENCE_LEVELS: tuple[LiveEvidenceLevel, ...] = ("suspicion", "observed", "reproduced")

_ALLOWED_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})

# How much of a response body is kept with the finding as proof of what was seen.
_BODY_EXCERPT_CHARS = 300


class CheckError(ValueError):
    """A replayable check is malformed and cannot be run."""


def live_evidence_level(finding: dict[str, Any]) -> LiveEvidenceLevel:
    """Read a finding's evidence level, treating a missing or unknown one as suspicion.

    Findings from the port scanner, the banner-based vulnerability scan and the
    free-text ``record_finding`` tool carry no level. Nothing replayable backs
    them, so they sit on the lowest rung.
    """
    level = finding.get("evidence_level")
    for known in LIVE_EVIDENCE_LEVELS:
        if level == known:
            return known
    return "suspicion"


def with_evidence_level(finding: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of the finding with its evidence level written out."""
    return {**finding, "evidence_level": live_evidence_level(finding)}


def level_after_check(current: LiveEvidenceLevel, passed: bool) -> LiveEvidenceLevel:
    """Climb one rung for a passing check; a failing check changes nothing.

    One pass means a tool saw the response once ("observed"). Only a second
    pass, on a later send of the same check, makes it "reproduced".
    """
    if not passed:
        return current
    if current == "suspicion":
        return "observed"
    return "reproduced"


@dataclass(frozen=True)
class HttpRequestSpec:
    """One HTTP request, described fully enough to send it again."""

    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""

    @classmethod
    def from_dict(cls, data: Any, *, what: str) -> HttpRequestSpec:
        """Validate a stored or model-supplied request. ``what`` names it in errors."""
        if not isinstance(data, dict):
            raise CheckError(f"{what} must be an object with a method and a url")

        method = data.get("method")
        if not isinstance(method, str) or method.strip().upper() not in _ALLOWED_METHODS:
            raise CheckError(f"{what} has an unsupported method: {method!r}")

        url = data.get("url")
        if not isinstance(url, str):
            raise CheckError(f"{what} needs a url")
        try:
            parts = urlsplit(url.strip())
            host = parts.hostname
        except ValueError as error:
            raise CheckError(f"{what} has a malformed url: {url!r}") from error
        if parts.scheme not in ("http", "https") or not host:
            raise CheckError(f"{what} needs an http or https url with a host, got {url!r}")

        headers = data.get("headers") or {}
        if not isinstance(headers, dict):
            raise CheckError(f"{what} headers must be an object of name to value")
        for name, value in headers.items():
            if not isinstance(name, str) or not isinstance(value, str):
                raise CheckError(f"{what} headers must map text names to text values")

        body = data.get("body") or ""
        if not isinstance(body, str):
            raise CheckError(f"{what} body must be text")

        return cls(method=method.strip().upper(), url=url.strip(), headers=dict(headers), body=body)

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "url": self.url,
            "headers": dict(self.headers),
            "body": self.body,
        }


@dataclass(frozen=True)
class HttpCheck:
    """A request plus what its response must show for the finding to hold.

    ``control`` is a second request that must NOT meet the same expectation,
    for example the same endpoint without the payload. It is what stops a
    server that answers every request the same way from passing the check.
    """

    request: HttpRequestSpec
    expect_status: int | None = None
    expect_substring: str = ""
    expect_regex: str = ""
    control: HttpRequestSpec | None = None

    @classmethod
    def from_dict(cls, data: Any) -> HttpCheck:
        if not isinstance(data, dict):
            raise CheckError("the finding has no replayable check")

        request = HttpRequestSpec.from_dict(data.get("request"), what="request")

        expect_status = data.get("expect_status")
        if expect_status is not None:
            # bool is a subclass of int, and True would otherwise pass as status 1.
            if isinstance(expect_status, bool) or not isinstance(expect_status, int):
                raise CheckError("expect_status must be a whole number")
            if not 100 <= expect_status <= 599:
                raise CheckError(f"expect_status is not an HTTP status code: {expect_status}")

        expect_substring = data.get("expect_substring") or ""
        expect_regex = data.get("expect_regex") or ""
        if not isinstance(expect_substring, str) or not isinstance(expect_regex, str):
            raise CheckError("expect_substring and expect_regex must be text")
        if expect_regex:
            try:
                re.compile(expect_regex)
            except re.error as error:
                raise CheckError(f"expect_regex does not compile: {error}") from error

        has_body_expectation = bool(expect_substring or expect_regex)
        if expect_status is None and not has_body_expectation:
            raise CheckError(
                "the check needs an expectation: expect_status, expect_substring or expect_regex"
            )

        control = None
        if data.get("control") is not None:
            control = HttpRequestSpec.from_dict(data["control"], what="control request")
            if control == request:
                raise CheckError("the control request is the same as the request it controls for")

        # A status code alone proves nothing on a server that gives every path
        # that status, so a status-only check must bring a control.
        if not has_body_expectation and control is None:
            raise CheckError("a check that only expects a status code needs a control request")

        return cls(
            request=request,
            expect_status=expect_status,
            expect_substring=expect_substring,
            expect_regex=expect_regex,
            control=control,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "request": self.request.to_dict(),
            "expect_status": self.expect_status,
            "expect_substring": self.expect_substring,
            "expect_regex": self.expect_regex,
            "control": self.control.to_dict() if self.control else None,
        }


@dataclass(frozen=True)
class ObservedResponse:
    """What came back for one request. ``error`` is set when nothing came back."""

    status_code: int
    body: str
    request_id: int | None = None
    error: str = ""


# Sends one request and reports what came back. It must not raise for a
# transport failure; it reports that in ``ObservedResponse.error``.
Sender = Callable[[HttpRequestSpec], ObservedResponse]


@dataclass(frozen=True)
class CheckResult:
    """The outcome of sending a check once, with what was seen."""

    passed: bool
    reason: str
    request: dict[str, Any]
    control: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "reason": self.reason,
            "request": self.request,
            "control": self.control,
        }


def response_matches(check: HttpCheck, response: ObservedResponse) -> tuple[bool, str]:
    """Say whether a response meets every expectation of the check, and why not."""
    if response.error:
        return False, f"the request failed: {response.error}"
    if check.expect_status is not None and response.status_code != check.expect_status:
        return False, f"status was {response.status_code}, expected {check.expect_status}"
    if check.expect_substring and check.expect_substring not in response.body:
        return False, "the expected text is not in the response body"
    if check.expect_regex and not re.search(check.expect_regex, response.body):
        return False, "the expected pattern is not in the response body"
    return True, "the response met the expectation"


def _observation(response: ObservedResponse, matched: bool) -> dict[str, Any]:
    """The part of a response that is kept with the finding."""
    return {
        "status_code": response.status_code,
        "matched": matched,
        "body_excerpt": response.body[:_BODY_EXCERPT_CHARS],
        "proxy_request_id": response.request_id,
        "error": response.error,
    }


def run_check(check: HttpCheck, send: Sender) -> CheckResult:
    """Send the check once and decide whether it passed.

    It passes when the request meets the expectation and, if there is a control
    request, the control does not.
    """
    response = send(check.request)
    matched, reason = response_matches(check, response)
    seen = _observation(response, matched)
    if not matched:
        return CheckResult(passed=False, reason=reason, request=seen)
    if check.control is None:
        return CheckResult(passed=True, reason=reason, request=seen)

    control_response = send(check.control)
    control_matched, _ = response_matches(check, control_response)
    control_seen = _observation(control_response, control_matched)
    # A control that got no answer did not show a different answer, so it
    # cannot count in the finding's favour.
    if control_response.error:
        return CheckResult(
            passed=False,
            reason=f"the control request failed: {control_response.error}",
            request=seen,
            control=control_seen,
        )
    if control_matched:
        return CheckResult(
            passed=False,
            reason=(
                "the control request met the expectation too, "
                "so the expectation does not single out the vulnerable response"
            ),
            request=seen,
            control=control_seen,
        )
    return CheckResult(
        passed=True,
        reason="the request met the expectation and the control request did not",
        request=seen,
        control=control_seen,
    )


def replay_finding_check(finding: dict[str, Any], send: Sender) -> dict[str, Any]:
    """Send a finding's stored check again and return the updated finding.

    The input is not changed. The copy carries the outcome under "last_check"
    and an evidence level one rung higher if the check passed. Raises
    CheckError when the finding has no check or the check is malformed.
    """
    check = HttpCheck.from_dict(finding.get("check"))
    result = run_check(check, send)

    updated = dict(finding)
    updated["evidence_level"] = level_after_check(live_evidence_level(finding), result.passed)
    updated["last_check"] = {
        **result.to_dict(),
        "checked_at": datetime.now(tz=timezone.utc).isoformat(),
    }
    return updated


def new_http_finding(
    *,
    finding_id: str,
    description: str,
    severity: str,
    cve: str,
    check: HttpCheck,
    send: Sender,
) -> dict[str, Any]:
    """Build a live finding around a check and send the check for the first time.

    The finding starts at "suspicion". The first send decides whether it is
    recorded as "observed" or stays where it is with the failed attempt attached.
    """
    unproven = {
        "id": finding_id,
        "description": description.strip(),
        "severity": _coerce_severity(severity),
        "cve": cve.strip(),
        "url": check.request.url,
        "source": "http_check",
        "evidence_level": "suspicion",
        "check": check.to_dict(),
    }
    return replay_finding_check(unproven, send)
