"""Proof bar for findings on a live target.

A live finding is a plain dict in the agent's state. This module gives it two
things the source-hunting side already has in its own form:

- an evidence level, so a report can say how strongly the finding was proven;
- a replayable HTTP check, so the proof can be sent again and compared.

The level is never taken from what the model says. It only moves when a check
is actually sent and its expectation matches the response.

What a level does and does not mean: "observed" and "reproduced" say that code
saw a response meeting the stated expectation, and that a control request on
the same server did not. They do not say the finding's description is true.
The model still chooses the expectation, and a weak one can pass: a server
that echoes the request back will show any text that was put in the URL. That
is real proof for reflected XSS and no proof for a file read, so the outcome
records whether the expected text was already in the request, and reports
print the check next to the level for a reader to judge.

Nothing here sends a request itself. The caller passes a ``send`` function, so
the agent tools can route every request through the logging proxy and the tests
can point the same code at a local server.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal, cast
from urllib.parse import unquote, urlsplit

from .types import _coerce_severity

# The source-hunt ladder in ``types.py`` names its upper rungs after crashes,
# root causes and patches, none of which exist for a request sent to a running
# server. The live ladder shares its bottom rung, "suspicion", and adds the two
# rungs an HTTP check can earn.
LiveEvidenceLevel = Literal["suspicion", "observed", "reproduced"]

LIVE_EVIDENCE_LEVELS: tuple[LiveEvidenceLevel, ...] = ("suspicion", "observed", "reproduced")

_ALLOWED_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})

_DEFAULT_PORTS = {"http": 80, "https": 443}

# How much of a response body is kept with the finding as proof of what was seen.
_BODY_EXCERPT_CHARS = 300

# Request headers whose value is a credential. A check keeps them so it can be
# sent again; anything written for a reader shows the name and hides the value.
_CREDENTIAL_HEADERS = frozenset(
    {"authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token"}
)
REDACTED_HEADER_VALUE = "[redacted]"


class CheckError(ValueError):
    """A replayable check is malformed and cannot be run."""


def live_evidence_level(finding: dict[str, Any]) -> LiveEvidenceLevel:
    """Read a finding's evidence level, treating a missing or unknown one as suspicion.

    Findings from the port scanner, the banner-based vulnerability scan and the
    free-text ``record_finding`` tool carry no level. Nothing replayable backs
    them, so they sit on the lowest rung.
    """
    level = finding.get("evidence_level")
    if isinstance(level, str) and level in LIVE_EVIDENCE_LEVELS:
        return cast(LiveEvidenceLevel, level)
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


def _origin_of(url: str) -> tuple[str, str, int]:
    """Return the scheme, host and port a URL points at.

    Raises ValueError if it is not an http or https URL with a host, or if
    its port is not a number.
    """
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme not in _DEFAULT_PORTS or not host:
        raise ValueError("not an http or https url with a host")
    return scheme, host, parts.port or _DEFAULT_PORTS[scheme]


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
            _origin_of(url.strip())
        except ValueError as error:
            raise CheckError(
                f"{what} needs an http or https url with a host, got {url!r}"
            ) from error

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

    def origin(self) -> tuple[str, str, int]:
        """The scheme, host and port this request goes to."""
        return _origin_of(self.url)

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
    server that answers every request the same way from passing the check,
    so every check has one.
    """

    request: HttpRequestSpec
    control: HttpRequestSpec
    expect_status: int | None = None
    expect_substring: str = ""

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
        if not isinstance(expect_substring, str):
            raise CheckError("expect_substring must be text")
        if expect_status is None and not expect_substring:
            raise CheckError("the check needs an expectation: expect_status or expect_substring")

        # Without a control, a page that every path returns would satisfy any
        # status code and any text that happens to be on it.
        if data.get("control") is None:
            raise CheckError("the check needs a control request that must not show the issue")
        control = HttpRequestSpec.from_dict(data["control"], what="control request")
        if control == request:
            raise CheckError("the control request is the same as the request it controls for")
        # The control only tells the two responses apart if the same server
        # answers both, and the same way of asking: a HEAD control has no body
        # and would never show the expected text.
        if control.origin() != request.origin():
            raise CheckError(
                "the control request must go to the same scheme, host and port as the request"
            )
        if control.method != request.method:
            raise CheckError("the control request must use the same method as the request")

        return cls(
            request=request,
            control=control,
            expect_status=expect_status,
            expect_substring=expect_substring,
        )

    def expectation_text_in_request(self) -> bool:
        """True if the expected text is already in the request that is sent.

        Then a server that only echoes its input would pass. The URL is also
        compared with its percent-encoding undone, since a payload is often
        sent encoded and expected back decoded.
        """
        text = self.expect_substring
        if not text:
            return False
        sent = [self.request.url, unquote(self.request.url), self.request.body]
        for name, value in self.request.headers.items():
            sent.extend([name, value])
        return any(text in part for part in sent)

    def to_dict(self) -> dict[str, Any]:
        return {
            "request": self.request.to_dict(),
            "control": self.control.to_dict(),
            "expect_status": self.expect_status,
            "expect_substring": self.expect_substring,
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
    return True, "the response met the expectation"


def is_rate_limit_or_server_error(status_code: int) -> bool:
    """True for a status that says the server did not get to judge the request.

    A 429 or a 5xx is about the server's load or health. Tools that compare
    responses must not read it as the target refusing or accepting something.
    """
    return status_code == 429 or 500 <= status_code <= 599


def describe_response(response: ObservedResponse) -> dict[str, Any]:
    """The part of a response that is kept as a record of what was seen."""
    return {
        "status_code": response.status_code,
        "body_excerpt": response.body[:_BODY_EXCERPT_CHARS],
        "proxy_request_id": response.request_id,
        "error": response.error,
    }


def _observation(response: ObservedResponse, matched: bool) -> dict[str, Any]:
    """What a check's request showed, and whether it met the expectation."""
    return {**describe_response(response), "matched": matched}


def run_check(check: HttpCheck, send: Sender) -> CheckResult:
    """Send the check once and decide whether it passed.

    It passes when the request meets the expectation and the control request
    does not. The control is only sent if the request matched.
    """
    response = send(check.request)
    matched, reason = response_matches(check, response)
    seen = _observation(response, matched)
    if not matched:
        return CheckResult(passed=False, reason=reason, request=seen)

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
        "expectation_text_in_request": check.expectation_text_in_request(),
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


def _without_credential_values(request: Any) -> Any:
    """A stored request with the values of its credential headers hidden."""
    if not isinstance(request, dict) or not isinstance(request.get("headers"), dict):
        return request
    headers = {
        name: REDACTED_HEADER_VALUE if str(name).lower() in _CREDENTIAL_HEADERS else value
        for name, value in request["headers"].items()
    }
    return {**request, "headers": headers}


def finding_without_credentials(finding: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of the finding that is safe to print or hand to a client.

    A check's headers can hold a session cookie or a bearer token. Reports,
    the console and the web API get this copy, with the header names kept and
    the values hidden. The finding in the tools' store is not touched, so a
    replay still sends the real headers.
    """
    check = finding.get("check")
    if not isinstance(check, dict):
        return finding
    safe_check = {
        **check,
        "request": _without_credential_values(check.get("request")),
        "control": _without_credential_values(check.get("control")),
    }
    return {**finding, "check": safe_check}


def evidence_label(finding: dict[str, Any]) -> str:
    """Say how strongly a finding was proven, and how its last check went.

    A finding with no level, such as a banner match, reads as "suspicion". The
    last check is shown because a level is never lowered: a finding reproduced
    once still says so after a later replay fails, and the reader should see both.
    """
    level = live_evidence_level(finding)
    last_check = finding.get("last_check")
    if not isinstance(last_check, dict):
        return level
    outcome = "passed" if last_check.get("passed") is True else "failed"
    return f"{level} (last check {outcome})"


def check_summary(finding: dict[str, Any]) -> str:
    """Describe a finding's check in one line, or return "" if it has none.

    A report prints this next to the level so the reader can judge whether the
    expectation really shows what the description claims.
    """
    try:
        check = HttpCheck.from_dict(finding.get("check"))
    except CheckError:
        return ""

    expectations = []
    if check.expect_status is not None:
        expectations.append(f"status {check.expect_status}")
    if check.expect_substring:
        expectations.append(f"text {check.expect_substring!r}")
    summary = f"{check.request.method} {check.request.url} expecting " + " and ".join(expectations)
    summary += f"; control {check.control.url}"
    if check.expectation_text_in_request():
        summary += "; the expected text is also in the request, so the response may only echo it"
    return summary
