"""Agent tools that record a live finding with a replayable HTTP check and replay it."""

from __future__ import annotations

import threading
import uuid
from typing import Any

from clearwing.agent.tooling import tool
from clearwing.agent.tools.recon.proxy_tools import proxy_request
from clearwing.findings.live_checks import (
    CheckError,
    HttpCheck,
    HttpRequestSpec,
    ObservedResponse,
    new_http_finding,
    replay_finding_check,
)

# Tools cannot read agent state, so a finding recorded by one tool call is kept
# here for a later replay call to find. The proxy history is shared the same way.
_recorded_findings: dict[str, dict[str, Any]] = {}
_recorded_findings_lock = threading.Lock()


def _send_through_proxy(request: HttpRequestSpec) -> ObservedResponse:
    """Send a check's request with proxy_request so it lands in the proxy history.

    Redirects are not followed: a check must see the response of the URL it
    names, not of wherever a login redirect leads.
    """
    result = proxy_request.func(
        method=request.method,
        url=request.url,
        headers=dict(request.headers),
        body=request.body,
        follow_redirects=False,
    )
    return ObservedResponse(
        status_code=result["status_code"],
        body=result["response_body"],
        request_id=result["request_id"],
        error=result.get("error", ""),
    )


@tool
def record_http_finding(
    description: str,
    method: str,
    url: str,
    severity: str = "info",
    cve: str = "",
    headers: dict | None = None,
    body: str = "",
    expect_status: int | None = None,
    expect_substring: str = "",
    expect_regex: str = "",
    control_url: str = "",
    control_method: str = "",
    control_headers: dict | None = None,
    control_body: str = "",
) -> dict:
    """Record a finding on an HTTP target together with the request that proves it.

    Prefer this to ``record_finding`` whenever one HTTP request shows the issue.
    The request is sent now, through the proxy. If its response meets the
    expectation the finding is recorded at evidence level "observed"; if not it
    is recorded at "suspicion" with what was seen. Call ``replay_finding`` later
    to send it again; a second pass raises the level to "reproduced".

    Give a control request whenever you can: the same endpoint without the
    payload, or a path that must not show the issue. The check fails if the
    control meets the expectation too, which catches servers that answer every
    request the same way. A check that only expects a status code must have one.

    Args:
        description: What the finding is (required).
        method: HTTP method of the proving request (GET, POST, ...).
        url: Full http(s) URL of the proving request.
        severity: One of info, low, medium, high, critical (default: info).
        cve: Related CVE id, if known.
        headers: Request headers.
        body: Request body.
        expect_status: Status code the response must have.
        expect_substring: Text that must appear in the response body.
        expect_regex: Regular expression that must match the response body.
        control_url: URL of the control request. Empty means no control.
        control_method: Method of the control request (default: same as method).
        control_headers: Headers of the control request.
        control_body: Body of the control request.

    Returns:
        The recorded finding, with keys id, evidence_level, check and last_check,
        or a dict with "error" if the check is malformed.
    """
    control = None
    if control_url:
        control = {
            "method": control_method or method,
            "url": control_url,
            "headers": control_headers or {},
            "body": control_body,
        }
    try:
        check = HttpCheck.from_dict(
            {
                "request": {"method": method, "url": url, "headers": headers or {}, "body": body},
                "expect_status": expect_status,
                "expect_substring": expect_substring,
                "expect_regex": expect_regex,
                "control": control,
            }
        )
    except CheckError as error:
        return {"error": f"finding not recorded: {error}"}

    finding = new_http_finding(
        finding_id=f"live-{uuid.uuid4().hex[:8]}",
        description=description,
        severity=severity,
        cve=cve,
        check=check,
        send=_send_through_proxy,
    )
    with _recorded_findings_lock:
        _recorded_findings[finding["id"]] = finding
    return finding


@tool
def replay_finding(finding_id: str) -> dict:
    """Send a recorded finding's check again and report whether it still holds.

    Use the ``id`` returned by ``record_http_finding``. A passing replay raises
    the finding's evidence level by one step ("observed" becomes "reproduced").
    A failing replay leaves the level as it was and records what was seen.

    Args:
        finding_id: The id of a finding recorded with record_http_finding.

    Returns:
        The updated finding; ``last_check`` holds passed, reason and what was
        observed. A dict with "error" if the id is unknown.
    """
    with _recorded_findings_lock:
        finding = _recorded_findings.get(finding_id)
    if finding is None:
        return {"error": f"no recorded finding with id {finding_id!r}"}

    try:
        updated = replay_finding_check(finding, _send_through_proxy)
    except CheckError as error:
        return {"error": f"finding {finding_id!r} cannot be replayed: {error}"}

    with _recorded_findings_lock:
        _recorded_findings[finding_id] = updated
    return updated


def get_finding_check_tools() -> list:
    """Return the tools that record and replay findings with an HTTP check."""
    return [record_http_finding, replay_finding]
