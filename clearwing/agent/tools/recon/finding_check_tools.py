"""Agent tools that record a live finding with a replayable HTTP check and replay it."""

from __future__ import annotations

import copy
import threading
import uuid
from typing import Any

from clearwing.agent.tooling import tool
from clearwing.agent.tools.recon.proxy_tools import (
    HISTORY_BODY_CHARS,
    RETURNED_BODY_CHARS,
    _proxy_history,
    proxy_request,
)
from clearwing.findings.live_checks import (
    CheckError,
    HttpCheck,
    HttpRequestSpec,
    ObservedResponse,
    new_http_finding,
    replay_finding_check,
)

# Tools cannot read agent state, so a finding recorded by one tool call is kept
# here for a later replay call to find. The store is process-wide: every agent
# session in this process shares it, like the proxy history. It is also the
# only copy of a finding's evidence that the model cannot edit, which is why
# the report tools read levels from it.
_recorded_findings: dict[str, dict[str, Any]] = {}
_recorded_findings_lock = threading.Lock()

# A long-running process must not grow the store without limit. When it is
# full, the finding recorded longest ago is dropped and can no longer be replayed.
_MAX_RECORDED_FINDINGS = 1000

# The keys of a finding that only a sent check may set.
_EVIDENCE_KEYS = ("evidence_level", "last_check", "check")


def _remember(finding: dict[str, Any]) -> None:
    """Store a finding under its id, dropping the oldest one if the store is full."""
    with _recorded_findings_lock:
        is_new = finding["id"] not in _recorded_findings
        if is_new and len(_recorded_findings) >= _MAX_RECORDED_FINDINGS:
            # A dict keeps insertion order, so the first key is the oldest.
            oldest_id = next(iter(_recorded_findings))
            del _recorded_findings[oldest_id]
        _recorded_findings[finding["id"]] = finding


def with_recorded_evidence(vulnerabilities: list[Any]) -> list[Any]:
    """Return the vulnerabilities with their evidence taken from the store.

    The report tools receive their vulnerability list from the model, which
    could write any evidence level into it. For each entry, the level, the
    check and the last check outcome are replaced with what was recorded for
    its id. An entry with no recorded id loses those keys and so reports as
    "suspicion".
    """
    result = []
    for vulnerability in vulnerabilities:
        if not isinstance(vulnerability, dict):
            result.append(vulnerability)
            continue
        cleaned = {key: value for key, value in vulnerability.items() if key not in _EVIDENCE_KEYS}
        with _recorded_findings_lock:
            recorded = _recorded_findings.get(str(vulnerability.get("id") or ""))
        if recorded is not None:
            for key in _EVIDENCE_KEYS:
                if key in recorded:
                    cleaned[key] = copy.deepcopy(recorded[key])
        result.append(cleaned)
    return result


def send_through_proxy(request: HttpRequestSpec) -> ObservedResponse:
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


def stored_body(response: ObservedResponse) -> tuple[str, bool]:
    """Return the longest copy of a response body there is, and whether it is whole.

    ``proxy_request`` returns the first 5000 characters of a body and the proxy
    history keeps the first 10000. The history's copy is used when the entry is
    still there. The body counts as whole only if it is shorter than the limit
    of the copy it came from; a body of exactly that length may have been cut.
    """
    entry = None if response.request_id is None else _proxy_history.get(response.request_id)
    if entry is None:
        return response.body, len(response.body) < RETURNED_BODY_CHARS
    return entry.response_body, len(entry.response_body) < HISTORY_BODY_CHARS


@tool
def record_http_finding(
    description: str,
    method: str,
    url: str,
    control_url: str,
    severity: str = "info",
    cve: str = "",
    headers: dict | None = None,
    body: str = "",
    expect_status: int | None = None,
    expect_substring: str = "",
    control_headers: dict | None = None,
    control_body: str = "",
) -> dict:
    """Record a finding on an HTTP target together with the request that proves it.

    Prefer this to ``record_finding`` whenever one HTTP request shows the issue.
    The request is sent now, through the proxy. If its response meets the
    expectation and the control request's response does not, the finding is
    recorded at evidence level "observed"; otherwise at "suspicion" with what
    was seen. Call ``replay_finding`` later to send it again; a second pass
    raises the level to "reproduced".

    The control request is required. It is the same endpoint without the
    payload, or a path that must not show the issue, on the same scheme, host
    and port, sent with the same method. The check fails if the control meets
    the expectation too, which catches servers that answer every request the
    same way.

    The level means that code saw a response meeting your expectation. It does
    not mean the description is true, so choose text that only the issue can
    produce. If the expected text is part of the request itself, a server that
    merely echoes its input passes, and the report says so next to the level.

    Only the first 5000 characters of a response body are searched for
    ``expect_substring``.

    Args:
        description: What the finding is (required).
        method: HTTP method of the proving request and of the control (GET, POST, ...).
        url: Full http(s) URL of the proving request.
        control_url: URL of the control request, on the same scheme, host and port.
        severity: One of info, low, medium, high, critical (default: info).
        cve: Related CVE id, if known.
        headers: Request headers.
        body: Request body.
        expect_status: Status code the response must have.
        expect_substring: Text that must appear in the response body.
        control_headers: Headers of the control request.
        control_body: Body of the control request.

    Returns:
        The recorded finding, with keys id, evidence_level, check and last_check,
        or a dict with "error" if the check is malformed.
    """
    control = None
    if control_url:
        control = {
            "method": method,
            "url": control_url,
            "headers": control_headers or {},
            "body": control_body,
        }
    try:
        check = HttpCheck.from_dict(
            {
                "request": {"method": method, "url": url, "headers": headers or {}, "body": body},
                "control": control,
                "expect_status": expect_status,
                "expect_substring": expect_substring,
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
        send=send_through_proxy,
    )
    _remember(finding)
    # The caller gets its own copy, so nothing it does to the result can
    # change the stored evidence.
    return copy.deepcopy(finding)


@tool
def replay_finding(finding_id: str) -> dict:
    """Send a recorded finding's check again and report whether it still holds.

    Use the ``id`` returned by ``record_http_finding``. A passing replay raises
    the finding's evidence level by one step ("observed" becomes "reproduced").
    A failing replay leaves the level as it was and records what was seen.
    Only the first 5000 characters of a response body are searched.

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
        updated = replay_finding_check(finding, send_through_proxy)
    except CheckError as error:
        return {"error": f"finding {finding_id!r} cannot be replayed: {error}"}

    _remember(updated)
    return copy.deepcopy(updated)


def get_finding_check_tools() -> list:
    """Return the tools that record and replay findings with an HTTP check."""
    return [record_http_finding, replay_finding]
