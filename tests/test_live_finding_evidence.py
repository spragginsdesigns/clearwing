"""Evidence levels and replayable HTTP checks for live-target findings.

Every request goes to a server started by the test on 127.0.0.1. The tests
drive the agent tools, the graph's state updater, the operator result and the
report generator, which are the paths a real run takes.
"""

from __future__ import annotations

import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import MagicMock

import pytest

from clearwing.agent.graph import _default_pentest_state_updater
from clearwing.agent.operator import OperatorAgent, OperatorConfig
from clearwing.agent.tools import get_all_tools
from clearwing.agent.tools.meta.reporting_tools import generate_report
from clearwing.agent.tools.recon import finding_check_tools
from clearwing.agent.tools.recon.finding_check_tools import record_http_finding, replay_finding
from clearwing.agent.tools.recon.proxy_tools import _proxy_history
from clearwing.exploitation.exploit_findings import confirmed_exploit_findings
from clearwing.findings.live_checks import (
    CheckError,
    HttpCheck,
    level_after_check,
    live_evidence_level,
    replay_finding_check,
)

PASSWD_BODY = "root:x:0:0:root:/root:/bin/bash\n"
TRAVERSAL_PATH = "/file?name=../../etc/passwd"
HARMLESS_PATH = "/file?name=readme.txt"


class _TargetServer(ThreadingHTTPServer):
    """A local stand-in for a target. ``mode`` picks how it behaves.

    vulnerable: the traversal path returns the passwd file, other files are harmless.
    patched:    the traversal path is refused.
    catch_all:  every path returns the same 200 page.
    """

    mode = "vulnerable"


class _TargetHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        mode = self.server.mode
        if mode == "catch_all":
            self._reply(200, "Welcome to the site")
        elif self.path == "/moved":
            self.send_response(302)
            self.send_header("Location", TRAVERSAL_PATH)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == TRAVERSAL_PATH and mode == "vulnerable":
            self._reply(200, PASSWD_BODY)
        elif self.path == TRAVERSAL_PATH:
            self._reply(400, "invalid file name")
        elif self.path == HARMLESS_PATH:
            self._reply(200, "hello from readme")
        else:
            self._reply(404, "not found")

    def _reply(self, status: int, body: str) -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args) -> None:
        """Keep the test output free of access-log lines."""


@pytest.fixture
def target():
    server = _TargetServer(("127.0.0.1", 0), _TargetHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    server.base_url = f"http://127.0.0.1:{server.server_address[1]}"
    yield server
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


@pytest.fixture(autouse=True)
def clean_shared_state():
    """The proxy history and the recorded findings are module-level; reset both."""
    _proxy_history.clear()
    finding_check_tools._recorded_findings.clear()
    yield
    _proxy_history.clear()
    finding_check_tools._recorded_findings.clear()


def _closed_port_url() -> str:
    """A 127.0.0.1 URL nothing listens on, for transport-failure cases."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    return f"http://127.0.0.1:{port}/"


def _record_traversal(target, **overrides) -> dict:
    """Record the path-traversal finding with a control, as the agent would."""
    arguments = {
        "description": "Path traversal in /file reads /etc/passwd",
        "severity": "high",
        "method": "GET",
        "url": target.base_url + TRAVERSAL_PATH,
        "expect_status": 200,
        "expect_substring": "root:x:0:0",
        "control_url": target.base_url + HARMLESS_PATH,
    }
    arguments.update(overrides)
    return record_http_finding.invoke(arguments)


def _apply(tool_name: str, data: dict, state: dict) -> dict:
    """Run the graph's state updater the way the runtime does after a tool call."""
    state.update(_default_pentest_state_updater(tool_name, data, state))
    return state


def _operator_findings(state: dict) -> list[dict]:
    """Build the operator's final result from a graph state and return its findings."""
    graph_state = MagicMock()
    graph_state.values = {
        "vulnerabilities": [],
        "exploit_results": [],
        "flags_found": [],
        "total_cost_usd": 0.0,
        "total_tokens": 0,
        **state,
    }
    graph = MagicMock()
    graph.get_state.return_value = graph_state
    operator = OperatorAgent(OperatorConfig(goals=["test"], target="127.0.0.1"))
    return operator._build_result(graph, {}, time.time(), "completed").findings


class TestRealPositive:
    def test_recording_sends_the_check_and_rates_it_observed(self, target):
        finding = _record_traversal(target)

        assert finding["evidence_level"] == "observed"
        assert finding["severity"] == "high"
        assert finding["last_check"]["passed"] is True
        assert finding["last_check"]["request"]["status_code"] == 200
        assert "root:x:0:0" in finding["last_check"]["request"]["body_excerpt"]
        # The control was sent, answered 200, and did not show the passwd line.
        assert finding["last_check"]["control"]["status_code"] == 200
        assert finding["last_check"]["control"]["matched"] is False
        # The stored check is complete enough to send again.
        assert finding["check"]["request"] == {
            "method": "GET",
            "url": target.base_url + TRAVERSAL_PATH,
            "headers": {},
            "body": "",
        }
        assert finding["check"]["control"]["url"] == target.base_url + HARMLESS_PATH

    def test_check_requests_go_through_the_proxy_history(self, target):
        finding = _record_traversal(target)

        urls = [entry.url for entry in _proxy_history.get_all()]
        assert urls == [target.base_url + TRAVERSAL_PATH, target.base_url + HARMLESS_PATH]
        recorded_id = finding["last_check"]["request"]["proxy_request_id"]
        assert _proxy_history.get(recorded_id).url == target.base_url + TRAVERSAL_PATH

    def test_passing_replay_promotes_to_reproduced_in_state_and_report(self, target):
        state: dict = {}
        finding = _record_traversal(target)
        _apply("record_http_finding", finding, state)
        assert [f["evidence_level"] for f in state["vulnerabilities"]] == ["observed"]

        replayed = replay_finding.invoke({"finding_id": finding["id"]})
        _apply("replay_finding", replayed, state)

        assert replayed["last_check"]["passed"] is True
        # The replayed finding replaces the recorded one; it is not listed twice.
        assert len(state["vulnerabilities"]) == 1
        assert state["vulnerabilities"][0]["evidence_level"] == "reproduced"

        findings = _operator_findings(state)
        assert findings[0]["evidence_level"] == "reproduced"

        report = generate_report.invoke(
            {"format": "text", "scan_data": {"target": "127.0.0.1", "vulnerabilities": findings}}
        )
        assert "Evidence level: reproduced (last check passed)" in report

    def test_a_finding_from_a_saved_result_can_be_replayed_without_the_tool(self, target):
        """The check travels with the finding, so a stored finding dict is enough."""
        finding = _record_traversal(target)

        replayed = replay_finding_check(finding, finding_check_tools._send_through_proxy)

        assert replayed["evidence_level"] == "reproduced"
        assert finding["evidence_level"] == "observed"  # the input is not changed

    def test_a_redirect_is_not_followed_to_the_vulnerable_page(self, target):
        finding = _record_traversal(target, url=target.base_url + "/moved")

        assert finding["evidence_level"] == "suspicion"
        assert finding["last_check"]["request"]["status_code"] == 302


class TestServerThatAnswers200ToEverything:
    def test_status_only_check_fails_because_the_control_matches_too(self, target):
        target.mode = "catch_all"

        finding = record_http_finding.invoke(
            {
                "description": "Admin page reachable without login",
                "method": "GET",
                "url": target.base_url + "/admin",
                "expect_status": 200,
                "control_url": target.base_url + "/no-such-page-7f3a",
            }
        )

        assert finding["evidence_level"] == "suspicion"
        assert finding["last_check"]["passed"] is False
        assert "control request met the expectation too" in finding["last_check"]["reason"]
        assert finding["last_check"]["control"]["matched"] is True

    def test_body_marker_present_on_every_page_fails_the_same_way(self, target):
        target.mode = "catch_all"

        finding = _record_traversal(target, expect_substring="Welcome")

        assert finding["evidence_level"] == "suspicion"
        assert finding["last_check"]["passed"] is False

    def test_replaying_never_promotes_it(self, target):
        target.mode = "catch_all"
        state: dict = {}
        finding = _record_traversal(target, expect_substring="Welcome")
        _apply("record_http_finding", finding, state)

        for _ in range(2):
            replayed = replay_finding.invoke({"finding_id": finding["id"]})
            _apply("replay_finding", replayed, state)

        assert state["vulnerabilities"][0]["evidence_level"] == "suspicion"
        assert _operator_findings(state)[0]["evidence_level"] == "suspicion"


class TestBehaviourChangedSinceRecording:
    def test_replay_fails_and_the_level_is_not_promoted(self, target):
        state: dict = {}
        finding = _record_traversal(target)
        _apply("record_http_finding", finding, state)
        assert finding["evidence_level"] == "observed"

        target.mode = "patched"
        replayed = replay_finding.invoke({"finding_id": finding["id"]})
        _apply("replay_finding", replayed, state)

        assert replayed["last_check"]["passed"] is False
        assert replayed["last_check"]["reason"] == "status was 400, expected 200"
        assert replayed["last_check"]["request"]["body_excerpt"] == "invalid file name"
        assert state["vulnerabilities"][0]["evidence_level"] == "observed"

        report = generate_report.invoke(
            {
                "format": "markdown",
                "scan_data": {"target": "127.0.0.1", "vulnerabilities": _operator_findings(state)},
            }
        )
        assert "observed (last check failed)" in report
        assert "reproduced" not in report

    def test_target_that_stops_answering_fails_the_replay(self, target):
        finding = _record_traversal(target)
        # Point the stored check at a port nothing listens on, as if the target went away.
        stored = finding_check_tools._recorded_findings[finding["id"]]
        stored["check"]["request"]["url"] = _closed_port_url()

        replayed = replay_finding.invoke({"finding_id": finding["id"]})

        assert replayed["last_check"]["passed"] is False
        assert replayed["last_check"]["reason"].startswith("the request failed:")
        assert replayed["evidence_level"] == "observed"

    def test_control_that_gets_no_answer_fails_the_check(self, target):
        """An unanswered control did not show a different answer, so it proves nothing."""
        finding = _record_traversal(target, control_url=_closed_port_url())

        assert finding["last_check"]["passed"] is False
        assert finding["last_check"]["reason"].startswith("the control request failed:")
        assert finding["evidence_level"] == "suspicion"


class TestMalformedCheck:
    @pytest.mark.parametrize(
        ("overrides", "message"),
        [
            ({"method": "FETCH"}, "unsupported method"),
            ({"url": "file:///etc/passwd"}, "http or https url"),
            ({"url": "http:///no-host"}, "http or https url"),
            ({"expect_status": 999}, "not an HTTP status code"),
            ({"expect_regex": "root:("}, "expect_regex does not compile"),
            ({"expect_status": None, "expect_substring": ""}, "needs an expectation"),
            ({"expect_substring": "", "control_url": ""}, "needs a control request"),
            ({"control_url": "ftp://127.0.0.1/x"}, "control request needs an http or https url"),
            ({"headers": {"X-Test": 1}}, "headers must map text names to text values"),
        ],
    )
    def test_malformed_input_is_refused_before_anything_is_sent(self, target, overrides, message):
        result = _record_traversal(target, **overrides)

        assert message in result["error"]
        assert _proxy_history.count == 0
        assert finding_check_tools._recorded_findings == {}
        # A refusal must not show up in the run's findings.
        assert _apply("record_http_finding", result, {"vulnerabilities": []}) == {
            "vulnerabilities": []
        }

    def test_control_identical_to_the_request_is_refused(self, target):
        result = _record_traversal(target, control_url=target.base_url + TRAVERSAL_PATH)

        assert "same as the request" in result["error"]

    def test_true_is_not_accepted_as_a_status_code(self):
        check = {
            "request": {"method": "GET", "url": "http://127.0.0.1/"},
            "expect_status": True,
            "expect_substring": "x",
        }
        with pytest.raises(CheckError, match="whole number"):
            HttpCheck.from_dict(check)

    def test_replaying_an_unknown_id_is_an_error_and_changes_no_state(self):
        result = replay_finding.invoke({"finding_id": "live-missing"})

        assert "no recorded finding" in result["error"]
        existing = [{"id": "live-1", "evidence_level": "observed"}]
        assert _apply("replay_finding", result, {"vulnerabilities": existing}) == {
            "vulnerabilities": existing
        }

    def test_finding_without_a_check_cannot_be_replayed(self):
        with pytest.raises(CheckError, match="no replayable check"):
            replay_finding_check({"description": "Open ssh on 22/tcp"}, send=None)

    def test_stored_check_that_was_damaged_is_reported_not_sent(self, target):
        finding = _record_traversal(target)
        _proxy_history.clear()
        finding_check_tools._recorded_findings[finding["id"]]["check"]["request"]["url"] = "nope"

        result = replay_finding.invoke({"finding_id": finding["id"]})

        assert "cannot be replayed" in result["error"]
        assert _proxy_history.count == 0


class TestEvidenceLadder:
    def test_each_passing_check_climbs_one_rung(self):
        assert level_after_check("suspicion", passed=True) == "observed"
        assert level_after_check("observed", passed=True) == "reproduced"
        assert level_after_check("reproduced", passed=True) == "reproduced"

    @pytest.mark.parametrize("level", ["suspicion", "observed", "reproduced"])
    def test_failing_check_never_moves_the_level(self, level):
        assert level_after_check(level, passed=False) == level

    def test_missing_or_unknown_level_reads_as_suspicion(self):
        assert live_evidence_level({}) == "suspicion"
        assert live_evidence_level({"evidence_level": "proven beyond doubt"}) == "suspicion"
        assert live_evidence_level({"evidence_level": "observed"}) == "observed"


class TestExistingFindingsCarryALevel:
    def test_operator_result_rates_scanner_and_exploit_findings(self):
        findings = _operator_findings(
            {
                "vulnerabilities": [{"cve": "CVE-2011-2523", "description": "vsftpd 2.3.4 banner"}],
                "exploit_results": [
                    {
                        "success": True,
                        "exploit_name": "vsftpd backdoor",
                        "evidence": "uid=0(root) returned on port 6200",
                    }
                ],
            }
        )

        assert [f["evidence_level"] for f in findings] == ["suspicion", "observed"]

    def test_confirmed_exploit_finding_is_observed_not_reproduced(self):
        findings = confirmed_exploit_findings(
            [{"success": True, "exploit_name": "x", "evidence": "command output seen"}]
        )

        assert findings[0]["evidence_level"] == "observed"

    @pytest.mark.parametrize(
        ("report_format", "expected"),
        [
            ("text", "Evidence level: suspicion"),
            ("markdown", "| 9.8 | suspicion |"),
            ("html", "<td>9.8</td><td>suspicion</td>"),
        ],
    )
    def test_report_shows_the_level_of_a_banner_match(self, report_format, expected):
        banner_match = {"cve": "CVE-2011-2523", "description": "vsftpd 2.3.4", "cvss": 9.8}

        report = generate_report.invoke(
            {
                "format": report_format,
                "scan_data": {"target": "127.0.0.1", "vulnerabilities": [banner_match]},
            }
        )

        assert expected in report

    def test_both_tools_are_registered_with_the_agent(self):
        names = {registered.name for registered in get_all_tools()}

        assert {"record_http_finding", "replay_finding"} <= names
