"""Evidence levels and replayable HTTP checks for live-target findings.

Every request goes to a server started by the test on 127.0.0.1. The tests
drive the agent tools, the graph's state updater, the operator result and the
report generator, which are the paths a real run takes.
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import MagicMock

import pytest

from clearwing.agent.graph import _default_pentest_state_updater
from clearwing.agent.operator import OperatorAgent, OperatorConfig
from clearwing.agent.tools import get_all_tools
from clearwing.agent.tools.meta.reporting_tools import generate_report, save_report
from clearwing.agent.tools.recon import finding_check_tools
from clearwing.agent.tools.recon.finding_check_tools import record_http_finding, replay_finding
from clearwing.agent.tools.recon.proxy_tools import _proxy_history
from clearwing.exploitation.exploit_findings import confirmed_exploit_findings
from clearwing.findings.live_checks import (
    CheckError,
    HttpCheck,
    ObservedResponse,
    level_after_check,
    live_evidence_level,
    replay_finding_check,
)
from clearwing.ui.commands import operate

PASSWD_BODY = "root:x:0:0:root:/root:/bin/bash\n"
TRAVERSAL_PATH = "/file?name=../../etc/passwd"
HARMLESS_PATH = "/file?name=readme.txt"
CATCH_ALL_PAGE = "<html>Welcome to the site</html>"


class _TargetServer(ThreadingHTTPServer):
    """A local stand-in for a target. ``mode`` picks how it behaves.

    vulnerable: the traversal path returns the passwd file, other files are harmless.
    patched:    the traversal path is refused.
    catch_all:  every path returns the same 200 page.
    echo:       every path returns a 200 page that repeats the requested path.
    """

    mode = "vulnerable"

    def stop(self) -> None:
        """Stop answering. Safe to call twice, so a test can take the target away early."""
        self.shutdown()
        self.server_close()


class _TargetHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        mode = self.server.mode
        if mode == "catch_all":
            self._reply(200, CATCH_ALL_PAGE)
        elif mode == "echo":
            self._reply(200, f"No results for {self.path}")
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

    def do_POST(self) -> None:
        """Answer a POST like a GET of the same path, after reading its body."""
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.do_GET()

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
    server.port = server.server_address[1]
    server.base_url = f"http://127.0.0.1:{server.port}"
    yield server
    server.stop()
    thread.join(timeout=5)


@pytest.fixture(autouse=True)
def clean_shared_state():
    """The proxy history and the recorded findings are module-level; reset both."""
    _proxy_history.clear()
    finding_check_tools._recorded_findings.clear()
    yield
    _proxy_history.clear()
    finding_check_tools._recorded_findings.clear()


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
    operator_agent = OperatorAgent(OperatorConfig(goals=["test"], target="127.0.0.1"))
    return operator_agent._build_result(graph, {}, time.time(), "completed").findings


def _report(report_format: str, vulnerabilities: list[dict]) -> str:
    """Render a report through the agent's report tool."""
    return generate_report.invoke(
        {
            "format": report_format,
            "scan_data": {"target": "127.0.0.1", "vulnerabilities": vulnerabilities},
        }
    )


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
        assert "Evidence level: reproduced (last check passed)" in _report("text", findings)

    def test_a_finding_from_a_saved_result_can_be_replayed_without_the_tool(self, target):
        """The check travels with the finding, so a stored finding dict is enough."""
        finding = _record_traversal(target)

        replayed = replay_finding_check(finding, finding_check_tools.send_through_proxy)

        assert replayed["evidence_level"] == "reproduced"
        assert finding["evidence_level"] == "observed"  # the input is not changed

    def test_a_redirect_is_not_followed_to_the_vulnerable_page(self, target):
        finding = _record_traversal(target, url=target.base_url + "/moved")

        assert finding["evidence_level"] == "suspicion"
        assert finding["last_check"]["request"]["status_code"] == 302

    def test_the_control_is_sent_with_the_request_method(self, target):
        """A HEAD control would have no body and could never show the expected text."""
        _record_traversal(target, method="POST", body="x=1")

        assert [entry.method for entry in _proxy_history.get_all()] == ["POST", "POST"]
        assert "control_method" not in record_http_finding.input_schema["properties"]

    def test_the_caller_cannot_change_the_stored_finding_through_the_result(self, target):
        finding = _record_traversal(target)

        finding["evidence_level"] = "reproduced"
        finding["check"]["expect_substring"] = "hello"

        stored = finding_check_tools._recorded_findings[finding["id"]]
        assert stored["evidence_level"] == "observed"
        assert stored["check"]["expect_substring"] == "root:x:0:0"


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

    @pytest.mark.parametrize("text_on_every_page", ["Welcome", "<", "e"])
    def test_body_check_without_a_control_is_refused(self, target, text_on_every_page):
        """Without a control, text that is on every page would pass as proof."""
        target.mode = "catch_all"

        result = _record_traversal(
            target, expect_status=None, expect_substring=text_on_every_page, control_url=""
        )

        assert "needs a control request" in result.get("error", "")
        assert _proxy_history.count == 0
        assert finding_check_tools._recorded_findings == {}

    def test_regular_expressions_are_not_offered(self):
        """A pattern from the model could backtrack without end; text and status remain."""
        assert "expect_regex" not in record_http_finding.input_schema["properties"]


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

        findings = _operator_findings(state)
        report = _report("markdown", findings)
        assert "observed (last check failed)" in report
        assert "reproduced" not in report
        # The console must not hide the failed replay behind the bare level.
        assert operate._finding_text(findings[0]).endswith(
            "(evidence: observed (last check failed))"
        )

    def test_target_that_stops_answering_fails_the_replay(self, target):
        finding = _record_traversal(target)

        target.stop()
        replayed = replay_finding.invoke({"finding_id": finding["id"]})

        assert replayed["last_check"]["passed"] is False
        assert replayed["last_check"]["reason"].startswith("the request failed:")
        assert replayed["evidence_level"] == "observed"

    def test_control_that_gets_no_answer_fails_the_check(self, target):
        """An unanswered control did not show a different answer, so it proves nothing."""
        finding = _record_traversal(target)

        def send_with_dead_control(request):
            if request.url.endswith(HARMLESS_PATH):
                return ObservedResponse(status_code=0, body="", error="connection reset")
            return finding_check_tools.send_through_proxy(request)

        replayed = replay_finding_check(finding, send_with_dead_control)

        assert replayed["last_check"]["passed"] is False
        assert replayed["last_check"]["reason"] == "the control request failed: connection reset"
        assert replayed["evidence_level"] == "observed"


class TestMalformedCheck:
    @pytest.mark.parametrize(
        ("overrides", "message"),
        [
            ({"method": "FETCH"}, "unsupported method"),
            ({"url": "file:///etc/passwd"}, "http or https url"),
            ({"url": "http:///no-host"}, "http or https url"),
            ({"url": "http://127.0.0.1:port/"}, "http or https url"),
            ({"expect_status": 999}, "not an HTTP status code"),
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

    @pytest.mark.parametrize(
        "other_origin",
        [
            "http://127.0.0.1:{other_port}/file?name=readme.txt",
            "http://localhost:{port}/file?name=readme.txt",
            "https://127.0.0.1:{port}/file?name=readme.txt",
        ],
    )
    def test_control_on_another_scheme_host_or_port_is_refused(self, target, other_origin):
        """Another server not showing the issue says nothing about this one."""
        control_url = other_origin.format(port=target.port, other_port=target.port + 1)

        result = _record_traversal(target, control_url=control_url)

        assert "same scheme, host and port" in result.get("error", "")
        assert _proxy_history.count == 0

    def test_true_is_not_accepted_as_a_status_code(self):
        check = {
            "request": {"method": "GET", "url": "http://127.0.0.1/"},
            "control": {"method": "GET", "url": "http://127.0.0.1/other"},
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

    def test_replay_result_without_an_id_does_not_overwrite_scanner_findings(self):
        """Scanner findings have no id; a missing id must not be read as a match."""
        scanner_findings = [{"description": "Open ssh on 22/tcp"}, {"description": "Open ftp"}]

        state = _apply(
            "replay_finding",
            {"description": "no id here", "evidence_level": "reproduced"},
            {"vulnerabilities": list(scanner_findings)},
        )

        assert state["vulnerabilities"] == scanner_findings

    def test_finding_without_a_check_cannot_be_replayed(self):
        with pytest.raises(CheckError, match="no replayable check"):
            replay_finding_check({"description": "Open ssh on 22/tcp"}, send=None)

    def test_stored_check_that_was_damaged_is_reported_not_sent(self, target):
        finding = _record_traversal(target)
        _proxy_history.clear()
        damaged = {**finding, "check": {**finding["check"], "request": {"method": "GET"}}}
        finding_check_tools._recorded_findings[finding["id"]] = damaged

        result = replay_finding.invoke({"finding_id": finding["id"]})

        assert "cannot be replayed" in result["error"]
        assert _proxy_history.count == 0


class TestReportToolsDoNotTrustTheModel:
    """generate_report and save_report get their vulnerability list from the model."""

    MADE_UP = {
        "description": "SQL injection in /login",
        "cvss": 9.8,
        "evidence_level": "reproduced",
        "last_check": {"passed": True},
    }

    @pytest.mark.parametrize("report_format", ["text", "markdown", "html"])
    def test_made_up_level_is_reported_as_suspicion(self, report_format):
        report = _report(report_format, [dict(self.MADE_UP)])

        assert "SQL injection in /login" in report
        assert "suspicion" in report
        assert "reproduced" not in report
        assert "last check passed" not in report

    def test_saved_report_ignores_a_made_up_level_too(self, tmp_path):
        path = tmp_path / "report.txt"

        save_report.invoke(
            {
                "filepath": str(path),
                "format": "text",
                "scan_data": {"target": "127.0.0.1", "vulnerabilities": [dict(self.MADE_UP)]},
            }
        )

        saved = path.read_text(encoding="utf-8")
        assert "Evidence level: suspicion" in saved
        assert "reproduced" not in saved

    def test_recorded_finding_reports_its_stored_level_whatever_the_model_says(self, target):
        finding = _record_traversal(target)
        inflated = {**finding, "evidence_level": "reproduced", "check": {"made": "up"}}

        report = _report("text", [inflated])

        assert "Evidence level: observed (last check passed)" in report
        assert "reproduced" not in report
        # The check shown is the one that was sent, not the one in the model's dict.
        assert f"Check: GET {target.base_url}{TRAVERSAL_PATH}" in report

    def test_finding_dropped_from_a_full_store_reports_as_suspicion(self, target, monkeypatch):
        monkeypatch.setattr(finding_check_tools, "_MAX_RECORDED_FINDINGS", 2, raising=False)

        first = _record_traversal(target)
        second = _record_traversal(target)
        third = _record_traversal(target)

        # The store keeps the newest two; the oldest can no longer be replayed.
        assert list(finding_check_tools._recorded_findings) == [second["id"], third["id"]]
        assert "no recorded finding" in replay_finding.invoke({"finding_id": first["id"]})["error"]
        assert "Evidence level: suspicion" in _report("text", [first])


class TestExpectedTextThatIsAlreadyInTheRequest:
    """A server that echoes its input passes a text check. It is flagged, not refused."""

    def test_echoed_text_passes_but_is_flagged_on_the_outcome_and_in_the_report(self, target):
        target.mode = "echo"

        finding = record_http_finding.invoke(
            {
                "description": "Reflected input in /search",
                "method": "GET",
                "url": target.base_url + "/search?q=zzcanary",
                "expect_substring": "zzcanary",
                "control_url": target.base_url + "/search?q=other",
            }
        )

        assert finding["evidence_level"] == "observed"
        assert finding["last_check"]["expectation_text_in_request"] is True
        report = _report("text", [finding])
        assert f"Check: GET {target.base_url}/search?q=zzcanary expecting text 'zzcanary'" in report
        assert "the expected text is also in the request" in report

    def test_text_the_request_does_not_contain_is_not_flagged(self, target):
        finding = _record_traversal(target)

        assert finding["last_check"]["expectation_text_in_request"] is False
        report = _report("text", [finding])
        assert "expecting status 200 and text 'root:x:0:0'" in report
        assert f"control {target.base_url}{HARMLESS_PATH}" in report
        assert "also in the request" not in report

    @pytest.mark.parametrize(
        "request_part",
        [
            {"url": "http://127.0.0.1/s?q=%3Cscript%3E"},
            {"body": "comment=<script>"},
            {"headers": {"Referer": "<script>"}},
        ],
    )
    def test_text_is_found_in_an_encoded_url_a_body_or_a_header(self, request_part):
        request = {"method": "POST", "url": "http://127.0.0.1/s", **request_part}
        check = HttpCheck.from_dict(
            {
                "request": request,
                "control": {"method": "POST", "url": "http://127.0.0.1/control"},
                "expect_substring": "<script>",
            }
        )

        assert check.expectation_text_in_request() is True

    def test_report_tables_carry_the_check(self, target):
        finding = _record_traversal(target)

        assert "| Evidence level | Check |" in _report("markdown", [finding])
        assert "<th>Evidence level</th><th>Check</th>" in _report("html", [finding])


class TestCredentialsInAChecksHeaders:
    """A check can carry a session; outputs name the header and hide its value."""

    HEADERS = {
        "Authorization": "Token abcdefgh",
        "Cookie": "session=s3ss10nvalue42",
        "Accept": "text/plain",
    }

    def _record(self, target) -> dict:
        return _record_traversal(
            target, headers=dict(self.HEADERS), control_headers={"cookie": "session=c0ntr0lvalue"}
        )

    @pytest.mark.parametrize("report_format", ["text", "json", "html", "markdown"])
    def test_reports_do_not_print_credential_header_values(self, target, report_format):
        report = _report(report_format, [self._record(target)])

        assert "abcdefgh" not in report
        assert "s3ss10nvalue42" not in report
        assert "c0ntr0lvalue" not in report

    def test_json_report_keeps_the_header_names_and_harmless_values(self, target):
        report = json.loads(_report("json", [self._record(target)]))
        check = report["vulnerabilities"][0]["check"]

        assert check["request"]["headers"] == {
            "Authorization": "[redacted]",
            "Cookie": "[redacted]",
            "Accept": "text/plain",
        }
        assert check["control"]["headers"] == {"cookie": "[redacted]"}

    def test_operator_result_does_not_carry_credential_header_values(self, target):
        state: dict = {}
        _apply("record_http_finding", self._record(target), state)
        findings = _operator_findings(state)

        assert findings[0]["check"]["request"]["headers"]["Cookie"] == "[redacted]"
        assert "s3ss10nvalue42" not in json.dumps(findings)
        assert "abcdefgh" not in json.dumps(findings)

    def test_stored_check_keeps_its_headers_so_replay_still_sends_them(self, target):
        finding = self._record(target)
        _report("json", [finding])

        replayed = replay_finding.invoke({"finding_id": finding["id"]})
        assert replayed["evidence_level"] == "reproduced"
        sent = _proxy_history.get_all()[-2].request_headers
        assert sent["Cookie"] == "session=s3ss10nvalue42"
        assert sent["Authorization"] == "Token abcdefgh"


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
        assert live_evidence_level({"evidence_level": ["observed"]}) == "suspicion"
        assert live_evidence_level({"evidence_level": "observed"}) == "observed"

    def test_a_check_has_no_pattern_field(self):
        check = HttpCheck.from_dict(
            {
                "request": {"method": "GET", "url": "http://127.0.0.1/a"},
                "control": {"method": "GET", "url": "http://127.0.0.1/b"},
                "expect_status": 200,
            }
        )

        assert "expect_regex" not in check.to_dict()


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

    def test_exploit_finding_has_no_id_so_the_report_tools_show_suspicion(self):
        """Through the model-fed report tools, only a recorded check can show a level."""
        findings = confirmed_exploit_findings(
            [{"success": True, "exploit_name": "x", "evidence": "command output seen"}]
        )

        assert "Evidence level: suspicion" in _report("text", findings)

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

        assert expected in _report(report_format, [banner_match])

    def test_both_tools_are_registered_with_the_agent(self):
        names = {registered.name for registered in get_all_tools()}

        assert {"record_http_finding", "replay_finding"} <= names
