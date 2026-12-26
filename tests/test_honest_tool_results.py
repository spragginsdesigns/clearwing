"""Live-target tools may report success only when they observed evidence of it.

Every server in this file is a local fixture bound to 127.0.0.1 on an
ephemeral port. Each "does not succeed" test is paired with a positive control
against a fixture that really behaves as vulnerable, so the checks are shown to
be able to pass.
"""

import asyncio
import base64
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import yaml
from aiohttp import web

from clearwing.agent.operator import OperatorAgent, OperatorConfig
from clearwing.agent.tools.meta.remediation_tools import verify_remediation
from clearwing.agent.tools.meta.wargame_tools import start_wargame_simulation
from clearwing.core.config import ScanConfig
from clearwing.core.engine import CoreEngine, ScanResult
from clearwing.exploitation.exploiters import PasswordCracker, PrivilegeEscalator, RCEExploiter
from clearwing.reporting import ReportGenerator
from clearwing.runners.cicd.runner import CICDRunner
from clearwing.scanning import VulnerabilityScanner

STRUTS = {"cve": "CVE-2017-5638"}
PROFTPD = {"cve": "CVE-2015-3306"}


@asynccontextmanager
async def http_server(handler):
    """Serve `handler` for every path on 127.0.0.1 and yield the port."""
    app = web.Application()
    app.router.add_route("*", "/{path:.*}", handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    try:
        yield runner.addresses[0][1]
    finally:
        await runner.cleanup()


@asynccontextmanager
async def line_server(banner: bytes, replies: list[bytes]):
    """Send `banner`, then answer each received line with the next reply.

    Once the replies run out the server closes the connection, which is how
    the Telnet test produces an empty read.
    """

    async def handle(reader, writer):
        if banner:
            writer.write(banner)
            await writer.drain()
        for reply in replies:
            await reader.readline()
            writer.write(reply)
            await writer.drain()
        await reader.readline()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    try:
        yield server.sockets[0].getsockname()[1]
    finally:
        server.close()
        await server.wait_closed()


async def always_200(request):
    return web.Response(text="<html>Welcome</html>")


async def reflect_content_type(request):
    """Echo the request's Content-Type header back without running anything."""
    return web.Response(text=request.headers.get("Content-Type", ""))


async def fake_vulnerable_struts(request):
    """Stand in for a vulnerable Struts app: run the injected arithmetic."""
    match = re.search(r"(\d+)\*(\d+)", request.headers.get("Content-Type", ""))
    if not match:
        return web.Response(text="no command")
    return web.Response(text=str(int(match.group(1)) * int(match.group(2))))


def basic_auth_site(username: str, password: str):
    expected = "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()

    async def handler(request):
        if request.headers.get("Authorization") == expected:
            return web.Response(text="private area")
        return web.Response(status=401, headers={"WWW-Authenticate": 'Basic realm="test"'})

    return handler


class TestStrutsNeedsCommandOutput:
    @pytest.mark.asyncio
    async def test_plain_200_is_not_success(self):
        async with http_server(always_200) as port:
            result = await RCEExploiter().exploit("127.0.0.1", {**STRUTS, "port": port})
        assert result["success"] is False
        assert "did not contain" in result["reason"]

    @pytest.mark.asyncio
    async def test_reflected_payload_is_not_success(self):
        async with http_server(reflect_content_type) as port:
            result = await RCEExploiter().exploit("127.0.0.1", {**STRUTS, "port": port})
        assert result["success"] is False

    @pytest.mark.asyncio
    async def test_real_command_output_is_success(self):
        async with http_server(fake_vulnerable_struts) as port:
            result = await RCEExploiter().exploit("127.0.0.1", {**STRUTS, "port": port})
        assert result["success"] is True
        assert result["evidence"]


class TestProftpdNeedsFinalReply:
    @pytest.mark.asyncio
    async def test_350_without_copy_confirmation_is_not_success(self):
        replies = [b"350 File or directory exists\r\n", b"550 Permission denied\r\n"]
        async with line_server(b"220 ProFTPD\r\n", replies) as port:
            result = await RCEExploiter().exploit("127.0.0.1", {**PROFTPD, "port": port})
        assert result["success"] is False
        assert "550" in result["reason"]

    @pytest.mark.asyncio
    async def test_350_then_250_is_success(self):
        replies = [b"350 File or directory exists\r\n", b"250 Copy successful\r\n"]
        async with line_server(b"220 ProFTPD\r\n", replies) as port:
            result = await RCEExploiter().exploit("127.0.0.1", {**PROFTPD, "port": port})
        assert result["success"] is True
        assert "250 Copy successful" in result["evidence"]
        assert "/tmp/passwd" in result["side_effects"]

    @pytest.mark.asyncio
    async def test_other_code_inside_a_multi_line_refusal_is_not_success(self):
        refusal = b"550-Copy refused\r\n250 this line is part of the refusal\r\n550 Denied\r\n"
        replies = [b"350 File or directory exists\r\n", refusal]
        async with line_server(b"220-Welcome\r\n220 ProFTPD\r\n", replies) as port:
            result = await RCEExploiter().exploit("127.0.0.1", {**PROFTPD, "port": port})
        assert result["success"] is False
        assert "550 Denied" in result["reason"]


class TestUnimplementedExploitsSayNotImplemented:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("cve", ["CVE-2017-0144", "CVE-2019-0708"])
    async def test_placeholder_exploit(self, cve):
        result = await RCEExploiter().exploit("127.0.0.1", {"cve": cve})
        assert result["success"] is False
        assert result["status"] == "not_implemented"

    def test_mod_copy_exploit_is_filed_under_its_own_cve(self):
        assert "ProFTPD" in RCEExploiter.EXPLOITS["CVE-2015-3306"]["name"]
        assert "CVE-2012-1823" not in RCEExploiter.EXPLOITS


class TestPrivescDoesNotInventOutput:
    @pytest.mark.asyncio
    async def test_linux_checks_are_not_reported_vulnerable(self):
        results = await PrivilegeEscalator().enumerate("127.0.0.1", "linux")
        assert results
        for check in results:
            assert check["vulnerable"] is False
            assert check["output"] is None
            assert check["status"] == "not_implemented"


class TestHttpBasicCracker:
    @pytest.mark.asyncio
    async def test_site_without_auth_is_not_cracked(self):
        async with http_server(always_200) as port:
            result = await PasswordCracker().crack("127.0.0.1", port, "HTTP", "admin")
        assert result["success"] is False
        assert "password" not in result
        assert "basic auth" in result["reason"]

    @pytest.mark.asyncio
    async def test_real_basic_auth_password_is_found(self):
        async with http_server(basic_auth_site("admin", "letmein")) as port:
            result = await PasswordCracker().crack("127.0.0.1", port, "HTTP", "admin")
        assert result["success"] is True
        assert result["password"] == "letmein"

    @pytest.mark.asyncio
    async def test_password_missing_from_wordlist_is_not_found(self):
        async with http_server(basic_auth_site("admin", "not-in-the-wordlist")) as port:
            result = await PasswordCracker().crack("127.0.0.1", port, "HTTP", "admin")
        assert result["success"] is False

    @pytest.mark.asyncio
    async def test_server_error_on_a_guess_is_not_a_password(self):
        async def overloaded(request):
            if "Authorization" in request.headers:
                return web.Response(status=503)
            return web.Response(status=401, headers={"WWW-Authenticate": 'Basic realm="test"'})

        async with http_server(overloaded) as port:
            result = await PasswordCracker().crack("127.0.0.1", port, "HTTP", "admin")
        assert result["success"] is False

    @pytest.mark.asyncio
    async def test_site_accepting_any_credentials_is_not_cracked(self):
        async def accepts_anything(request):
            if "Authorization" in request.headers:
                return web.Response(text="hello")
            return web.Response(status=401, headers={"WWW-Authenticate": 'Basic realm="test"'})

        async with http_server(accepts_anything) as port:
            result = await PasswordCracker().crack("127.0.0.1", port, "HTTP", "admin")
        assert result["success"] is False
        assert "password" not in result
        assert "random password" in result["reason"]

    @pytest.mark.asyncio
    async def test_bearer_site_is_not_tried(self):
        async def bearer_site(request):
            if request.path == "/login":
                return web.Response(text="please sign in")
            if "Authorization" in request.headers:
                raise web.HTTPFound("/login")
            return web.Response(status=401, headers={"WWW-Authenticate": "Bearer"})

        async with http_server(bearer_site) as port:
            result = await PasswordCracker().crack("127.0.0.1", port, "HTTP", "admin")
        assert result["success"] is False
        assert "basic auth" in result["reason"]

    @pytest.mark.asyncio
    async def test_redirect_to_a_login_page_is_not_a_password(self):
        async def redirects_attempts(request):
            if request.path == "/login":
                return web.Response(text="please sign in")
            if "Authorization" in request.headers:
                raise web.HTTPFound("/login")
            return web.Response(status=401, headers={"WWW-Authenticate": 'Basic realm="test"'})

        async with http_server(redirects_attempts) as port:
            result = await PasswordCracker().crack("127.0.0.1", port, "HTTP", "admin")
        assert result["success"] is False


class TestTelnetCracker:
    @pytest.mark.asyncio
    async def test_empty_reply_is_not_a_login(self):
        async with line_server(b"login: ", [b"Password: "]) as port:
            result = await PasswordCracker().crack("127.0.0.1", port, "TELNET", "admin", ["guess"])
        assert result["success"] is False

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "reply",
        [b"\r\n", b"Access denied\r\n", b"Login failed\r\n", b"password: "],
    )
    async def test_reply_without_a_shell_is_not_a_login(self, reply):
        async with line_server(b"login: ", [b"Password: ", reply]) as port:
            result = await PasswordCracker().crack("127.0.0.1", port, "TELNET", "admin", ["guess"])
        assert result["success"] is False

    @pytest.mark.asyncio
    async def test_failure_text_before_a_new_prompt_is_not_a_login(self):
        reply = b"Login incorrect\r\nhost login: "
        async with line_server(b"login: ", [b"Password: ", reply]) as port:
            result = await PasswordCracker().crack("127.0.0.1", port, "TELNET", "admin", ["guess"])
        assert result["success"] is False

    @pytest.mark.asyncio
    async def test_shell_prompt_is_a_login(self):
        async with line_server(b"login: ", [b"Password: ", b"Last login: today\r\n$ "]) as port:
            result = await PasswordCracker().crack("127.0.0.1", port, "TELNET", "admin", ["guess"])
        assert result["success"] is True


class TestVulnerabilityScannerLocalDb:
    @pytest.fixture
    def scanner(self):
        scanner = VulnerabilityScanner()
        scanner._query_nvd = AsyncMock(return_value=[])
        return scanner

    @pytest.mark.asyncio
    async def test_same_service_on_two_ports_keeps_both_ports(self, scanner):
        services = [{"port": 80, "service": "HTTP"}, {"port": 8000, "service": "HTTP"}]
        vulns = await scanner.scan("127.0.0.1", services)
        struts_rows = [v for v in vulns if v["cve"] == "CVE-2017-5638"]
        assert [v["port"] for v in struts_rows] == [80, 8000]
        assert len(vulns) == 2 * len(VulnerabilityScanner.VULNERABILITY_DB["HTTP"])

    @pytest.mark.asyncio
    async def test_scan_does_not_write_into_the_shared_db(self, scanner):
        await scanner.scan("127.0.0.1", [{"port": 8000, "service": "HTTP"}])
        for entries in VulnerabilityScanner.VULNERABILITY_DB.values():
            for entry in entries:
                assert "port" not in entry
                assert "service" not in entry

    def test_service_name_lookup_ignores_case(self, scanner):
        assert scanner._check_local_db("http") == scanner._check_local_db("HTTP")
        assert scanner._check_local_db("mysql")

    def test_unknown_version_is_unconfirmed(self, scanner):
        for vuln in scanner._check_local_db("SSH", None):
            assert vuln["version_matched"] is False
            assert vuln["confidence"] == "unconfirmed"

    def test_vulnerable_version_is_a_version_match(self, scanner):
        vulns = scanner._check_local_db("SSH", "2.0-OpenSSH_7.4")
        user_enum = [v for v in vulns if v["cve"] == "CVE-2018-15473"]
        assert len(user_enum) == 1
        assert user_enum[0]["version_matched"] is True

    def test_fixed_version_is_left_out(self, scanner):
        vulns = scanner._check_local_db("SSH", "2.0-OpenSSH_8.9p1")
        assert "CVE-2018-15473" not in [v["cve"] for v in vulns]

    def test_other_product_on_same_service_is_unconfirmed(self, scanner):
        vulns = scanner._check_local_db("SSH", "2.0-dropbear_2019.78")
        user_enum = [v for v in vulns if v["cve"] == "CVE-2018-15473"]
        assert user_enum[0]["version_matched"] is False

    @pytest.mark.asyncio
    async def test_version_that_is_not_a_string_does_not_abort_the_scan(self, scanner):
        vulns = await scanner.scan("127.0.0.1", [{"port": 22, "service": "SSH", "version": 7.4}])
        user_enum = [v for v in vulns if v["cve"] == "CVE-2018-15473"]
        assert user_enum[0]["version_matched"] is False

    @pytest.mark.asyncio
    async def test_nvd_rows_are_kept_for_every_port(self, scanner):
        async def one_nvd_row(service):
            return [{"cve": "CVE-2099-0001", "description": "from NVD", "cvss": 5.0}]

        scanner._query_nvd = one_nvd_row
        services = [{"port": 80, "service": "HTTP"}, {"port": 8000, "service": "HTTP"}]
        vulns = await scanner.scan("127.0.0.1", services)
        nvd_rows = [v for v in vulns if v["cve"] == "CVE-2099-0001"]
        assert [v["port"] for v in nvd_rows] == [80, 8000]

    def test_cve_descriptions_name_the_right_software(self, scanner):
        descriptions = {
            entry["cve"]: entry["description"]
            for entries in VulnerabilityScanner.VULNERABILITY_DB.values()
            for entry in entries
        }
        assert "information leak" in descriptions["CVE-2016-0777"]
        assert "overflow" not in descriptions["CVE-2016-0777"]
        assert "PHP" in descriptions["CVE-2012-1823"]
        ftp_cves = [e["cve"] for e in VulnerabilityScanner.VULNERABILITY_DB["FTP"]]
        assert "CVE-2012-1823" not in ftp_cves


class TestMetaToolsDoNotClaimWork:
    @pytest.mark.asyncio
    async def test_verify_remediation_is_not_verified_on_say_so(self):
        result = await verify_remediation.func(
            target="127.0.0.1", exploit_name="Apache Struts RCE", patch_applied=True
        )
        assert result["verified"] is False
        assert result["status"] == "unverified"
        assert "no re-test" in result["reason"]

    @pytest.mark.asyncio
    async def test_wargame_reports_not_implemented(self):
        result = await start_wargame_simulation.func(target="127.0.0.1")
        assert result["status"] == "not_implemented"
        assert "dashboard_url" not in result


class TestOperatorFindingsNeedEvidence:
    def _findings(self, exploit_results):
        state = MagicMock()
        state.values = {"vulnerabilities": [], "exploit_results": exploit_results}
        graph = MagicMock()
        graph.get_state.return_value = state
        operator = OperatorAgent(OperatorConfig(goals=["exploit"], target="127.0.0.1"))
        return operator._build_result(graph, {}, time.time(), "completed").findings

    def test_success_without_evidence_is_not_a_finding(self):
        assert self._findings([{"success": True, "cve": "CVE-2017-5638"}]) == []

    def test_not_implemented_result_is_not_a_finding(self):
        unconfirmed = {"success": False, "status": "not_implemented", "cve": "CVE-2017-0144"}
        assert self._findings([unconfirmed]) == []

    def test_confirmed_exploit_is_named_in_the_finding(self):
        confirmed = {
            "success": True,
            "cve": "CVE-2017-5638",
            "exploit_name": "Apache Struts RCE",
            "evidence": "response contained 123",
        }
        findings = self._findings([confirmed])
        assert len(findings) == 1
        assert findings[0]["severity"] == "critical"
        assert "Apache Struts RCE" in findings[0]["description"]
        assert "CVE-2017-5638" in findings[0]["description"]
        assert "?" not in findings[0]["description"]
        assert findings[0]["evidence"] == "response contained 123"

    def test_evidence_must_be_text(self):
        assert self._findings([{"success": True, "cve": "CVE-2017-5638", "evidence": True}]) == []
        assert self._findings([{"success": True, "cve": "CVE-2017-5638", "evidence": "  "}]) == []


class TestCicdRunnerFindingsNeedEvidence:
    def _findings(self, exploit_results):
        return CICDRunner(target="127.0.0.1")._collect_findings([], exploit_results)

    def test_success_without_evidence_is_not_a_finding(self):
        assert self._findings([{"success": True}]) == []

    def test_confirmed_exploit_is_named_and_carries_its_evidence(self):
        confirmed = {
            "success": True,
            "cve": "CVE-2017-5638",
            "exploit_name": "Apache Struts RCE",
            "evidence": "response contained 123",
        }
        findings = self._findings([confirmed])
        assert len(findings) == 1
        assert findings[0]["severity"] == "critical"
        assert findings[0]["description"] == "Exploited: Apache Struts RCE (CVE-2017-5638)"
        assert findings[0]["cve"] == "CVE-2017-5638"
        assert findings[0]["details"] == "response contained 123"


class TestReportsShowReasonAndEvidence:
    @pytest.fixture
    def scan_result(self):
        result = ScanResult(target="127.0.0.1")
        result.exploits = [
            {
                "success": True,
                "cve": "CVE-2017-5638",
                "exploit_name": "Apache Struts RCE",
                "message": "Struts exploit successful",
                "evidence": "the response contained 123456",
            },
            {
                "success": False,
                "cve": "CVE-2015-3306",
                "exploit_name": "ProFTPD mod_copy",
                "status": "skipped",
                "reason": "skipped because only the service name matched",
            },
        ]
        return result

    @pytest.mark.parametrize("report_format", ["text", "html", "markdown"])
    def test_report_prints_reason_and_evidence(self, scan_result, report_format):
        report = ReportGenerator().generate(scan_result, report_format)
        assert "skipped because only the service name matched" in report
        assert "the response contained 123456" in report

    def test_text_report_labels_a_skipped_exploit(self, scan_result):
        report = ReportGenerator().generate(scan_result, "text")
        assert "[SKIPPED] ProFTPD mod_copy" in report


class TestEngineOnlyFiresExploitsOnVersionMatches:
    async def _run_exploit_stage(self, vulnerabilities):
        """Run CoreEngine._exploit with a stand-in exploiter and return what it was asked."""
        attempted = []

        class RecordingExploiter:
            EXPLOITS = RCEExploiter.EXPLOITS

            async def exploit(self, target, vulnerability):
                attempted.append(vulnerability["cve"])
                return {
                    "success": True,
                    "cve": vulnerability["cve"],
                    "exploit_name": "stand-in",
                    "evidence": "stand-in evidence",
                }

        engine = CoreEngine()
        engine.scan_result = ScanResult(target="127.0.0.1")
        engine.scan_result.vulnerabilities = vulnerabilities
        with patch("clearwing.core.engine.RCEExploiter", RecordingExploiter):
            await engine._exploit("127.0.0.1", ScanConfig(target="127.0.0.1"))
        return attempted, engine.scan_result.exploits

    @pytest.mark.asyncio
    async def test_name_only_match_is_skipped_and_recorded(self):
        name_only = {"cve": "CVE-2015-3306", "port": 21, "service": "FTP", "version_matched": False}
        attempted, exploits = await self._run_exploit_stage([name_only])
        assert attempted == []
        assert len(exploits) == 1
        assert exploits[0]["success"] is False
        assert exploits[0]["status"] == "skipped"
        assert exploits[0]["cve"] == "CVE-2015-3306"
        assert "version" in exploits[0]["reason"]

    @pytest.mark.asyncio
    async def test_version_match_is_exploited(self):
        matched = {"cve": "CVE-2015-3306", "port": 21, "service": "FTP", "version_matched": True}
        attempted, exploits = await self._run_exploit_stage([matched])
        assert attempted == ["CVE-2015-3306"]
        assert exploits[0]["success"] is True

    @pytest.mark.asyncio
    async def test_cve_without_an_exploit_is_not_recorded(self):
        no_exploit = {"cve": "CVE-2018-15473", "port": 22, "version_matched": True}
        attempted, exploits = await self._run_exploit_stage([no_exploit])
        assert attempted == []
        assert exploits == []


def test_bundled_exploit_definitions_file_mod_copy_under_its_own_cve():
    import clearwing.core

    path = Path(clearwing.core.__file__).parent / "config_data" / "exploits.yaml"
    definitions = yaml.safe_load(path.read_text(encoding="utf-8"))["exploits"]
    cves = [definition["cve"] for definition in definitions.values()]
    assert "CVE-2015-3306" in cves
    assert "CVE-2012-1823" not in cves
