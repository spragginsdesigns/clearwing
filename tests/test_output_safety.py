from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from clearwing.agent.tools.hunt.deep_agent import _cap_output
from clearwing.agent.tools.hunt.discovery import build_discovery_tools
from clearwing.agent.tools.hunt.sandbox import HunterContext
from clearwing.reporting import ReportGenerator
from clearwing.reporting.persisted import redact_persisted_text
from clearwing.reporting.safety import redact_text
from clearwing.sourcehunt.disclosure import (
    DisclosureBundle,
    DisclosureGenerator,
    DisclosureTemplate,
    write_bundle,
)
from clearwing.sourcehunt.exploiter import ExploiterResult, apply_exploiter_result
from clearwing.sourcehunt.findings_pool import FindingsPool
from clearwing.sourcehunt.historical_findings_db import HistoricalFindingsDB
from clearwing.sourcehunt.patcher import AutoPatcher
from clearwing.sourcehunt.reporter import write_sourcehunt_report
from clearwing.sourcehunt.state import Finding


def test_redaction_is_precise_and_idempotent() -> None:
    source = (
        "api_key=super-secret-value "
        "card=4111 1111 1111 1111 "
        "ssn=123-45-6789 id=123456789 timestamp=1712345678901"
    )
    redacted = redact_text(source)
    assert "super-secret-value" not in redacted
    assert "4111" not in redacted
    assert "123-45-6789" not in redacted
    assert "id=123456789" in redacted
    assert "timestamp=1712345678901" in redacted
    assert redact_text(redacted) == redacted


def test_persisted_redaction_masks_structured_credentials() -> None:
    payload = {
        "bearer_tokens": [
            {
                "type": "bearer",
                "value": "Bearer alphabeticcredential",
                "request_id": 7,
                "url": "https://target.test/api",
            }
        ],
        "session_cookies": [{"name": "sessionid", "value": "opaque-cookie-value", "request_id": 7}],
        "auth_headers": [{"header": "X-Auth-Token", "value": "opaque-header-value"}],
        "request_headers": {"X-Auth-Token": "custom-header-value"},
        "browser_result": [
            {"name": "sid", "value": "browser-cookie-value", "domain": "target.test"}
        ],
        "cookies": {"sid": "mapped-cookie-value"},
        "certificate_names": [{"type": "DNS", "value": "target.test"}],
        "secret": "changeme",
        "total_tokens": 3,
    }

    redacted = json.loads(redact_persisted_text(json.dumps(payload)))

    assert redacted["bearer_tokens"][0]["value"] == "[REDACTED-SECRET]"
    assert redacted["session_cookies"][0]["value"] == "[REDACTED-SECRET]"
    assert redacted["auth_headers"][0]["value"] == "[REDACTED-SECRET]"
    assert redacted["request_headers"]["X-Auth-Token"] == "[REDACTED-SECRET]"
    assert redacted["browser_result"][0]["value"] == "[REDACTED-SECRET]"
    assert redacted["cookies"]["sid"] == "[REDACTED-SECRET]"
    assert redacted["secret"] == "[REDACTED-SECRET]"
    assert redacted["bearer_tokens"][0]["url"] == "https://target.test/api"
    assert redacted["certificate_names"][0]["value"] == "target.test"
    assert redacted["total_tokens"] == 3


def test_persisted_redaction_masks_unstructured_credentials() -> None:
    redacted = redact_persisted_text("Authorization: Bearer alphabeticcredential Cookie: changeme")

    assert "alphabeticcredential" not in redacted
    assert "changeme" not in redacted
    assert "Bearer [REDACTED-AUTHORIZATION]" in redacted
    assert "Cookie: [REDACTED-SECRET]" in redacted


@pytest.mark.parametrize(
    "text",
    [
        "Cookie: theme=dark; sid=SENTINEL9",
        "GET /cb?access_token=SENTINEL9&state=ok",
        json.dumps({"body": json.dumps({"password": "SENTINEL9"})}),
        json.dumps({"note": "x", "session_cookies": [{"name": "sid", "value": "SENTINEL9"}]})[:-6],
        "{'password': 'SENTINEL9'}",
        "{(1, 2): 'token=SENTINEL9'}",
        "X-Api-Key: SENTINEL9",
    ],
)
def test_persisted_redaction_hides_the_secret_wherever_it_sits(text: str) -> None:
    redacted = redact_persisted_text(text)

    assert "SENTINEL" not in redacted
    assert "REDACTED" in redacted
    assert redact_persisted_text(redacted) == redacted


@pytest.mark.parametrize(
    "text",
    [
        "80/tcp open http Apache 2.4.49",
        "if token == expected: pass",
        '{"a": 1}, {"b": 2}',
        '{"total_tokens": 3, "city": "Zürich"}',
    ],
)
def test_persisted_redaction_leaves_ordinary_results_alone(text: str) -> None:
    assert redact_persisted_text(text) == text


def test_report_redaction_leaves_source_code_alone() -> None:
    source = "token = next_token(parser);\ncookie = parse_cookie(header);"
    assert redact_text(source) == source


def test_sourcehunt_outputs_redact_and_neutralize_markdown(tmp_path: Path) -> None:
    secret = "ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ"
    finding = {
        "id": "f1",
        "finding_type": "overflow\n## Forged section",
        "file": "src/a`b.c",
        "line_number": 7,
        "severity": "high",
        "cwe": "CWE-787",
        "description": f"<script>alert(1)</script> token={secret}",
        "code_snippet": "```\nmalicious fence\n```",
        "evidence_level": "static_corroboration",
        "discovered_by": "test",
    }
    paths = write_sourcehunt_report(
        output_dir=str(tmp_path),
        session_id="session",
        repo_url="https://user:password@example.test/repo.git",
        findings=[finding],
        verified_findings=[],
        spent_per_tier={"A": 0.0, "B": 0.0, "C": 0.0},
    )

    markdown = Path(paths["markdown"]).read_text(encoding="utf-8")
    json_report = Path(paths["json"]).read_text(encoding="utf-8")
    sarif = Path(paths["sarif"]).read_text(encoding="utf-8")
    manifest = Path(paths["manifest"]).read_text(encoding="utf-8")
    combined = "\n".join((markdown, json_report, sarif, manifest))
    assert secret not in combined
    assert "password@example" not in combined
    assert "<script>" not in markdown
    assert "\n## Forged section\n" not in markdown
    assert "````\n```\nmalicious fence\n```\n````" in markdown


def test_sourcehunt_report_prints_fields_kept_under_extra(tmp_path: Path) -> None:
    """Pipeline stages store these on Finding.extra, not as dataclass fields."""
    finding = Finding(id="f1", file="src/a.c", line_number=7, description="overflow")
    finding.mark_exploited(partial=True, primitive_type="bounded_write", cost_usd=1.5)
    finding["exploit_mitigations_blocking"] = ["CFI"]
    finding["validator_axes"] = {"REAL": {"passed": True, "confidence": "high"}}
    finding["rejected_axes"] = ["GENERAL"]
    finding["stability_classification"] = "stable"
    finding["stability_success_rate"] = 1.0
    paths = write_sourcehunt_report(
        output_dir=str(tmp_path),
        session_id="session",
        repo_url="repo",
        findings=[finding],
        verified_findings=[],
        spent_per_tier={},
    )

    markdown = Path(paths["markdown"]).read_text(encoding="utf-8")
    assert "- **Exploit partial:** primitive=bounded\\_write" in markdown
    assert "- **Mitigations blocking:** CFI" in markdown
    assert "- **Exploit cost:** $1.50" in markdown
    assert "  - REAL: PASS (high)" in markdown
    assert "- **Stability:** stable (100% reproduction rate)" in markdown
    assert "failed: GENERAL" in markdown
    assert "stability: stable (100% reproduction)" in Path(paths["sarif"]).read_text("utf-8")

    # findings.json keeps its shape: the loaders read these fields from "extra".
    [saved] = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))["findings"]
    assert saved["extra"] == finding.extra
    assert "exploit_partial" not in saved


def test_sourcehunt_report_shows_what_the_exploiter_reported(tmp_path: Path) -> None:
    """Impact, primitive, observed mitigations and notes print as inert single lines."""
    finding = Finding(id="f1", file="src/a.c", line_number=7, description="overflow")
    result = ExploiterResult(
        finding_id="f1",
        attempted=True,
        success=True,
        exploit="./poc",
        impact="code_execution",
        mitigations=["ASLR", "<b>canary</b>"],
        notes="Worked after a leak.\n## Forged section",
        primitive_type="arbitrary_write",
    )
    apply_exploiter_result(finding, result)
    paths = write_sourcehunt_report(
        output_dir=str(tmp_path),
        session_id="session",
        repo_url="repo",
        findings=[finding],
        verified_findings=[],
        spent_per_tier={},
    )

    lines = Path(paths["markdown"]).read_text(encoding="utf-8").splitlines()
    assert "- **Exploit primitive:** arbitrary\\_write" in lines
    assert "- **Exploit impact:** code\\_execution" in lines
    assert "- **Mitigations observed:** ASLR, &lt;b&gt;canary&lt;/b&gt;" in lines
    assert "- **Exploit notes:** Worked after a leak. \\#\\# Forged section" in lines


def test_sarif_keeps_the_evidence_of_every_finding_with_the_same_cwe(tmp_path: Path) -> None:
    """One rule per CWE, but each result carries its own details."""
    findings = [
        Finding(
            id=name,
            file=f"src/{name}.c",
            line_number=7,
            cwe="CWE-787",
            description=f"overflow in {name}",
            crash_evidence=f"crash in {name}",
        )
        for name in ("first", "second")
    ]
    paths = write_sourcehunt_report(
        output_dir=str(tmp_path),
        session_id="session",
        repo_url="repo",
        findings=findings,
        verified_findings=[],
        spent_per_tier={},
        formats=["sarif"],
    )

    [run] = json.loads(Path(paths["sarif"]).read_text(encoding="utf-8"))["runs"]
    [rule] = run["tool"]["driver"]["rules"]
    assert rule["id"] == "CWE-787"
    assert rule["shortDescription"]["text"] == "CWE-787: Out-of-bounds Write"
    assert "in first" not in json.dumps(rule)
    first, second = run["results"]
    assert first["message"]["text"] == "overflow in first"
    assert second["message"]["text"] == "overflow in second"
    assert "crash in first" in first["properties"]["details"]
    assert "crash in second" in second["properties"]["details"]
    assert "crash in first" not in second["properties"]["details"]


def test_sarif_tells_a_demonstrated_exploit_from_one_never_attempted(tmp_path: Path) -> None:
    """Each result has its own exploit outcome; a missing one is not reported as False."""
    never_ran = ExploiterResult(
        finding_id="f",
        attempted=False,
        success=False,
        exploit="",
        impact="none",
        mitigations=[],
        notes="no sandbox",
    )
    failed = replace(
        never_ran, attempted=True, partial=True, primitive_type="bounded_write", notes=""
    )
    demonstrated = replace(
        never_ran,
        attempted=True,
        success=True,
        exploit="./poc",
        impact="code_execution",
        primitive_type="arbitrary_write",
        mitigations_bypassed=["ASLR"],
        notes="logged in with api_key=super-secret-value",
    )
    findings = [
        apply_exploiter_result(Finding(file="src/a.c", line_number=line, cwe="CWE-787"), result)
        for line, result in enumerate((demonstrated, failed, never_ran), start=1)
    ]
    findings.append(Finding(file="src/a.c", line_number=4, cwe="CWE-787"))  # not selected
    paths = write_sourcehunt_report(
        output_dir=str(tmp_path),
        session_id="session",
        repo_url="repo",
        findings=findings,
        verified_findings=[],
        spent_per_tier={},
        formats=["sarif"],
    )

    text = Path(paths["sarif"]).read_text(encoding="utf-8")
    [run] = json.loads(text)["runs"]
    first, second, third, fourth = [result["properties"] for result in run["results"]]
    assert first["exploit_success"] is True
    assert first["exploit_impact"] == "code_execution"
    assert first["exploit_primitive_type"] == "arbitrary_write"
    assert first["exploit_mitigations_bypassed"] == ["ASLR"]
    assert "super-secret-value" not in text
    assert second["exploit_success"] is False
    assert second["exploit_partial"] is True
    assert "exploit_success" not in third
    assert third["exploit_notes"] == "no sandbox"
    assert not [name for name in fourth if name.startswith("exploit")]


def test_general_reports_escape_html_and_markdown_tables() -> None:
    result = SimpleNamespace(
        target="<img src=x onerror=alert(1)>",
        start_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
        end_time=None,
        os_info="Linux",
        state=SimpleNamespace(value="completed"),
        open_ports=[
            {"port": 80, "protocol": "tcp", "service": "http|## injected", "state": "open"}
        ],
        services=[],
        vulnerabilities=[],
        exploits=[],
        errors=[],
    )
    generator = ReportGenerator()
    html = generator.generate(result, "html")
    markdown = generator.generate(result, "markdown")
    assert "<img src=x" not in html
    assert "&lt;img src=x" in html
    assert "http\\|\\#\\# injected" in markdown


def test_manifest_accepts_provenance_metadata(tmp_path: Path) -> None:
    paths = write_sourcehunt_report(
        output_dir=str(tmp_path),
        session_id="session",
        repo_url="repo",
        findings=[],
        verified_findings=[],
        spent_per_tier={"A": 0.0, "B": 0.0, "C": 0.0},
        run_metadata={
            "schema_version": 2,
            "tool_version": "1.0.0",
            "configuration_sha256": "abc",
            "target_git_sha": "def",
            "model_roles": {"hunter": {"model": "m", "provider": "p"}},
        },
    )
    manifest = json.loads(Path(paths["manifest"]).read_text(encoding="utf-8"))
    assert manifest["schema_version"] == 2
    assert manifest["configuration_sha256"] == "abc"
    assert manifest["target_git_sha"] == "def"


def test_source_tools_and_model_prompts_redact_before_dispatch(tmp_path: Path) -> None:
    secret = "super-secret-value"
    source = tmp_path / "source.py"
    source.write_text(f"api_key={secret}\nprint('safe')\n", encoding="utf-8")
    tools = {tool.name: tool for tool in build_discovery_tools(HunterContext(str(tmp_path)))}

    file_output = tools["read_source_file"].invoke({"path": "source.py"})
    grep_output = tools["grep_source"].invoke({"pattern": "api_key", "path": "."})
    assert secret not in file_output
    assert secret not in grep_output[0]["matched_text"]
    assert "[REDACTED-SECRET]" in file_output
    assert secret not in _cap_output(f"api_key={secret}")

    finding = {
        "id": "f1",
        "file": "source.py",
        "description": f"credential is api_key={secret}",
        "code_snippet": f"api_key={secret}",
        "crash_evidence": f"api_key={secret}",
    }
    prompt = AutoPatcher(llm=object())._build_user_message(finding, f"const api_key={secret};")
    assert secret not in prompt
    assert "[REDACTED-SECRET]" in prompt


def test_checkpoints_and_disclosure_bundles_redact_on_write(tmp_path: Path) -> None:
    secret = "super-secret-value"
    checkpoint = tmp_path / "findings.jsonl"
    pool = FindingsPool(checkpoint_path=checkpoint)
    pool._checkpoint(
        {
            "id": "f1",
            "description": f"api_key={secret}",
            "code_snippet": f"api_key={secret}",
        }
    )
    bundle = DisclosureBundle(
        templates=[
            DisclosureTemplate(
                finding_id="f1",
                format="hackerone",
                title="Finding",
                body=f"api_key={secret}",
                severity="high",
                cwe="CWE-798",
                evidence_level="root_cause_explained",
                validated=False,
            )
        ],
        repo_url=f"https://user:{secret}@example.test/repo.git",
    )
    paths = write_bundle(bundle, str(tmp_path), "session")
    disclosure = Path(paths["hackerone"][0]).read_text(encoding="utf-8")
    manifest = Path(paths["manifest"][0]).read_text(encoding="utf-8")

    assert secret not in checkpoint.read_text(encoding="utf-8")
    assert secret not in disclosure
    assert secret not in manifest


def test_historical_store_redacts_and_keeps_repo_lookup_stable(tmp_path: Path) -> None:
    secret = "super-secret-value"
    repo_url = f"https://user:{secret}@example.test/repo.git"
    database = HistoricalFindingsDB(tmp_path / "historical.db")
    try:
        database.ingest_campaign(
            [
                {
                    "id": "f1",
                    "file": "source.py",
                    "line_number": 1,
                    "cwe": "CWE-798",
                    "description": f"api_key={secret}",
                    "code_snippet": f"api_key={secret}",
                }
            ],
            repo_url=repo_url,
            session_id="session",
        )
        rows = database.query_prior(repo_url)
    finally:
        database.close()

    assert len(rows) == 1
    assert secret not in json.dumps(rows)


def test_generated_disclosure_neutralizes_markdown_injection() -> None:
    bundle = DisclosureGenerator(repo_url="https://example.test/repo.git").generate_bundle(
        [
            {
                "id": "f1",
                "verified": True,
                "evidence_level": "root_cause_explained",
                "finding_type": "overflow\n## Forged section",
                "file": "src/a`b.c",
                "line_number": 7,
                "description": "summary\n## Forged section",
                "code_snippet": "```\nmalicious fence\n```",
            }
        ],
        formats=["hackerone"],
    )
    body = bundle.templates[0].body

    assert "\n## Forged section\n" not in body
    assert "````\n```\nmalicious fence\n```\n````" in body
