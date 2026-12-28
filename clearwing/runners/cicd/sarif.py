from __future__ import annotations

import re
from typing import Any

# Names of the CWEs that Clearwing's own analyzers and prompts use. A model can
# report any other CWE: its rule then has the ID and the MITRE link, but no name.
_CWE_NAMES = {
    "22": "Path Traversal",
    "74": "Injection",
    "77": "Command Injection",
    "78": "OS Command Injection",
    "79": "Cross-site Scripting",
    "89": "SQL Injection",
    "94": "Code Injection",
    "95": "Eval Injection",
    "98": "PHP Remote File Inclusion",
    "119": "Improper Restriction of Operations within the Bounds of a Memory Buffer",
    "120": "Classic Buffer Overflow",
    "121": "Stack-based Buffer Overflow",
    "122": "Heap-based Buffer Overflow",
    "125": "Out-of-bounds Read",
    "134": "Use of Externally-Controlled Format String",
    "190": "Integer Overflow or Wraparound",
    "191": "Integer Underflow",
    "193": "Off-by-one Error",
    "200": "Exposure of Sensitive Information to an Unauthorized Actor",
    "208": "Observable Timing Discrepancy",
    "287": "Improper Authentication",
    "295": "Improper Certificate Validation",
    "306": "Missing Authentication for Critical Function",
    "311": "Missing Encryption of Sensitive Data",
    "323": "Reusing a Nonce, Key Pair in Encryption",
    "325": "Missing Cryptographic Step",
    "326": "Inadequate Encryption Strength",
    "327": "Use of a Broken or Risky Cryptographic Algorithm",
    "328": "Use of Weak Hash",
    "330": "Use of Insufficiently Random Values",
    "338": "Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)",
    "347": "Improper Verification of Cryptographic Signature",
    "352": "Cross-Site Request Forgery (CSRF)",
    "354": "Improper Validation of Integrity Check Value",
    "362": "Race Condition",
    "366": "Race Condition within a Thread",
    "367": "Time-of-check Time-of-use (TOCTOU) Race Condition",
    "401": "Missing Release of Memory after Effective Lifetime",
    "415": "Double Free",
    "416": "Use After Free",
    "421": "Race Condition During Access to Alternate Channel",
    "476": "NULL Pointer Dereference",
    "489": "Active Debug Code",
    "502": "Deserialization of Untrusted Data",
    "532": "Insertion of Sensitive Information into Log File",
    "601": "Open Redirect",
    "617": "Reachable Assertion",
    "639": "Authorization Bypass Through User-Controlled Key",
    "787": "Out-of-bounds Write",
    "798": "Use of Hard-coded Credentials",
    "843": "Type Confusion",
    "862": "Missing Authorization",
    "915": "Improperly Controlled Modification of Dynamically-Determined Object Attributes",
    "916": "Use of Password Hash With Insufficient Computational Effort",
    "918": "Server-Side Request Forgery (SSRF)",
    "942": "Permissive Cross-domain Policy with Untrusted Domains",
    "1336": "Improper Neutralization of Special Elements Used in a Template Engine",
}


def _cwe_rule(rule_id: str) -> dict[str, Any] | None:
    """Describe the weakness class, or return None if the ID names no CWE.

    Every finding with the same CWE shares this rule, so it must not quote one of
    them. GitHub code scanning requires both descriptions and the help text.
    """
    match = re.search(r"\bCWE-0*(\d+)\b", rule_id, re.IGNORECASE)
    if match is None:
        return None
    number = match[1]
    name = _CWE_NAMES.get(number)
    title = f"CWE-{number}: {name}" if name else f"CWE-{number}"
    url = f"https://cwe.mitre.org/data/definitions/{number}.html"
    return {
        "id": rule_id,
        "shortDescription": {"text": title},
        "fullDescription": {
            "text": f"Weakness class {title}. Each result describes its own finding."
        },
        "helpUri": url,
        "help": {"text": f"See {url} for the definition, examples and mitigations."},
    }


class SARIFGenerator:
    """Generate SARIF v2.1.0 output for GitHub Security tab integration."""

    SEVERITY_MAP: dict[str, str] = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }

    def generate(
        self,
        findings: list[dict[str, Any]],
        target: str,
        tool_name: str = "clearwing",
    ) -> dict[str, Any]:
        """Convert findings to SARIF v2.1.0 format.

        Each finding becomes a result with:
        - ruleId from CVE or generated ID
        - level: error/warning/note based on severity
        - message with description
        - locations (target info)
        - properties: the finding's own properties, plus its details

        Args:
            findings: List of finding dicts with keys description, severity,
                      cve (optional), details (optional), and properties
                      (optional dict, copied to the result's properties).
            target: The scan target (URL or IP).
            tool_name: Name of the tool producing the report.

        Returns:
            A SARIF v2.1.0 compliant dictionary.
        """
        rules: list[dict[str, Any]] = []
        results: list[dict[str, Any]] = []
        seen_rule_ids: set[str] = set()

        for idx, finding in enumerate(findings):
            rule_id = finding.get("cve") or f"VULN-{idx + 1:04d}"
            severity = (finding.get("severity") or "info").lower()
            level = self.SEVERITY_MAP.get(severity, "note")
            description = finding.get("description", "No description provided")
            details = finding.get("details", "")

            if rule_id not in seen_rule_ids:
                rule = _cwe_rule(rule_id)
                if rule is None:
                    rule = {"id": rule_id, "shortDescription": {"text": description}}
                    if details:
                        rule["fullDescription"] = {"text": details}
                rules.append(rule)
                seen_rule_ids.add(rule_id)

            physical: dict[str, Any] = {
                "artifactLocation": {
                    "uri": finding.get("file") or target,
                }
            }
            if "line_number" in finding and finding["line_number"]:
                region: dict[str, Any] = {"startLine": int(finding["line_number"])}
                end_line = finding.get("end_line")
                if end_line:
                    region["endLine"] = int(end_line)
                physical["region"] = region

            result: dict[str, Any] = {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": description},
                "locations": [{"physicalLocation": physical}],
            }
            properties = dict(finding.get("properties") or {})
            if details:
                # The rule is shared by every finding with this ID, so each
                # result keeps its own details.
                properties["details"] = details
            if properties:
                result["properties"] = properties
            results.append(result)

        sarif: dict[str, Any] = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": tool_name,
                            "version": "1.0.0",
                            "rules": rules,
                        }
                    },
                    "results": results,
                }
            ],
        }
        return sarif
