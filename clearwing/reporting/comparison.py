"""Compare stored observations without inferring remediation from absence."""

from typing import Any

from clearwing.findings.live_checks import evidence_label


def _index(findings: list[dict[str, Any]]) -> dict:
    indexed: dict[tuple, list[str]] = {}
    for finding in findings:
        # Keep descriptions in the identity for observations without a CVE.
        key = (
            finding["port"],
            finding["service"],
            finding["cve"],
            None if finding["cve"] else finding["description"],
        )
        indexed.setdefault(key, []).append(evidence_label(finding))
    return indexed


def compare_findings(before: list[dict], after: list[dict]) -> dict:
    left, right = _index(before), _index(after)
    groups: dict[str, list] = {"only_before": [], "both": [], "only_after": []}
    for key in sorted(left.keys() | right.keys(), key=repr):
        port, service, cve, description = key
        row = {"port": port, "service": service, "cve": cve, "description": description}
        for name, index in (("before", left), ("after", right)):
            if key in index:
                row[name] = ", ".join(sorted(index[key]))
        group = (
            "both"
            if key in left and key in right
            else "only_before"
            if key in left
            else "only_after"
        )
        groups[group].append(row)
    return groups
