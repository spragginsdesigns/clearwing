from typing import Any

from clearwing.agent.tooling import tool

from ....reporting.remediation.generator import RemediationGenerator


@tool
def generate_remediation_patch(
    vuln_type: str, cve: str | None = None, description: str = ""
) -> dict[str, Any]:
    """Generate a remediation patch (code or config) for a vulnerability.

    Args:
        vuln_type: Type of vulnerability (e.g., 'sql_injection', 'xss').
        cve: CVE ID (optional).
        description: Description of the vulnerability.

    Returns:
        Remediation advice including a suggested patch.
    """
    generator = RemediationGenerator()
    advice = (
        generator.get_advice_for_cve(cve, description) if cve else generator.get_advice(vuln_type)
    )

    if not advice:
        return {"error": f"No remediation advice found for {vuln_type}."}

    return {
        "title": advice.title,
        "severity": advice.severity,
        "description": advice.description,
        "recommendation": advice.recommendation,
        "code_fix": advice.code_fix,
        "config_fix": advice.config_fix,
        "effort": advice.effort,
    }


@tool
async def verify_remediation(
    target: str, exploit_name: str, patch_applied: bool = False
) -> dict[str, Any]:
    """Record that a patch was applied. Does NOT re-test the target.

    This tool cannot re-run an exploit, so it never reports a remediation as
    verified. To verify a fix, re-run the original exploit (for example with
    `exploit_vulnerability`, which asks for approval) and compare the result
    with the one from before the patch.

    Args:
        target: Target IP address.
        exploit_name: Name of the exploit the patch is meant to stop.
        patch_applied: Whether the patch was already applied to the target.

    Returns:
        Dict with "verified" (always False) and a "status" of "unverified",
        or "error" when the patch has not been applied yet.
    """
    if not patch_applied:
        return {"status": "error", "message": "Please apply the patch before verification."}

    return {
        "status": "unverified",
        "verified": False,
        "message": (
            f"Unverified: the patch was reported as applied to {target}, but no re-test of "
            f"'{exploit_name}' was run. Re-run the exploit to confirm it no longer works."
        ),
    }


def get_remediation_tools() -> list:
    return [generate_remediation_patch, verify_remediation]
