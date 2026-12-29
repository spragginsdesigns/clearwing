"""Restrict the existing SourceHunt wrapper to one isolated, quick review."""

from __future__ import annotations

import json
import sys
from contextlib import redirect_stdout
from pathlib import Path

from clearwing.agent.tools.meta.sourcehunt_tools import hunt_source_code, list_sourcehunt_findings
from clearwing.providers import ProviderManager, install_runtime_routing, resolve_llm_endpoint


def main() -> None:
    provider, model, cents = sys.argv[1:]
    budget = int(cents) / 100
    with sys.stdin as credential:
        key = credential.read().strip()
    if budget <= 0 or not key or "$" in key or any(c.isspace() for c in key):
        raise ValueError("Invalid SourceHunt approval")
    # Fixed direct providers. No configurable gateways, OAuth lookup or key in argv/env.
    urls = {"anthropic": None, "openai": "https://api.openai.com/v1"}
    install_runtime_routing(
        {
            "provider": {
                "base_url": urls[provider],
                "model": model,
                "api_key": key,
            }
        }
    )
    endpoint = resolve_llm_endpoint(config_provider={})
    if endpoint.api_key != key or endpoint.base_url != urls[provider]:
        raise ValueError("Unexpected provider configuration")
    # Some model aliases select a different ranker. Never widen the approval.
    if ProviderManager.for_endpoint(endpoint)._endpoint_for_task("ranker").model != model:
        raise ValueError("Unapproved model substitution")
    with redirect_stdout(sys.stderr):
        summary = hunt_source_code.invoke(
            {
                "repo_url_or_path": str(Path.cwd() / "source"),
                "output_dir": str(Path.cwd() / "reports"),
                "depth": "quick",
                "budget_usd": budget,
            }
        )
        if not summary.startswith("Source hunt complete"):
            raise RuntimeError("SourceHunt failed")
        findings = list_sourcehunt_findings.invoke({})
    json.dump(findings, sys.stdout)


if __name__ == "__main__":
    main()
