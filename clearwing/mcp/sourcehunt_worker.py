"""Restrict the existing SourceHunt wrapper to one isolated, approved review."""

from __future__ import annotations

import json
import os
import sys
import threading
from contextlib import redirect_stdout
from dataclasses import asdict
from pathlib import Path

from clearwing.agent.tools.meta.sourcehunt_tools import _RECENT_SESSIONS, hunt_source_code
from clearwing.mcp.sourcehunt_access import TIME_LIMIT
from clearwing.providers import ProviderManager, install_runtime_routing, resolve_llm_endpoint
from clearwing.sandbox.registry import ContainerRegistry


def _stop() -> None:
    """End the process at its time limit without leaving containers running."""
    registry = ContainerRegistry.get()
    # A hunter that loses its container may start another one, so check again.
    while registry.active_count:
        registry._cleanup_all()
    os._exit(1)


def main() -> None:
    provider, model, cents, depth = sys.argv[1:]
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
    limit = threading.Timer(TIME_LIMIT[depth], _stop)
    limit.daemon = True
    limit.start()
    try:
        with redirect_stdout(sys.stderr):
            summary = hunt_source_code.invoke(
                {
                    "repo_url_or_path": str(Path.cwd() / "source"),
                    "output_dir": str(Path.cwd() / "reports"),
                    "depth": depth,
                    "budget_usd": budget,
                }
            )
            if not _RECENT_SESSIONS:
                raise RuntimeError(summary)
            session = _RECENT_SESSIONS.popitem()[1]
    finally:
        limit.cancel()
    findings = [asdict(finding) for finding in session["findings"]]
    json.dump({"findings": findings, "problems": session["problems"]}, sys.stdout, default=str)


if __name__ == "__main__":
    main()
