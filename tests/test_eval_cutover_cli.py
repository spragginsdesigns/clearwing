"""CLI tests for running a tiered campaign."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from clearwing.eval.sourcehunt import (
    AblationArm,
    AblationLevel,
    GroundTruthManifest,
    RunObservation,
    StageFunnel,
    build_ablation_plan,
)
from clearwing.ui.cli import CLI

GROUND_TRUTH = Path(__file__).parents[1] / "evaluations" / "sourcehunt_ground_truth.yaml"
PYTHON_CASE = "praisonai-a2a-eval-injection"


def _run_cli(*arguments: str) -> int:
    """Run the real command line and return its exit status."""

    try:
        CLI().run(["eval", *arguments])
    except SystemExit as exc:
        return int(exc.code or 0)
    return 0


def _campaign(tmp_path, monkeypatch, *flags: str, models=("small", "large")) -> tuple[int, dict]:
    """Run a one-case campaign; return the exit status and each tier's endpoint."""

    import clearwing.eval.sourcehunt as sourcehunt_eval
    import clearwing.providers as providers

    manifest = GroundTruthManifest.load(GROUND_TRUTH)
    plan = build_ablation_plan(
        GroundTruthManifest(cases=[manifest.case(PYTHON_CASE)]),
        [
            AblationArm(flow="proof", model_tier=tier, model=model)
            for tier, model in zip(("local", "frontier"), models, strict=True)
        ],
        levels=[AblationLevel.REPOSITORY],
    )
    plan.write(tmp_path / "plan.json")
    endpoints: dict = {}

    async def fake_run(spec, _case, *, provider_manager, **_kwargs):
        endpoints[spec.model_tier] = (provider_manager.model, provider_manager.base_url)
        return RunObservation(
            run_id=spec.id,
            context_id=spec.context_id,
            case_id=spec.case_id,
            flow=spec.flow,
            model_tier=spec.model_tier,
            model=spec.model,
            level=spec.level,
            replicate=spec.replicate,
            session_dir="unused",
            status="completed",
            funnel=StageFunnel(),
        )

    monkeypatch.setattr(sourcehunt_eval, "execute_sourcehunt_run", fake_run)
    monkeypatch.setattr(providers.ProviderManager, "for_endpoint", lambda endpoint: endpoint)
    status = _run_cli(
        "sourcehunt-run",
        *("--plan", str(tmp_path / "plan.json")),
        *("--ground-truth", str(GROUND_TRUTH)),
        *("--checkout", f"{PYTHON_CASE}={tmp_path}"),
        *("--output-dir", str(tmp_path / "sessions")),
        *("--checkpoint", str(tmp_path / "observations.json")),
        *("--budget-per-run", "1"),
        *flags,
    )
    return status, endpoints


LOCAL = "http://localhost:8000/v1"
FRONTIER = "https://frontier.example/v1"
GATEWAY = "https://gateway.example/v1"


@pytest.mark.parametrize(
    ("flags", "local_url", "frontier_url"),
    [
        (["--base-url", GATEWAY], GATEWAY, GATEWAY),
        (["--local-base-url", LOCAL, "--frontier-base-url", FRONTIER], LOCAL, FRONTIER),
        (["--base-url", GATEWAY, "--local-base-url", LOCAL], LOCAL, GATEWAY),
        (["--base-url", GATEWAY, "--frontier-base-url", FRONTIER], GATEWAY, FRONTIER),
        # No URL means Anthropic, which is a frontier provider.
        (["--local-base-url", LOCAL], LOCAL, None),
    ],
)
def test_each_model_tier_uses_its_own_endpoint(
    tmp_path, monkeypatch, flags, local_url, frontier_url
) -> None:
    status, endpoints = _campaign(tmp_path, monkeypatch, *flags)

    assert status == 0
    assert endpoints == {"local": ("small", local_url), "frontier": ("large", frontier_url)}


def test_tiers_sharing_a_model_name_do_not_share_an_endpoint(tmp_path, monkeypatch) -> None:
    status, endpoints = _campaign(
        tmp_path,
        monkeypatch,
        *("--local-base-url", LOCAL, "--frontier-base-url", FRONTIER),
        models=("same", "same"),
    )

    assert status == 0
    assert endpoints == {"local": ("same", LOCAL), "frontier": ("same", FRONTIER)}


def test_frontier_url_alone_does_not_send_the_local_model_to_anthropic(
    tmp_path, monkeypatch, capsys
) -> None:
    status, endpoints = _campaign(tmp_path, monkeypatch, "--frontier-base-url", FRONTIER)

    assert status == 1
    assert endpoints == {}
    assert "--local-base-url" in capsys.readouterr().out
