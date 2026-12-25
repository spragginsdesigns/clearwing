"""CLI tests for running a tiered campaign and deciding the cutover gate."""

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


def _group(flow: str, tier: str, **values) -> dict:
    """One baseline group: ten runs, and by default five hits and no false alarms."""

    hits = values.pop("hits", 5)
    false_alarms = values.pop("false_alarms", 0)
    return {
        "flow": flow,
        "model_tier": tier,
        "model": f"{tier}-model",
        "level": 1,
        "runs": 10,
        "true_positives": hits,
        "false_positives": false_alarms,
        "false_negatives": 10 - hits,
        "precision": hits / (hits + false_alarms) if hits + false_alarms else 0.0,
        "recall": hits / 10,
        "mean_cost_usd": 1.0,
        "mean_tokens": 100.0,
        "report_claims": 0,
        "unsupported_claims": 0,
        "unsupported_claim_rate": 0.0,
        "report_failure_rate": 0.0,
        "failure_stage_counts": {},
        **values,
    }


def _baseline(**proof_local) -> dict:
    """A baseline that passes every gate unless the proof/local group is changed."""

    return {
        "schema_version": 1,
        "plan_id": "evalplan-test",
        "complete": True,
        "expected_runs": 40,
        "observed_runs": 40,
        "missing_run_ids": [],
        "unexpected_run_ids": [],
        "groups": [
            _group("legacy", "frontier"),
            _group("legacy", "local"),
            _group("proof", "frontier"),
            _group("proof", "local", **{"hits": 7, **proof_local}),
        ],
    }


def _cutover(tmp_path, baseline: dict | str) -> int:
    source = tmp_path / "baseline.json"
    source.write_text(
        baseline if isinstance(baseline, str) else json.dumps(baseline), encoding="utf-8"
    )
    return _run_cli(
        "sourcehunt-cutover",
        *("--baseline", str(source)),
        *("--output", str(tmp_path / "out" / "cutover.json")),
    )


def test_cutover_passes_and_writes_json_and_markdown(tmp_path, capsys) -> None:
    baseline = _baseline()
    # Assisted levels are diagnostic. This one would fail every check.
    baseline["groups"].append(_group("proof", "local", level=7, hits=0, mean_cost_usd=99.0))

    assert _cutover(tmp_path, baseline) == 0

    payload = json.loads((tmp_path / "out" / "cutover.json").read_text(encoding="utf-8"))
    assert payload["decision"]["passed"] is True
    assert payload["plan_id"] == "evalplan-test"
    assert payload["metrics"] == {
        "frontier_recall": 0.5,
        "legacy_frontier_recall": 0.5,
        "local_recall": 0.7,
        "legacy_local_recall": 0.5,
        "precision": 1.0,
        "legacy_precision": 1.0,
        "mean_cost": 1.0,
        "legacy_mean_cost": 1.0,
    }
    markdown = (tmp_path / "out" / "cutover.md").read_text(encoding="utf-8")
    assert "Decision: **PASS**" in markdown
    assert "| `local_recall_plus_10pp` | 0.700 | 0.500 | pass |" in markdown
    assert "| proof | local | local-model | 10 | 7 | 0 | 3 | $1.0000 |" in markdown
    assert "Cutover gate: PASS" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("proof_local", "failed_check"),
    [
        ({"hits": 5}, "local_recall_plus_10pp"),
        ({"false_alarms": 1}, "precision_not_worse"),
        ({"mean_cost_usd": 1.6}, "cost_within_1_25x"),
    ],
)
def test_cutover_exits_one_and_names_the_failed_check(
    tmp_path, capsys, proof_local, failed_check
) -> None:
    assert _cutover(tmp_path, _baseline(**proof_local)) == 1

    payload = json.loads((tmp_path / "out" / "cutover.json").read_text(encoding="utf-8"))
    failed = [name for name, passed in payload["decision"]["checks"].items() if not passed]
    assert failed == [failed_check]
    markdown = (tmp_path / "out" / "cutover.md").read_text(encoding="utf-8")
    assert "Decision: **FAIL**" in markdown
    assert f"FAIL  {failed_check}" in capsys.readouterr().out


def test_cutover_weights_cost_by_runs(tmp_path) -> None:
    # Unweighted, proof would cost (1.0 + 1.4) / 2 = 1.2 and pass.
    _cutover(tmp_path, _baseline(runs=30, mean_cost_usd=1.4))

    payload = json.loads((tmp_path / "out" / "cutover.json").read_text(encoding="utf-8"))
    assert payload["metrics"]["mean_cost"] == pytest.approx(1.3)
    assert payload["decision"]["checks"]["cost_within_1_25x"] is False


@pytest.mark.parametrize(
    ("baseline", "message"),
    [
        ("{not json", "Invalid JSON"),
        ("[]", "BaselineReport"),
        ({**_baseline(), "groups": [{"flow": "[/red]"}]}, "groups.0"),
        ({**_baseline(), "complete": False, "observed_runs": 39}, "39/40 runs"),
        ({**_baseline(), "groups": _baseline()["groups"][1:]}, "legacy/frontier, found 0"),
        (
            {**_baseline(), "groups": _baseline()["groups"] + [_group("proof", "local")]},
            "proof/local, found 2",
        ),
    ],
)
def test_cutover_rejects_an_unusable_baseline(tmp_path, capsys, baseline, message) -> None:
    assert _cutover(tmp_path, baseline) == 2

    assert message in " ".join(capsys.readouterr().out.split())
    assert not (tmp_path / "out").exists()


def test_cutover_reports_a_missing_baseline(tmp_path, capsys) -> None:
    status = _run_cli(
        "sourcehunt-cutover",
        *("--baseline", str(tmp_path / "absent.json")),
        *("--output", str(tmp_path / "cutover.json")),
    )

    assert status == 2
    assert "No such file" in " ".join(capsys.readouterr().out.split())


@pytest.mark.parametrize("output", ["baseline.json", "cutover.md"])
def test_cutover_never_overwrites_its_input_or_its_own_output(tmp_path, output) -> None:
    source = tmp_path / "baseline.json"
    source.write_text(json.dumps(_baseline()), encoding="utf-8")

    status = _run_cli(
        "sourcehunt-cutover", "--baseline", str(source), "--output", str(tmp_path / output)
    )

    assert status == 2
    assert json.loads(source.read_text(encoding="utf-8")) == _baseline()
    assert [path.name for path in tmp_path.iterdir()] == ["baseline.json"]


def test_cutover_leaves_no_decision_when_the_summary_cannot_be_written(tmp_path) -> None:
    (tmp_path / "out" / "cutover.md").mkdir(parents=True)

    assert _cutover(tmp_path, _baseline()) == 2
    assert not (tmp_path / "out" / "cutover.json").exists()
