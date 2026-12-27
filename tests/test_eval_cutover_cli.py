"""CLI tests for running a tiered campaign and deciding the cutover gate."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from clearwing.eval.proof_flow import CutoverMetrics, evaluate_cutover
from clearwing.eval.sourcehunt import (
    AblationArm,
    AblationLevel,
    AblationPlan,
    AblationRunSpec,
    GroundTruthManifest,
    RunObservation,
    StageFunnel,
    build_ablation_plan,
    write_observations,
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
    runs = values.get("runs", 10)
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
        "cases": [
            {
                "case_id": f"case-{i}",
                "context_id": f"context-{i}",
                "replicate": 1,
                "result": "hit" if i < hits else "miss" if i < 10 else "control",
                "false_positives": false_alarms if i == 0 else 0,
                "cost_usd": values.get("mean_cost_usd", 1.0),
            }
            for i in range(runs)
        ],
        **values,
    }


def _baseline(**proof_local) -> dict:
    """A baseline that passes every gate unless the proof/local group is changed."""

    return {
        "schema_version": 2,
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


def _paired_baseline(tmp_path, *, new_hits=(2, 3, 4, 5), disjoint=False):
    """Two local hits on legacy and five frontier hits on each flow."""
    runs, observations = [], []
    for flow in ("legacy", "proof"):
        for tier in ("local", "frontier"):
            for i in range(10):
                case = f"sample-{i + (10 if disjoint and flow == 'proof' else 0):02}"
                run = AblationRunSpec(
                    case_id=case,
                    repository="sample",
                    vulnerable_commit="a" * 40,
                    case_digest=case,
                    flow=flow,
                    model_tier=tier,
                    model=f"{tier}-model",
                    level=AblationLevel.REPOSITORY,
                )
                runs.append(run)
                hit = (
                    i < 5 if tier == "frontier" else i in ((0, 1) if flow == "legacy" else new_hits)
                )
                observations.append(
                    RunObservation(
                        run_id=run.id,
                        context_id=run.context_id,
                        case_id=case,
                        flow=flow,
                        model_tier=tier,
                        model=run.model,
                        level=run.level,
                        replicate=1,
                        session_dir="/private/session",
                        status="completed",
                        funnel=StageFunnel(),
                        true_positives=int(hit),
                        false_negatives=int(not hit),
                        cost_usd=1,
                    )
                )
    plan = AblationPlan(runs=runs).write(tmp_path / "plan.json")
    data = write_observations(reversed(observations), tmp_path / "observations.json")
    output = tmp_path / "generated.json"
    assert (
        _run_cli(
            "sourcehunt-baseline",
            "--plan",
            str(plan),
            "--observations",
            str(data),
            "--output",
            str(output),
        )
        == 0
    )
    assert "/private/session" not in output.read_text(encoding="utf-8")
    return json.loads(output.read_text(encoding="utf-8"))


def test_disjoint_cases_cannot_pass_even_when_every_group_has_ten_runs(tmp_path):
    assert _cutover(tmp_path, _paired_baseline(tmp_path, disjoint=True)) == 2
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(("hits", "status"), [(2, 1), (3, 0), (4, 0)])
def test_ten_point_threshold_is_inclusive(tmp_path, hits, status):
    assert _cutover(tmp_path, _paired_baseline(tmp_path, new_hits=range(hits))) == status


def test_rates_only_api_accepts_a_rounded_ten_point_gain():
    metrics = CutoverMetrics(0.5, 0.5, 16 / 30, 13 / 30, 1, 1, 0.45, 0.36)
    assert evaluate_cutover(metrics).passed


@pytest.mark.parametrize(("cost", "status"), [(0.44999, 0), (0.45, 0), (0.45001, 1)])
def test_cost_cap_uses_recorded_costs(tmp_path, cost, status):
    baseline = _baseline()
    for group in baseline["groups"]:
        amount = 0.36 if group["flow"] == "legacy" else cost
        group["mean_cost_usd"] = amount
        for case in group["cases"]:
            case["cost_usd"] = amount
    assert _cutover(tmp_path, baseline) == status


def test_both_tiers_must_agree_on_which_cases_are_controls(tmp_path):
    baseline = _baseline(hits=6)
    # Removing a shared miss from only the local denominator turns 1/11 into 1/10.
    for group in baseline["groups"]:
        result = "control" if group["model_tier"] == "local" else "miss"
        group["cases"].append(
            dict(group["cases"][0], case_id="extra", context_id="extra", result=result)
        )
        group["runs"] += 1
        if result == "miss":
            group["false_negatives"] += 1
            group["recall"] = 5 / 11
    baseline["observed_runs"] = baseline["expected_runs"] = 44
    assert _cutover(tmp_path, baseline) == 2


def test_repeated_cases_are_paired_by_replicate_not_file_order(tmp_path):
    baseline = _baseline()
    for group in baseline["groups"]:
        cases = group["cases"]
        cases.extend([dict(case, replicate=2) for case in cases])
        if group["flow"] == "legacy":
            cases.reverse()
        for key in ("runs", "true_positives", "false_negatives"):
            group[key] *= 2
    baseline["observed_runs"] = baseline["expected_runs"] = 80
    assert _cutover(tmp_path, baseline) == 0
    result = json.loads((tmp_path / "out" / "cutover.json").read_text(encoding="utf-8"))
    gains = [
        (r["case_id"], r["replicate"]) for r in result["comparisons"] if r["outcome"] == "gained"
    ]
    assert gains == [("case-5", 1), ("case-5", 2), ("case-6", 1), ("case-6", 2)]


def test_regressions_are_visible_even_on_pass(tmp_path, capsys):
    assert _cutover(tmp_path, _paired_baseline(tmp_path)) == 0
    terminal = capsys.readouterr().out
    assert "Review" in terminal and "sample-00" in terminal and "sample-01" in terminal
    out = tmp_path / "out"
    result = json.loads((out / "cutover.json").read_text(encoding="utf-8"))
    assert len(result["decision"]["checks"]) == 4
    rows = [row for row in result["comparisons"] if row["model_tier"] == "local"]
    assert [row["outcome"] for row in rows] == ["regressed"] * 2 + ["gained"] * 4 + ["missed"] * 4
    assert [row["case_id"] for row in rows if row["needs_review"]] == ["sample-00", "sample-01"]
    markdown = (out / "cutover.md").read_text(encoding="utf-8")
    assert "sample-00" in markdown and "regressed" in markdown and "Review" in markdown


def test_cutover_passes_and_writes_json_and_markdown(tmp_path, capsys) -> None:
    baseline = _baseline()
    # Assisted levels are diagnostic. This one would fail every check.
    baseline["groups"].append(_group("proof", "local", level=7, hits=0, mean_cost_usd=99.0))
    baseline["observed_runs"] = baseline["expected_runs"] = 50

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
    baseline = _baseline(runs=30, mean_cost_usd=1.4)
    baseline["groups"][1] = _group("legacy", "local", runs=30)
    baseline["observed_runs"] = baseline["expected_runs"] = 80
    assert _cutover(tmp_path, baseline) == 1

    payload = json.loads((tmp_path / "out" / "cutover.json").read_text(encoding="utf-8"))
    assert payload["metrics"]["mean_cost"] == pytest.approx(1.3)
    assert payload["decision"]["checks"]["cost_within_1_25x"] is False


def test_old_baseline_explains_how_to_rebuild(tmp_path, capsys):
    baseline = _baseline()
    baseline["schema_version"] = 1
    for group in baseline["groups"]:
        del group["cases"]
    assert _cutover(tmp_path, baseline) == 2
    assert "sourcehunt-baseline" in capsys.readouterr().out
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(
    "change",
    [
        {"replicate": 2},
        {"case_id": "case-1"},
        {"context_id": "another-input"},
        {"result": "miss"},
        {"false_positives": 1},
        {"cost_usd": 2},
    ],
)
def test_unpaired_or_inconsistent_case_cannot_pass(tmp_path, change):
    baseline = _baseline()
    baseline["groups"][-1]["cases"][0].update(change)
    assert _cutover(tmp_path, baseline) == 2
    assert not (tmp_path / "out").exists()


def test_wrong_model_cannot_pass(tmp_path):
    baseline = _baseline()
    baseline["groups"][-1]["model"] = "different"
    assert _cutover(tmp_path, baseline) == 2


def test_negative_controls_show_new_false_alarms_separately(tmp_path, capsys):
    baseline = _baseline()
    for group in baseline["groups"]:
        group["cases"].append(
            dict(
                group["cases"][0],
                case_id="clean",
                context_id="control",
                result="control",
                false_positives=int(group["flow"] == "proof"),
            )
        )
        group["runs"] += 1
        if group["flow"] == "proof":
            group["false_positives"] = 1
            hits = group["true_positives"]
            group["precision"] = hits / (hits + 1)
    baseline["observed_runs"] = baseline["expected_runs"] = 44
    assert _cutover(tmp_path, baseline) == 1
    assert "Review local clean" in capsys.readouterr().out
    result = json.loads((tmp_path / "out" / "cutover.json").read_text(encoding="utf-8"))
    flagged = [row for row in result["comparisons"] if row["needs_review"]]
    assert [row["outcome"] for row in flagged] == ["control", "control"]
    assert result["decision"]["checks"]["precision_not_worse"] is False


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
