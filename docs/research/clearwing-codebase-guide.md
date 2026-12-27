# Clearwing Codebase Architecture and File Guide

Clearwing is a Python security-research and pentesting framework (`v1.0.0`) organized around two primary engines that share one Rust-backed LLM client (`genai-pyo3`), one provider-agnostic sandbox contract, one unified `Finding` model, and 25 CLI subcommands:

1. **Network-pentest ReAct agent** (`clearwing/agent/`) for live target scanning, browser/MITM/crypto assessment, and supervised autonomous operations.
2. **Dual SourceHunt engines** (`clearwing/sourcehunt/`): a staged legacy hunt-verify-exploit pipeline and an opt-in proof-carrying engine (`--flow proof`) backed by append-only typed artifacts and falsification.

Two companion documents sit beside this file: the interactive HTML report [clearwing-architecture-2026-12-24.report.html](clearwing-architecture-2026-12-24.report.html) and the onboarding PDF [clearwing-onboarding-guide.pdf](clearwing-onboarding-guide.pdf). Both are built by the scripts in `scripts/docs/`.

**Baseline:** Observed by static source read at commit `1197e63` on `2026-12-27` (`363` Python files / `93,334` non-blank lines under `clearwing/`, plus `220` Python files / `63,173` non-blank lines under `tests/`). SourceHunt (`42.8%`), Agent (`17.2%`), and UI (`10.2%`) account for roughly 70% of the package code.

## High-level topology

```mermaid
flowchart TD
    Entry["Entrypoints: clearwing/__init__.py -> clearwing/ui/cli.py (25 commands)"]
    TUI["Textual TUI: clearwing/ui/tui/app.py"]
    Web["FastAPI Web UI: clearwing/ui/web/app.py"]
    MCP["MCP Server: clearwing/mcp/server.py"]

    Entry --> Agent["ReAct Agent & Operator (clearwing/agent/)"]
    Entry --> Legacy["Legacy SourceHunt + N-day / RevEng / Campaigns (clearwing/sourcehunt/)"]
    Entry --> Proof["Proof-Carrying SourceHunt (clearwing/sourcehunt/proof/)"]
    Entry --> ASM["Attack Surface Management & Classic Scan (asm/, scanning/)"]
    Entry --> Rem["Policy-Gated Remediation (clearwing/remediation/)"]

    TUI --> Agent
    Web --> Agent
    MCP --> Tools["134 agent tools in 7 categories (clearwing/agent/tools/), MCP serves up to 131"]

    Agent --> Tools
    Legacy --> Hunt["27 per-hunter tools (clearwing/agent/tools/hunt/)"]
    Agent --> LLM["Rust genai-pyo3 Client (clearwing/llm/, providers/), SpendLedger bound by SourceHunt only"]
    Legacy --> LLM
    Proof --> LLM
    Rem --> LLM

    Legacy --> Sandbox["Sandbox Backends: Docker, Unix/FD RPC, K8s (clearwing/sandbox/)"]
    Proof --> Sandbox
    Rem --> Sandbox

    Agent --> Substrate["Shared Substrate: findings/, safety/, core/events.py, data/, observability/, reporting/"]
    Legacy --> Substrate
    Proof --> Substrate
    ASM --> Substrate
    Rem --> Substrate
```

**Topology summary:** Every user-facing interface (CLI, Textual TUI, and FastAPI Web UI; the stdio MCP server calls agent tools directly) dispatches into either the ReAct agent, one of the SourceHunt engines, ASM/scanning, or policy-gated remediation. All LLM-backed workflows route through `clearwing/llm/native.py` (`AsyncLLMClient`) and `clearwing/providers/manager.py` (`ProviderManager`), isolate untrusted builds/PoCs through `clearwing/sandbox/backend.py`, and normalize findings into `clearwing/findings/types.py` (`Finding`).

## Package map (all 22 packages)

Two root modules (`clearwing/__init__.py` and `clearwing/capabilities.py`, `85` non-blank lines combined) complete the `363`-file, `93,334`-line package.

| Package | Files | Lines | Primary responsibility |
| --- | ---: | ---: | --- |
| `clearwing/sourcehunt/` | 95 | 39,947 | Legacy 6-stage hunter, N-day, Ghidra RevEng, campaigns, recursive hunt, and 29-file proof engine |
| `clearwing/agent/` | 75 | 16,081 | `NativeAgentGraph` ReAct runtime, `OperatorAgent`, 5 specialists, 161 tools |
| `clearwing/ui/` | 47 | 9,532 | 25 CLI subcommands, Rich activity panel, Textual TUI, FastAPI Web UI, machine IPC |
| `clearwing/providers/` | 10 | 4,018 | 15 provider presets, 5-tier env cascade, 6 roles, 17 default routes, PKCE OAuth |
| `clearwing/sandbox/` | 13 | 3,635 | Hardened Docker, Unix/FD JSON-RPC, and Kubernetes sandbox backends + air-gap bundles |
| `clearwing/llm/` | 6 | 3,037 | Rust `genai-pyo3` async client, `SpendLedger` hard budget, message coercion, JSON extraction |
| `clearwing/eval/` | 5 | 2,288 | A/B preprocessing eval, Phase-0 paired ablations, counterfactual proof cutover gates |
| `clearwing/data/` | 12 | 1,705 | SQLite scan DB, 19-entity NetworkX `KnowledgeGraph`, FTS5/vector memory, session store, compaction |
| `clearwing/remediation/` | 8 | 1,405 | Policy-gated fix DTOs, kill switch, transactional `git apply`, encrypted rollback, 3-LLM panel |
| `clearwing/safety/` | 13 | 1,336 | Prompt-injection and shell guardrails, per-session JSONL audit, target auth, CVSS 3.1 dedup |
| `clearwing/exploitation/` | 14 | 1,227 | Metasploit JSON-RPC bridge, async credential crackers, RCE/privesc runners, 90 payloads, beacons |
| `clearwing/runners/` | 8 | 1,121 | Headless CI/CD runner + SARIF v2.1.0, flat/tiered `ParallelExecutor`, DAG `WorkflowEngine` |
| `clearwing/bench/` | 5 | 1,103 | OSS-Fuzz 5-tier crash severity benchmark and run comparison |
| `clearwing/core/` | 11 | 1,053 | `Config`, `CoreEngine`, 23-event singleton `EventBus`, dynamic module loader, 21 markdown skills |
| `clearwing/asm/` | 10 | 1,002 | Passive-first asset discovery, SQLite delta inventory, monitor, CISA KEV/EPSS, webhooks |
| `clearwing/analysis/` | 3 | 970 | 8-language static regex + Python AST scanner and intra-procedural Python AST taint tracker |
| `clearwing/observability/` | 6 | 827 | OpenTelemetry + OpenInference LLM spans, Prometheus metrics, `CostTracker` |
| `clearwing/findings/` | 3 | 821 | Canonical cross-pipeline `Finding` dataclass, 10-rung `EVIDENCE_LEVELS` ladder, and live-target evidence levels with replayable HTTP checks |
| `clearwing/reporting/` | 5 | 755 | Text/JSON/HTML/Markdown scan reports, D3 attack graph, secret/PII redaction, OWASP templates |
| `clearwing/scanning/` | 6 | 649 | `libpnet-pyo3` SYN/OS fingerprinting, 9 banner probes, NVD lookup, 6 ICS/OT TCP ports |
| `clearwing/crypto/` | 3 | 436 | Pure-Python RFC 2945/5054 SRP-6a + 1Password 2SKD derivation and Welch t-test timing stats |
| `clearwing/mcp/` | 3 | 301 | JSON-RPC 2.0 stdio MCP server (up to 131 tools) and subprocess MCP client |

## Entrypoints, UI surfaces, and core substrate

### Bootstrapping and CLI dispatch

- **Console entrypoint (`pyproject.toml`):** `clearwing = "clearwing:main"` calls `clearwing/__init__.py::main()`, which runs `ObservabilityIntegration.bootstrap_from_env()`, instantiates `clearwing.ui.cli.CLI()`, calls `cli.run()`, and disconnects observability on exit. The root script `clearwing.py` invokes `CLI().run()` directly without bootstrapping observability.
- **Dispatcher (`clearwing/ui/cli.py`):** Lazily instantiates `Config` and `CoreEngine`, builds an `argparse` parser by iterating `ALL_COMMANDS` in `clearwing/ui/commands/__init__.py` (25 modules), and routes each invocation (including the aliases `init` -> `setup` and `preload-images` -> `prestage`) to `cmd_module.handle(self, parsed_args)`.
- **Live activity & machine IPC:** `clearwing/ui/llm_activity.py` renders a 4 Hz Rich `Live` panel tracking token counts, USD spend, stage progress, and recent tool calls. `clearwing/ui/machine.py` (`MachineChannel`) implements a v1 newline-delimited JSON protocol over an inherited file descriptor (`--machine-fd` on `sourcehunt`, `operate`, `tool catalog`, and `tool call`).

### Terminal and Web UIs

- **Textual TUI (`clearwing/ui/tui/`):** `ClearwingApp` (`app.py`) renders `Header`, `ActivityFeed`, `ProgressPanel`, `StatusBar`, `InputBar`, and `Footer`, plus `HelpScreen` and `QuitScreen` modals. It runs `create_agent()` in an exclusive worker, subscribes to 15 `EventBus` event types (every handler queues onto the app with `call_later`), detects new messages by comparing the last message rather than list length, and shows flags from `FLAG_FOUND` events emitted by the runtime's `detect_flags` (`streaming_parser.py::StreamingParser` is defined but unused).
- **FastAPI Web UI (`clearwing/ui/web/`):** `create_app()` (`app.py`) serves a vanilla SPA (`static/index.html`, plus the `static/proof_explorer.html` page) and REST endpoints (`/api/health`, `/api/sessions`, `/api/metrics`, `/api/metrics/prometheus`, `/api/operate`, `/api/disclosure/*`, `/api/asm/*`, `/api/proof/*`) and `WS /ws/agent`. When `CLEARWING_WEB_API_KEY` is unset, `create_app()` mounts 503 stubs for `/api/operate*`, rejects `/ws/agent` with close code `1008`, and returns early (omitting `/api/disclosure/*`, `/api/asm/*`, and `/api/proof/*`; `/api/sessions*` stays mounted but answers 503).

### Core abstractions (`clearwing/core/` and `clearwing/capabilities.py`)

- **Configuration (`clearwing/core/config.py`):** Merges `DEFAULT_CONFIG` -> `clearwing_home()/config.yaml` -> `~/.clearwing/config.yaml` (when `CLEARWING_HOME` overrides home) -> explicit config path. Also defines `ScanConfig` and `SourceHuntLimits`.
- **Event bus (`clearwing/core/events.py`, `event_payloads.py`):** Thread-safe singleton `EventBus` with 23 `EventType` values, 9 frozen typed payload dataclasses, and subscriber exception isolation.
- **Capabilities (`clearwing/capabilities.py`):** Import-time probes for 6 optional subsystems (`guardrails`, `memory`, `telemetry`, `events`, `audit`, `knowledge`) exposed via `capabilities.has(name)`.
- **Skills (`clearwing/core/skills/loader.py`):** `SkillLoader` discovers 21 built-in markdown guides (14 under `vulnerabilities/`, 7 under `crypto/`) plus user files in `~/.clearwing/skills/custom`.

## ReAct agent, 161 tools, LLM runtime, and providers

### Native ReAct runtime and autonomous operator

- **Runtime (`clearwing/agent/runtime.py`, `graph.py`, `tooling.py`, `prompts.py`):** `NativeAgentGraph` manages per-`thread_id` `AgentState` (16 fields) and paused interrupts without LangGraph.
  - **Prompt-cache stability & compaction (`3afe3f4`):** `build_system_prompt()` keeps the system prompt static (recalling `EpisodicMemory` once per target), while `build_dynamic_context()` appends changing scan state at the tail only when modified; requests pass `cache_prefix=True`. When context exceeds budget, `ContextSummarizer` (`clearwing/data/memory/summarizer.py`) persists the compacted history back to state as a user turn while preserving `ToolMessage.tool_call_id` pairings and, only when the agent is built with a `ProviderManager` (machine-mode `operate`), routing compaction to the `context_summary` utility task; other entry points summarize with the agent's own client.
  - **Adaptive routing (opt-in):** `TurnRouter` (`clearwing/agent/turn_router.py`) and `AdaptiveRoutingConfig` (`clearwing/providers/router.py`) route individual assistant turns (escalation, failover) only when the `ProviderManager` config sets `model_roles.adaptive_routing.enabled: true`; otherwise the agent keeps a single client for every turn.
  - **Guardrails & single-call approvals (`d82df65`):** Before execution, `OutputGuardrail` blocks `"critical"` and `"high"` commands on `kali_execute` and returns a structured `{"blocked": true, ...}` error instead of invoking the tool. Tools calling `interrupt()` pause the batch in `_pending`; resuming via `Command(resume=bool)` answers only `index == 0`, so subsequent gated tools in the same batch still pause individually. Post-execution, `InputGuardrail` scans scanner output (`scan_ports`, `detect_services`, `scan_vulnerabilities`, `detect_os`) for prompt injection, and results are truncated to 24,000 chars in conversation history while full output feeds `KnowledgeGraph`, the state updater, and flag detection (`EpisodicMemory` keeps the first 500 chars, `AuditLogger` the first 2,000).
- **Autonomous operator (`clearwing/agent/operator.py`, `operator_job.py`):** `OperatorAgent` supervises an inner `create_agent()` graph with a separate `task="operator"` model, enforcing `max_turns`, `timeout_minutes`, `cost_limit`, and a real-recon scan gate before accepting `GOALS_COMPLETE`. Auto-approval inspects structured `tool_name` and `tool_args` (never prompt substrings), allowing only `enumerate_cipher_suites` or single-binary read-only `kali_execute` recon commands passing `OutputGuardrail` with no shell control tokens or unsafe `nmap` flags.
- **Specialists (`clearwing/agent/specialists/`):** `ReconAgent` (7 tools), `ExploitAgent` (9 tools), `ReporterAgent` (4 tools), `PlannerAgent`, and `BlueAgent`.

### Agent turn flow

```text
User or OperatorAgent prompt
  -> NativeAgentGraph._arun_loop (enforce max_steps / max_tool_calls when AgentLimits are bound)
  -> ContextSummarizer (if over budget; writes compacted history back to state)
  -> build_system_prompt (static prefix) + build_dynamic_context (appended on change)
  -> AsyncLLMClient.achat_stream (cache_prefix=True -> genai-pyo3 -> OTel span; no agent entry point binds a SpendLedger)
  -> For each ToolCall:
       OutputGuardrail (blocks critical/high on kali_execute)
       -> AgentTool.ainvoke (may raise InterruptRequest; resume scoped to index 0 only)
       -> Convo copy truncated to 24k chars -> InputGuardrail (prompt-injection check)
       -> EpisodicMemory + CostTracker + AuditLogger + KnowledgeGraph + flag scan
```

### Tool inventory (161 definitions across 8 subdirectories)

`clearwing/agent/tools/__init__.py::get_all_tools()` registers **134** built-in `@tool` tools across 7 categories (**35** gated by `interrupt()`). The 8th directory (`hunt/`) is excluded from `get_all_tools()` and constructs **27** `NativeToolSpec` tools (`24` unique names) bound to a per-hunter `HunterContext`.

| Category | Modules | Tools | Approval-gated | Key modules |
| --- | ---: | ---: | ---: | --- |
| `recon/` | 13 | 53 | 9 | `browser_tools.py` (11 Playwright), `discovery_tools.py` (6), `proxy_tools.py` (6), `mitm_proxy.py` (5), `webcrypto_hooks.py` (5), `jwt_tools.py` (3), `finding_check_tools.py` (2), `graphql_tools.py` (2), `auth_recorder.py`, `bundle_tools.py`, `session_tools.py`, `cc_tools.py`, `pivot_tools.py` |
| `hunt/` | 9 | 27 | 0 | `deep_agent.py` (7 shell/callgraph), `discovery.py` (5), `analysis.py` (4 ASan/fuzz), `potentials.py` (4), `verification.py` (3), `reporting.py` (2), `pool_query.py`, `exploit_tools.py` |
| `crypto/` | 7 | 26 | 15 | `credential_tools.py` (2SKD), `kdf_tools.py`, `srp_tools.py`, `vault_tools.py`, `mycelium_tools.py`, `recovery_tools.py`, `timing_tools.py` |
| `ops/` | 5 | 13 | 3 | `kali_docker_tool.py` (4), `callback_listener.py` (3 OOB HTTP), `mcp_tools.py` (3), `dynamic_tool_creator.py` (2), `skill_tools.py` (1) |
| `meta/` | 6 | 12 | 0 | `reporting_tools.py` (4), `remediation_tools.py` (2), `sourcehunt_tools.py` (2), `utility_tools.py` (2), `ot_tools.py` (1), `wargame_tools.py` (1) |
| `exploit/` | 3 | 11 | 5 | `exploit_tools.py` (6, incl. Metasploit), `payload_tools.py` (3), `exploit_search.py` (2) |
| `data/` | 4 | 10 | 1 | `analysis_tools.py` (3), `cve_tools.py` (3), `memory_tools.py` (3), `knowledge_tools.py` (1) |
| `scan/` | 2 | 9 | 2 | `scanner_tools.py` (5), `tls_tools.py` (4) |

### Rust LLM layer, spend ledger, providers, and MCP

- **LLM client (`clearwing/llm/native.py`, `budget.py`, `messages.py`, `json_extract.py`):** `AsyncLLMClient` wraps `genai-pyo3` with semaphore concurrency, selective retries (rate limits and provably unbilled pre-response transport errors only), HTTP/1.1 + SSE fallback for OpenAI-compatible gateways, ephemeral prefix caching, and model-family `reasoning_effort` adaptation. `SpendLedger` enforces hard USD budgets via pre-dispatch worst-case reservation in append-only `spend-ledger.jsonl`.
- **Providers (`clearwing/providers/`):** `catalog.py` defines 15 presets (`anthropic-oauth`, `openai-oauth`, `anthropic`, `openrouter`, `orcarouter`, `ollama`, `lmstudio`, `openai`, `openai-responses`, `together`, `groq`, `fireworks`, `deepseek`, `minimax`, `custom`). `env.py` applies a 5-tier precedence cascade (machine routing > CLI flags > env vars > `~/.clearwing/config.yaml` > Anthropic default). `roles.py`, `binding.py`, and `manager.py` map 26 task routes (25 named tasks plus `default`) across 6 vendor-neutral roles (`utility`, `coordinator`, `researcher`, `builder`, `frontier`, independent `reviewer`) and 17 default routes. `openai_oauth.py` implements browser PKCE OAuth with atomic `0o600` credential storage and Claude Code token reuse.
- **MCP (`clearwing/mcp/`):** `MCPServer` exposes up to 131 tools over stdio JSON-RPC 2.0 (denying `create_custom_tool`, `connect_mcp_server`, and `kali_cleanup` by default). `MCPClient` and `agent/tools/ops/mcp_tools.py` allow connecting external stdio MCP servers confined to `~/.clearwing/mcp_servers` with an explicit launcher allowlist and `interrupt()` approval.

## Dual SourceHunt architecture (`clearwing/sourcehunt/`)

`SourceHuntRunner.arun()` (`runner.py`) dispatches three flows: `--flow legacy` (default), `--flow proof`, and `--flow recursive`.

### Legacy SourceHunt pipeline (66 top-level files)

```text
Repo URL / Path (+ optional --target-files / --resume checkpoint)
  -> [1] Preprocess (preprocessor.py): SourceAnalyzer + tree-sitter CallGraph + TaintAnalyzer (not at --depth quick) + SemgrepSidecar (only with --semgrep)
  -> [2] Rank (ranker.py): chunked LLM surface/influence + callgraph reachability -> 0.5*S + 0.2*I + 0.3*R
  -> [2.5] Pre-Hunt: HarnessGenerator (deep libFuzzer crashes) + MechanismStore recall + EntryPoints + FindingsPool
  -> [3] Tiered Hunt (pool.py, hunter.py): Tier A/B/C (70/25/5 rollover) -> NativeHunter (fast -> standard -> deep)
  -> [4] Verify (validator.py, dynamic_verification.py, stability.py, variant_loop.py):
         4-axis Validator (REAL/TRIGGERABLE/IMPACTFUL/GENERAL) in fresh sandbox + crash evidence clamp
         + Patch Oracle + MechanismExtractor + VariantLoop + 3-container StabilityVerifier
  -> [5] Exploit / Patch (exploiter.py, elaboration.py, patcher.py):
         AgenticExploiter (>= crash_reproduced) -> optional ElaborationAgent -> optional AutoPatcher (PocRunner gate)
  -> [6] Output & Disclosure (reporter.py, disclosure*.py, commitment.py, artifact_store.py):
         Redacted findings.sarif + report.md + findings.json + manifest.json + SHA-3-224 commitments
```

**Specialized SourceHunt modes** in the same package:
- **N-day CVE pipeline** (`nday.py`, `nday_builder.py`, `nday_filter.py`): triages CVEs, builds `<sha>~1` and `<sha>` side by side, and re-runs each successful exploit script against both builds (`_validate_exploit`), reporting `exploited` only when it triggers on the vulnerable build and not on the patched one (otherwise `partial`).
- **Reverse engineering** (`reveng.py`, `reveng_decompiler.py`, `reveng_reconstructor.py`): decompiles closed-source ELF binaries with headless Ghidra, reconstructs source with an LLM, and checks in code only that the input is an x86_64 ELF and that the reconstruction passes `gcc -fsyntax-only`; validating hypotheses against the original binary with GDB is an instruction in the hunter prompt, not a check the code enforces.
- **Campaigns, monitoring & retro-hunt:** `campaign.py` orchestrates multi-repo YAML runs with shared `FindingsPool` and `HistoricalFindingsDB`; `commit_monitor.py` and `webhook_server.py` re-scan the whole repo on each new commit (the callgraph blast radius is computed and recorded, but does not yet scope the scan), and `github_checks.py` posts a check run only with `--github-checks`; `retro_hunt.py` compiles CVE patch diffs into Semgrep variant rules; `recursive_orchestrator.py` and `hunt_ledger.py` drive `--flow recursive`.

### Proof-carrying SourceHunt engine (`clearwing/sourcehunt/proof/`, 29 files)

```text
RepositorySnapshot (+ fail-closed Clang/compile_commands preflight for C/C++)
  -> FactExtractor + FactNormalizer -> 20-key CompletenessManifest (extraction-coverage.json)
  -> 9 deterministic CandidateGenerators + 10% ExploratoryLane + ThreatModels + Assumptions
  -> 9 versioned ProofPlans -> ProofGraph DAG -> ActionScheduler (value-of-information utility)
  -> MechanicalResolver (27 rules) -> BoundedModelResolver (proof_local -> proof_frontier)
     -> Sandboxed Dynamic Validation (libFuzzer / ASan / command)
  -> BoundedFalsifier (proof_falsifier) -> EvidencePolicy audit
  -> FINDING / REJECTION / INCOMPLETE Certificates -> SARIF + report.md + findings.json + run-metrics.json
```

Key design invariants:
- **Fail-closed preflight (`engine.py`, `extractors.py`):** C/C++ repositories require `compile_commands.json` and a sandboxed Clang runner with hardened flag filtering; there is no silent fallback to lexical-only or legacy hunting.
- **Append-only typed store (`models.py`, `store.py`):** Every record is a frozen `StrictModel` whose id is a truncated SHA-256 of its content and whose `supersedes` field points at the prior revision (no hash chain), appended to fsynced JSONL alongside content-addressed SHA-256 artifacts.
- **Evidence policy soundness (`certificates.py`, `falsifier.py`, `resolvers.py`, `scheduler.py`, commit `317fd7d`):** `EvidencePolicy` prevents category errors (runtime obligations require runtime evidence rather than model prose; reachability cannot be proven by a crash alone; `conflicting_evidence` emits no supporting claim; partial falsification cannot certify a finding).
- **Explicit learning flywheel (`learning.py`):** Exploratory findings never alter policy directly; only certified, falsified discoveries with reusable signatures can be promoted into `LearningRegistry` as deterministic `LearnedMechanismGenerator` rules.

## Unified findings, remediation, and reporting

### Canonical Finding model and 10-rung Evidence Ladder (`clearwing/findings/types.py`)

One `Finding` dataclass spans network pentests, static analysis, crypto assessments, and both SourceHunt engines, carrying converters (`from_cicd_dict`, `from_analysis_finding`, `to_cicd_dict`) and a dict-compatibility shim. Findings the live-target agent records with `record_http_finding` stay plain dicts and use a separate three-level ladder (`suspicion`, `observed`, `reproduced`) with a replayable HTTP check (`clearwing/findings/live_checks.py`). `Finding` evidence upgrades monotonically across 10 levels:

| Rank | `EvidenceLevel` | Pipeline meaning and gates |
| ---: | --- | --- |
| 0 | `suspicion` | Initial uncorroborated finding or `VariantLoop` sibling match |
| 1 | `static_corroboration` | Default adversarial verification threshold; verifier ceiling without a host-observed crash |
| 2 | `parameter_anomaly` | Cryptographic parameter weakness observed |
| 3 | `timing_confirmed` | Statistical timing side-channel confirmed |
| 4 | `crash_reproduced` | Host-observed sanitizer/SEGV crash; gate for `AgenticExploiter` and `StabilityVerifier` |
| 5 | `root_cause_explained` | Gate for `AutoPatcher` (critical/high), `DisclosureGenerator`, and SHA-3 auto-commitments |
| 6 | `assumption_broken` | Cryptographic or protocol invariant disproven |
| 7 | `exploit_demonstrated` | Working exploit proven by `Exploiter` or `ElaborationAgent` |
| 8 | `key_material_recovered` | Secret or key material extracted in crypto assessment |
| 9 | `patch_validated` | `AutoPatcher` diff applied, recompiled, PoC replayed clean via `PocRunner`, and not rejected for breaking the project's own tests (when those can be run) |

### Policy-gated remediation (`clearwing/remediation/`)

- **Host-owned controls (`policy.py`):** Fail-closed `RemediationPolicy` validates severity, verification, evidence floor, target-file confinement, forbidden paths (`.git/**`, `.github/workflows/**`, etc.), line limits, and a host kill switch (`CLEARWING_REMEDIATION_DISABLED` or `<repo>/.clearwing-remediation-off`) checked before generation, after diff parsing, and immediately before apply.
- **Transactional apply & rollback (`workflow.py`, `transaction.py`, `store.py`):** Supports `report-only` and `apply` modes. Pre-apply bytes are encrypted in `ArtifactStore` (`remediation.db` tracks resume state), applied via `git apply --check` + `git apply`, and rolled back if validation fails while `rollback_on_validation_failure` is on (policy default `True`) (verifying `after_sha256` before restoring `before_sha256`).
- **Validation (`dynamic.py`, `panel.py`):** Runs optional sandboxed PoC replay (`SandboxPatchValidator`) and a concurrent 3-persona LLM panel (`security_architect`, `penetration_tester`, `regression_reviewer`) across 4 weighted gates (`root_cause` 0.35, `bypass_resistance` 0.30, `regression_safety` 0.20, `minimality` 0.15; default pass threshold `0.80`).

### Reporting (`clearwing/reporting/`)

- `report_generator.py` renders `CoreEngine` scan results to text, JSON, HTML, and Markdown, plus interactive D3.js v7 attack graphs via Jinja2 (`templates/attack_graph.html`).
- `safety.py` performs output-boundary secret/PII redaction (`redact_text`, `redact_tree`) and Markdown injection neutralization (dynamic backtick fencing) reused across SourceHunt and Remediation.
- `remediation/generator.py` supplies 10 static OWASP remediation templates. SARIF v2.1.0 generation lives in `clearwing/runners/cicd/sarif.py` and `clearwing/sourcehunt/proof/reporter.py`.

## Offensive modules, safety, sandboxes, data, and evaluations

- **Scanning (`clearwing/scanning/`):** `libpnet-pyo3` raw SYN and TTL/window OS detection (`port_scanner.py`, `os_scanner.py`), asyncio TCP connect, 9 banner probes (`service_scanner.py`), local + live NVD REST v2.0 CVE lookup (`vulnerability_scanner.py`), and 6 ICS/OT TCP ports (`ot_scanner.py`).
- **Exploitation (`clearwing/exploitation/`):** Metasploit JSON-RPC bridge, async SSH/SMB/HTTP/FTP/Telnet password cracking (`asyncssh`, `pysmb`, `aiohttp`), an RCE runner listing 4 CVEs (2 implemented, 2 reported as `not_implemented`), Linux/Windows privesc definitions, 90 built-in payloads, encoders, HMAC watermarking, and `AuthorizationGate`-protected obfuscation/beacons.
- **ASM (`clearwing/asm/`):** Passive-first discovery (crt.sh, Wayback CDX, GitHub code search, DNS, HTTP probe, Playwright screenshots), SQLite delta inventory (`~/.clearwing/asm/assets.db`), 4 playbooks (`recon`, `stealth`, `web-assessment`, `external-sweep`), continuous monitor, parallel host sweep, CISA KEV + FIRST EPSS prioritization, and Slack/webhook notifications.
- **Static analysis & crypto (`clearwing/analysis/`, `clearwing/crypto/`):** `SourceAnalyzer` (git clone, `.gitignore` filtering, 8-language regex, Python AST checks; reused by SourceHunt preprocessing), `TaintTracker` (intra-procedural Python AST), pure-Python SRP-6a + 1Password 2SKD (`srp.py`), and Welch t-test timing statistics (`stats.py`).
- **Safety & sandboxes (`clearwing/safety/`, `clearwing/sandbox/`):** Prompt-injection and shell guardrails (60 injection regexes and 40 dangerous-command regexes, recursive base64 decode, Unicode homograph normalization, shlex root-`rm` parser), per-session JSONL audit and cost metrics, CVSS v3.1 scoring/dedup, and 3 sandbox backends behind `SandboxBackend`: hardened Docker (`network_mode="none"`, `cap_drop=["ALL"]`, seccomp profiles, optional gVisor, digest pinning, air-gapped export/import bundles), external `unix://` / `fd://` JSON-RPC 2.0 sandbox, and Kubernetes pods. Kali attack containers (`agent/tools/ops/kali_docker_tool.py`) are deliberately separate and approval-gated.
- **Data, runners & observability (`clearwing/data/`, `clearwing/runners/`, `clearwing/observability/`):** SQLite scan DB, 19-entity/21-relation NetworkX `KnowledgeGraph`, SQLite WAL + FTS5/embedding episodic and semantic memory, JSON session store, `CICDRunner` + SARIF, flat/tiered `ParallelExecutor`, DAG `WorkflowEngine`, and privacy-safe OpenTelemetry + OpenInference spans (inputs/outputs hidden by default) + Prometheus metrics + `CostTracker`.
- **Benchmarks, evals & tests (`clearwing/bench/`, `clearwing/eval/`, `evaluations/`, `tests/`):** 5-tier OSS-Fuzz crash severity ladder, A/B preprocessing eval, Phase-0 paired local-vs-frontier ablations, 7-variant FFmpeg counterfactual proof cutover gates, 19 CVE shell harnesses (`evaluations/latest.json`: 9 PASS / 9 FAIL), `projects/1password/` engagement archive, and 220 test files (`63,173` non-blank lines, led by 66 SourceHunt suites).

## Complete CLI reference (25 subcommands)

Registered in `clearwing/ui/commands/__init__.py`:

| Command | Aliases / Key modes | Purpose |
| --- | --- | --- |
| `setup` | `init` | Interactive provider wizard (API keys, OAuth, local LLMs, model roles) writing `~/.clearwing/config.yaml` |
| `doctor` | `--json`, `--skip-llm-invoke` | Checks Python, LLM credentials + live `PONG`, Docker daemon, external CLI tools, extras, and network |
| `scan` | `-p`, `-s`, `-e` | Classic `CoreEngine` port, service, OS, vulnerability scan, and optional exploit |
| `asm` | `scan`, `monitor`, `sweep`, `report`, `list` | Passive-first external discovery, delta monitoring, host sweeps, KEV/EPSS triage |
| `interactive` | TUI (default), `--no-tui` | Interactive ReAct pentest chat in Textual TUI or Rich REPL with session resume |
| `operate` | `--mission`, `--machine-fd` | Autonomous goal-driven `OperatorAgent` loop with escalation prompts |
| `sourcehunt` | `legacy`, `proof`, `recursive` | Source hunting plus `--nday`, `--reveng`, `--retro-hunt`, `--elaborate`, `--watch`, `--webhook` |
| `campaign` | `run`, `status`, `pause`, `resume`, `report` | Multi-repo SourceHunt orchestration from YAML with shared pool and budget |
| `remediate` | `run`, `validate`, `status`, `policy-init` | Policy-gated fix DTOs, report-only or transactional apply, 3-persona validation |
| `disclose` | `queue`, `review`, `validate`, `send`, `verify` | Human 90-day CVD workflow, MITRE/HackerOne templates, SHA-3 commitments |
| `ci` | `--output json\|sarif` | Headless CI/CD pentest runner with cost/time caps and severity exit codes (`0`/`1`/`2`) |
| `parallel` | `--targets` | Concurrent multi-target scans via `ParallelExecutor` |
| `webui` | default `127.0.0.1:8899` | Launches FastAPI + WebSocket single-page web console |
| `mcp` | stdio | Starts JSON-RPC 2.0 MCP server exposing Clearwing tools to external clients |
| `tool` | `catalog`, `call` | Lists tool JSON schemas or invokes any registered tool directly |
| `prestage` | `preload-images` | Digest-pins sandbox base images and exports/imports air-gapped bundles |
| `models` | `--list-providers`, `--task` | Previews vendor-neutral model role resolution, failover, and inference validation |
| `config` | `--set`, `--show-provider` | Inspects or updates YAML config and resolved LLM endpoint |
| `bench` | `ossfuzz`, `compare` | Runs OSS-Fuzz 5-tier crash severity benchmark and diffs JSON results |
| `eval` | `preprocessing`, `sourcehunt-*` | A/B preprocessing eval, Phase-0 ablations, calibration, counterfactuals, mechanism promotion |
| `visualize` | `vis-network` | Renders interactive dark-mode callgraph HTML from a repo or checkpoint, or a proof-session explorer with `--proof` |
| `graph` | D3.js v7 | Renders interactive HTML attack graph from `KnowledgeGraph` |
| `sessions` | `--target` | Lists past interactive sessions, costs, and captured flags from `SessionStore` |
| `history` | target filter | Queries SQLite scan history from `clearwing.db` |
| `report` | `-f text\|json\|html\|markdown`, `-o FILE` | Renders the target's latest stored scan from SQLite in the chosen format, to the terminal or a file |

## Observed code-vs-docs discrepancies and caveats

The following gaps were observed directly in source files at `1197e63` and are preserved here rather than smoothed over:

- **Tool counts:** `README.md`, `docs/index.md` and `docs/architecture.md` cite 134 tools, matching `get_all_tools()`. The code registers **134** built-in `@tool` tools in `get_all_tools()` plus **27** `NativeToolSpec` hunt tools (**161** total).
- **Stale `mkdocs.yml` & `docs/index.md` metadata:** `mkdocs.yml` still describes Clearwing as "built on LangGraph" (replaced by native `NativeAgentGraph` on `genai-pyo3`), and `docs/index.md` links to `1password_ctf.md`, which resides at `projects/1password/1password_ctf.md` rather than `docs/`.
- **Specialist `.invoke()` mismatch:** `clearwing/agent/specialists/planner_agent.py` and `blue_agent.py` call `self.llm.invoke(...)`, whereas `_create_llm()` returns `AsyncLLMClient` (`chat`/`achat`/`aask_text`).
- **Web UI API-key coverage:** In `clearwing/ui/web/app.py`, when `CLEARWING_WEB_API_KEY` is set, `Depends(require_api_key)` guards `/api/sessions*`, `/api/operate*`, `/api/disclosure/*`, `/api/asm/*`, and `/api/proof/*`, and `_ws_authenticate` guards `/ws/agent` (`static/index.html` sends the key as its first `auth` message). Only `/`, `/api/health`, `/api/metrics`, and `/api/metrics/prometheus` are served without a key.
- **Unused dependencies, packaging gaps, and stubs:** `pyproject.toml` declares `reportlab>=4.0.0` with no PDF generator in `clearwing/reporting/`, and omits `core/skills/crypto/*.md` from `package-data`. `PrivilegeEscalator._execute_command` raises `NotImplementedError` (there is no session to the target), two of the four CVEs in `rce_exploits.py` (`NOT_IMPLEMENTED`) return `not_implemented` without sending anything, and Shodan/Censys enrichment appears only as config key names in `core/config.py` and in the `discovery_tools.py` docstring (no code queries either service). `PayloadCorpus` and `PayloadEncoder` have no internal callers, and `OTScanner` is omitted from `clearwing/scanning/__init__.py`.

## Verification basis and unverified scope

- **Verified by direct source inspection:** Every file count, line count, tool count, class/function symbol, CLI subcommand, pipeline stage, and discrepancy above was read or counted directly from the repository at commit `1197e63`: file counts with `git ls-tree`, line counts as non-blank lines with `git grep -c -E '\S'`, and tool counts by parsing the `@tool` decorators and `NativeToolSpec` constructions under `clearwing/agent/tools/`.
- **Not executed during this documentation pass:** Unit/integration pytest suites, Docker/Kubernetes/Kali sandbox containers, live LLM provider API calls, and `mkdocs build` were not executed as part of writing this guide.
