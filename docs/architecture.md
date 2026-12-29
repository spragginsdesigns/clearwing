# Architecture

Clearwing is organized around two complementary pipelines that share
a common Finding type, sandboxing layer, knowledge graph, and event
bus.

```
┌───────────────────────────────────────────────────────────────────┐
│                         clearwing.cli                              │
│  (scan, sourcehunt, interactive, operate, mcp, parallel, webui)   │
└─────────────────┬───────────────────────────────┬─────────────────┘
                  │                               │
                  ▼                               ▼
┌─────────────────────────┐      ┌────────────────────────────────┐
│  Network-pentest agent  │      │   Source-code hunter           │
│  clearwing.agent.graph  │      │   clearwing.sourcehunt.runner  │
│                         │      │                                │
│  build_react_graph      │      │  Preprocessor → Ranker → Pool  │
│    ├── ToolNode         │      │   → Hunter (per-file ReAct)   │
│    ├── input guardrail  │      │   → Adversarial Verifier      │
│    ├── output guardrail │      │   → Exploiter → Auto-Patcher  │
│    └── flag detector    │      │   → Variant Loop → Reporter   │
└────────┬────────────────┘      └───────┬────────────────────────┘
         │                                │
         │    ┌───────────────────────────┘
         │    │
         ▼    ▼
┌───────────────────────────────────────────────────────────────────┐
│                       Shared substrate                            │
├───────────────────────────────────────────────────────────────────┤
│  clearwing.findings.Finding  — the one canonical finding type     │
│  clearwing.capabilities      — runtime subsystem detection        │
│  clearwing.sandbox           — Docker-based sanitizer containers  │
│  clearwing.data.knowledge    — attack-graph + finding-graph DB    │
│  clearwing.data.memory       — episodic + session memory          │
│  clearwing.core.events       — process-wide pub/sub event bus     │
│  clearwing.observability     — cost tracker + Prometheus metrics  │
│  clearwing.safety            — guardrails, audit log, scoring     │
└───────────────────────────────────────────────────────────────────┘
```

## The network-pentest agent (`clearwing.agent.graph`)

A native ReAct loop with 132 built-in tools, driven by `clearwing.agent.runtime`
on top of `clearwing.llm.native.AsyncLLMClient` (the `genai-pyo3` bridge
to rust-genai). The graph has two nodes:

- **`assistant`** — invokes the LLM with the current state and the
  full tool registry. Emits an AIMessage; detects CTF-style flags in
  the content; records cost + token usage; triggers the audit logger
  and context summarizer when the respective subsystems are loaded.
- **`guarded_tools_node`** — intercepts every tool call before it
  reaches the actual tool implementation:
  - **Output guardrail** — checks `kali_execute` commands against a
    denylist (`rm -rf /`, raw disk writes, etc.) and emits a warning
    event if blocked.
  - **Input guardrail** — validates tool arguments on the inbound
    side for scanners (`scan_ports`, `scan_vulnerabilities`,
    `detect_services`, `detect_os`) so a hallucinated `target=` can't
    blast a production host.
  - Executes the tool via `ToolNode`, then feeds each ToolMessage
    through the episodic-memory recorder, the knowledge-graph
    populator, and the state updater.

The loop terminates when the assistant returns no tool_calls — the
runtime's inner while-loop falls out and the graph returns.

### Capability gating

`clearwing/capabilities.py` probes each of the six optional subsystems
(`guardrails`, `memory`, `telemetry`, `events`, `audit`, `knowledge`)
at import time and exposes `capabilities.has(name)`. The graph's
init block decides whether to instantiate each subsystem based on
a user flag AND the capability being present — so a stripped install
degrades gracefully instead of crashing on first use.

## The source-code hunter (`clearwing.sourcehunt`)

MCP never registers the interactive agent's unrestricted SourceHunt tools.
[Operator approval](cli.md#sourcehunt-approvals) binds a single review to a
verified snapshot, provider, model and budget. The server reserves the grant
with an atomic directory creation. A child process runs with a temporary home,
an explicit environment and a dedicated credential on stdin. It uses the
existing run ledger and returns findings to the requesting server. This
isolates provider configuration but does not create an OS sandbox.

The sourcehunt pipeline is staged, not looped. Each stage produces
input for the next:

1. **Preprocess** — clone, enumerate source files, static-scan with
   regex/AST patterns, tag files by concern (`memory_unsafe`,
   `parser`, `crypto`, `auth_boundary`, `syscall_entry`, `fuzzable`),
   build a tree-sitter callgraph, propagate attacker-reachability,
   optionally run a Semgrep sidecar, and run an intra-procedural
   taint analyzer that traces source→sink paths in C/Python.
2. **Rank** — score each file on three axes (`surface * 0.5 +
   influence * 0.2 + reachability * 0.3`). The influence axis exists
   specifically to catch "boring" files whose definitions propagate
   across many callers — the case a single-axis ranker drops.
3. **Harness generator** (`--depth deep` only) — for every rank-4+
   parser/fuzzable C/C++ file, ask the LLM to write a libFuzzer
   harness, compile it together with that file in the sandbox (clang,
   ASan + UBSan), run for a per-file budget, capture any crashes and
   the inputs that caused them. Hunters for fuzzed files then get
   the easier "explain this crash" prompt instead of cold-reading.
   A crash found by fuzzing (here or by a hunter's `fuzz_harness` tool)
   is saved on the finding as a `reproducer`: the harness source, the
   target file and the crashing input. The stability check and the
   patch gates rebuild that harness and rerun that input, so a crash
   in a library function can be replayed even though the file has no
   `main()` of its own.
   Every one of these builds tries the target file alone first. When
   the linker reports functions defined elsewhere, the project's other
   C/C++ files are compiled with the same sanitizers into one static
   library and the link is repeated with it, so only the files the
   target needs are pulled in. This does not run the project's own
   build: a file that needs generated headers or build-system macros
   still fails to build and is reported as not replayed.
4. **Tiered hunt** (`clearwing.sourcehunt.pool.HunterPool`) — files
   split into Tier A/B/C by priority. Budget allocated 70/25/5 with
   rollover. Tier C files get a narrower `build_propagation_auditor_tools(ctx)`
   set (no compile/run, just grep/read/record) to stay cheap.
   Hunters dispatch to one of six specialists based on tags +
   language: `kernel_syscall`, `crypto_primitive`, `web_framework`,
   `memory_safety`, `logic_auth`, `general`.
5. **Adversarial verify** — a second-pass `Verifier` agent with
   independent context steel-mans BOTH sides (pro-vuln AND
   counter-argument) and finds tie-breaker evidence. Gated on
   `evidence_level >= static_corroboration` by default to avoid
   burning budget on suspicion-only findings. A reply without a clear
   `is_real` true/false is a verifier error, not a refutation: the
   finding stays unverified and the run is marked incomplete.
6. **Patch oracle** — writes a minimal defensive fix, recompiles in
   the sandbox, re-runs the PoC. Crash gone → causally validated,
   bump to `root_cause_explained`. Crash survives → theory suspect.
7. **Mechanism memory** — extracts abstract mechanisms from verified
   findings ("length field trusted before alloc; size_t wrapping")
   and persists them to a cross-run JSONL store. On subsequent runs,
   mechanism recall (pure-Python TF-IDF or optional chromadb
   embeddings) injects hint context into hunter prompts.
8. **Variant hunter loop** (up to 3 iterations) — for each verified
   finding, generate a grep regex + semantic description, search the
   codebase for structural matches, surface each as a variant finding.
   Runs until fixpoint — each pass's new seeds feed the next pass's
   pattern generation, compounding finding density inside one run.
9. **Exploit triage** — only on findings with sanitizer crash
   evidence (`>= crash_reproduced`). Successful PoC bumps severity
   to critical. `exploit_success` is `false` only when an attempt ran
   and failed. If it never ran (the sandbox did not start, the agent
   got no model reply, or the reply says nothing was attempted), the
   field stays `null` and `exploit_notes` has the reason.
10. **Auto-patch** (opt-in) — on verified critical/high findings
    with `>= root_cause_explained`, write a minimal fix, recompile,
    re-run the PoC. Only validated patches (PoC stops crashing after
    apply) are included in the report. Optional `--auto-pr` opens
    draft PRs via the `gh` CLI.
11. **Report** — SARIF + markdown + JSON, findings sorted by
    evidence level descending. SARIF has one rule per CWE, which
    describes the weakness class, and one result per finding, with
    that finding's evidence in `properties.details` and the exploit
    outcome in `properties.exploit_*`. `exploit_success` is absent
    when no attempt ran. Optional `--export-disclosures`
    writes pre-filled MITRE CVE-request and HackerOne templates for
    every verified finding `>= root_cause_explained`.

## The shared Finding type

`clearwing.findings.Finding` is the single canonical finding
dataclass. It's a strict superset of every legacy shape:

- sourcehunt hits (file, line_number, cwe, evidence_level, crash_evidence, ...)
- CICDRunner network findings (target, port, protocol, cve, cvss, ...)
- SourceAnalyzer static hits (file_path, line_number, severity, ...)

Converters in `clearwing.findings.types` bridge between `Finding`
and the two external shapes that still need dict form:
`from_cicd_dict` / `to_cicd_dict` and `from_analysis_finding`. The
old `SourceFinding` TypedDict was unified into `Finding` in Phase 3.

The `Finding` class carries a small dict-style access shim
(`__getitem__`, `__setitem__`, `get()`, `__contains__`) that lets
the `apply_verifier_result` / `apply_exploiter_result` /
`apply_patch_attempt` merge functions accept either a `Finding`
dataclass or a plain dict. Test fixtures lean on this heavily.

### Evidence levels for live findings

Findings from the network-pentest agent stay plain dicts in agent state.
`clearwing.findings.live_checks` gives them their own three-rung ladder,
separate from the source-hunt ladder (`EVIDENCE_LEVELS` in
`clearwing.findings.types`):

| Level | Meaning |
|-------|---------|
| `suspicion` | Nothing replayable backs the finding: a banner or version match, a `record_finding` call, or a check that did not pass. |
| `observed` | Code sent the finding's HTTP check once; the response met the expectation and the control request's response did not. Confirmed exploit results also get this level. |
| `reproduced` | The same stored check was sent again later and passed again. |

Two agent tools in `clearwing/agent/tools/recon/finding_check_tools.py`
move a finding up the ladder:

- `record_http_finding` takes the proving request (method, URL, headers,
  body), the expectation (a status code and/or text that must be in the
  body) and a required control request on the same scheme, host and port.
  It sends both through `proxy_request` and stores the check with the
  finding.
- `replay_finding` sends a recorded finding's check again by id.

The model never sets a level. Each passing check climbs one rung, a
failing check changes nothing, and a level is never lowered; the outcome
of the last check is kept beside it. `generate_report` and `save_report`
read levels from the tools' own store, so a level typed into their input
is ignored. Reports and `clearwing operate` print the level with the
check's URL and expectation.

The network agent and reporter return generated reports in memory.
Neither offers `save_report`, and the default MCP policy also denies it.
Operators can export a report to a path they choose through the CLI.

A level says that a response met the stated expectation, not that the
finding's description is true. If the expected text is part of the
request itself, a server that only echoes its input passes; the outcome
flags this (`expectation_text_in_request`) and reports say so. Only the
first 5000 characters of a response body are searched.

### API testing tools (JWT and GraphQL)

Five tools in `clearwing/agent/tools/recon/` cover API testing. Each sends
its requests through `proxy_request`, reports what it saw under `evidence`
and `observations`, and reports a weakness only when the responses show it.

| Tool | Sends | Reports |
|------|-------|---------|
| `jwt_inspect` | nothing | Header and claims decoded without verifying, the algorithm, key reference headers (`kid`, `jku`, `x5u`, `jwk`, `x5c`), where `exp`/`nbf`/`iat` stand, structural problems. |
| `jwt_test_signature_checks` | up to 6 requests | Whether a forged token (one added claim with the original signature, or alg `none`, `None` or `NONE` with no signature) gets the same status and body as the original. |
| `jwt_crack_hmac_secret` | nothing | Whether a short built-in list or the caller's wordlist (at most 10000 entries) holds the HS256/384/512 secret. Other algorithms return `not_hmac`. |
| `graphql_probe` | up to 4 requests | Whether the URL is a GraphQL endpoint, whether introspection is enabled, and a bounded summary of the schema. |
| `graphql_test_limits` | up to 6 requests | Whether batching, aliases and a query nested 10 levels deep are accepted. |

The rules that keep a result from overstating:

- `jwt_test_signature_checks` needs the original token to get a 2xx
  response and the request without a token to get a different status. If
  the endpoint answers the same without a token, the status is
  `endpoint_not_protected` and nothing is said about the JWT. A forged
  token counts as accepted only when status and body both equal the
  original's, because some servers answer a bad token with 200 and an
  error message. Equal bodies only count when the body is not empty and
  both were seen whole, so `HEAD` is refused and a body longer than the
  10000 characters the proxy history keeps gives `inconclusive`. A 429 or
  5xx response is never read as acceptance, refusal or protection.
- `jwt_crack_hmac_secret` reports a secret only when the signature
  recomputed with it equals the token's.
- `graphql_probe` requires `{__typename}` to return a type name and a JSON
  request that is not GraphQL not to. A server that returns the same JSON
  to everything is `not_graphql`. Introspection counts as enabled only when
  the schema query returns a named root query type of kind `OBJECT`, and
  is reported as not known (`null`) when that query got no answer.
- `graphql_test_limits` returns observations, not findings. Its depth test
  first sends a shallow query on the same field, so a server that refuses
  introspection is reported as "not tested" instead of "depth limited".

`jwt_test_signature_checks` and `graphql_probe` return a `finding_check`
when they find something: the arguments for `record_http_finding`, with
the control request already chosen (no token; a plain `{__typename}`
query). Recording it gives the finding the level `observed`, and
`replay_finding` raises it to `reproduced`. The `api_testing` skill
(`load_skills`) gives the agent this order: inspect, test, record, replay.

A check's headers can hold a bearer token or a session cookie. The stored
check keeps them so a replay sends the same request. The JSON report and
the operator result (console and web API) go through
`finding_without_credentials`, which keeps the header names and replaces
the values of `Authorization`, `Proxy-Authorization`, `Cookie`,
`X-Api-Key` and `X-Auth-Token` with `[redacted]`. The text, HTML and
Markdown reports print only the check's method, URLs and expectation.

Limits: only Bearer tokens and JSON POST GraphQL endpoints are tested.
Bodies are read from the proxy history, which keeps their first 10000
characters, so a schema listing larger than that is reported as too large
to summarize.
Algorithm confusion, `kid`/`jku` injection and GraphQL field-level
authorization have no tool and are described in the skill as manual tests.

## The sandbox layer

`clearwing.sandbox` provides per-hunter disposable sandboxes with prepared
toolchain environments (ASan+UBSan primary, MSan variant, optional LSan/TSan).
`HunterSandbox` depends on the runtime-neutral `SandboxBackend` and
`SandboxInstance` protocols. Docker is the default backend; a trusted
supervisor can instead provide the same lifecycle over the
[JSON-RPC socket adapter](sandbox-backends.md). Each `HunterContext`
(`clearwing.agent.tools.hunt.sandbox.HunterContext`) owns:

- A primary `SandboxInstance` attached at hunt start from an opaque prepared
  environment reference.
- A `sandbox_manager` reference for spawning sanitizer-variant
  containers on demand (e.g., an MSan run for a specific finding).
- A cache of variant containers that tears down in `cleanup_variants()`
  when the hunter finishes.

The sandbox is read-only under `/workspace` (the cloned repo is mounted or
materialized there) and read-write under `/scratch` (where the hunter's
`write_test_case`, `compile_file`, and `fuzz_harness` tools emit
artifacts). Exec timeout, memory limit, and the workspace mount are
all configured per-container.

Backend configuration is deployment-owned. If
`CLEARWING_SANDBOX_ENDPOINT` is unset, the original local Docker behavior is
used. See [Sandbox backends](sandbox-backends.md) for the extension contract
and transport security requirements.

## The knowledge graph

`clearwing.data.knowledge.KnowledgeGraph` is a networkx-backed
attack graph that persists to `~/.clearwing/knowledge_graph.json`.
The network-pentest agent populates it with Target / Port / Service
/ Vulnerability / Exploit entities and the relationships between
them (`HAS_PORT`, `RUNS_SERVICE`, `AFFECTED_BY`, `EXPLOITED_WITH`).
The source-hunt pipeline adds File / Finding / CVE entities with
`HAS_FILE`, `HAS_FINDING`, `VARIANT_OF`, `RELATED_TO_CVE`.

Across sessions, this gives the interactive agent a memory of what's
been found — ask "what did we learn about 10.0.0.5" and the loader
pulls back the relevant subgraph.

`GraphReasoner` ranks paths through that graph. `attack_paths(source, target)`
returns the easiest paths first, and `blast_radius(source)` returns everything
reachable with the easiest path to each entity. Ties are ordered by entity id.
The agent asks through `query_knowledge_graph`: "attack paths from A to B",
"blast radius of A".

Each hop costs `1 + 9 * (1 - ease)`, and a lower cost is easier for an attacker:

| Hop | `ease` |
|---|---|
| Known exploited (`known_exploited`, CISA KEV) | 1 |
| Has a `cvss` or `epss` score | `max(cvss / 10, epss)` |
| Weakness without a score (a `cvss` of 0.0 counts as missing) | 0.5 |
| No weakness involved, such as host to port | 1 |

Paths follow the direction of the relationships, so they are only as complete as
the graph. The scanners record `cvss`. Nothing stores `epss` or
`known_exploited` in the graph yet, and pivots between hosts have to be added as
relationships.

## Tool organization

The agent tool set lives in eight domain subdirs:

```
clearwing/agent/tools/
├── scan/        # scanner_tools — port, service, vuln, os
├── exploit/     # exploit_tools, exploit_search, payload_tools
├── hunt/        # sandbox, discovery, analysis, reporting — for
│                  the source-hunt ReAct hunters, not the network agent
├── recon/       # browser_tools, proxy_tools, pivot_tools, jwt_tools, graphql_tools
├── crypto/      # srp_tools, kdf_tools, vault_tools, credential_tools,
│                  timing_tools, recovery_tools, mycelium_tools
├── ops/         # kali_docker_tool, mcp_tools, dynamic_tool_creator, skill_tools
├── data/        # knowledge_tools, memory_tools, analysis_tools, cve_tools
└── meta/        # utility_tools, remediation_tools, reporting_tools,
                   sourcehunt_tools, wargame_tools, ot_tools
```

`clearwing.agent.tools.__init__.get_all_tools()` is a pure aggregator
that composes the network agent's 132 built-in tools. The
sourcehunt pipeline uses its own tool factory in
`clearwing.agent.tools.hunt.__init__.build_hunter_tools(ctx)` — a
different lineage that never appears in `get_all_tools()`.
