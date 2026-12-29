# Web API — `/ws/agent` event schema

The Clearwing web UI backend (`clearwing.ui.web.app`, started by
`clearwing webui`) exposes a FastAPI server with a single real-time
WebSocket endpoint. Commit `dd5f093` wired the in-process
[`EventBus`](architecture.md) into that WebSocket so external
consumers (dashboards, CI tailers, custom TUIs) can follow campaign /
sourcehunt / validator / disclosure / benchmark / eval progress
without polling the REST API.

This page documents every message that crosses the wire. Field types
are drawn from the dataclasses in `clearwing/core/event_payloads.py`
and the `emit_*` call sites — no "optional" marker appears here
unless the underlying payload type is genuinely `T | None`.

## Connection

| | |
|---|---|
| URL | `ws://<host>:<port>/ws/agent` (default host/port: whatever `clearwing webui` binds to) |
| Subprotocol | none — plain JSON-text frames |
| Auth | the `CLEARWING_WEB_API_KEY` value, see [Authentication](#authentication); the endpoint is disabled when the variable is unset |
| CORS | origins listed in `CLEARWING_WEB_CORS_ORIGINS` (none by default) - the frontend is served from the same FastAPI app |

### Authentication

Everything that reads or changes engagement data requires the key the
server was started with in `CLEARWING_WEB_API_KEY`. REST callers send it
in the `X-API-Key` header and get `401` without it.

| Route | Key required |
|---|---|
| `/ws/agent` | yes |
| `/api/operate`, `/api/operate/{session_id}` | yes |
| `/api/sessions`, `/api/sessions/{session_id}` | yes |
| `/api/disclosure/*` (reads and writes) | yes |
| `/api/asm/*` | yes |
| `/api/proof/*` | yes |
| `/api/metrics`, `/api/metrics/prometheus` | no: aggregate counters and cost only |
| `/api/health`, `/`, `/static/*`, `/docs`, `/redoc`, `/openapi.json` | no |

If `CLEARWING_WEB_API_KEY` is unset the protected routes are disabled,
not opened: `/api/operate*` and `/api/sessions*` answer `503`,
`/api/disclosure/*`, `/api/asm/*` and `/api/proof/*` are not mounted (`404`), and
`/ws/agent` refuses the handshake (HTTP `403`).

A WebSocket client proves it knows the key in one of two ways:

- **In the handshake**, for scripted clients: the `X-API-Key` header. A wrong
  key is refused before the socket is accepted, which a client sees as HTTP
  `403`. An `api_key` query parameter is always refused because uvicorn and
  most reverse proxies write query strings to their access logs.
- **In the first message**, for browsers, which cannot set headers on a
  WebSocket and should not put a key in a URL that gets logged:

  ```json
  {"type": "auth", "api_key": "<CLEARWING_WEB_API_KEY>"}
  ```

  The server replies `{"type": "authenticated"}`. Any other first
  message, a wrong key, or 10 seconds of silence closes the socket with
  code `1008`. No agent is created and no events are sent before that.

The bundled page asks for the key in its own field, keeps it only in that
field, and always uses the first-message form.

### Prometheus

`GET /api/metrics/prometheus` returns the text exposition format
(`text/plain; version=0.0.4`). With OTLP export configured it serves the
metrics collected from the `EventBus`; otherwise it serves the token, cost
and tool-call totals that `/api/metrics` reports.

### Lifecycle

1. **Accept.** Client opens the WebSocket and authenticates. The server
   subscribes handlers to the `EventBus` event types listed in
   [Server → client events](#server--client-events).
2. **Start.** Client sends a `start` frame to create an agent and a
   session id. Server replies with a `started` frame.
3. **Stream.** Client sends `message` and `approve` frames; server
   streams `agent_message` frames from the agent runtime's `astream` loop
   **plus** any bus-emitted events produced by the agent's tools,
   the sourcehunt pipeline, the validator, etc. Events are drained
   from an internal `asyncio.Queue` every ~100 ms between client
   receives.
4. **Disconnect.** Either side closes. On disconnect the server
   unsubscribes every bus handler it registered for this connection.

## Client → server messages

Every client frame is a JSON object with a `type` discriminator.

### `start`

Initializes an agent session. Must be sent before `message` or
`approve` (both require a live graph/config).

```json
{
  "type": "start",
  "target": "10.0.0.1",
  "model": "claude-sonnet-4-6",
  "base_url": "https://api.anthropic.com",
  "api_key": "sk-ant-..."
}
```

`target`, `base_url`, and `api_key` are forwarded to
`create_agent(...)`; they default to empty / `None` if omitted.
`model` defaults to `"claude-sonnet-4-6"`.

### `message`

Sends a user turn into the ReAct graph.

```json
{"type": "message", "content": "scan ports on the target"}
```

### `approve`

Resumes a graph that paused at an approval interrupt.

```json
{"type": "approve", "approved": true}
```

## Server → client envelope

All bus-forwarded events share one envelope:

```ts
interface BusEnvelope<T> {
  type: string;   // one of the event names listed below
  data: T;        // payload — a plain JSON object (dataclasses are `asdict`-ed)
}
```

Three server frames do **not** use this envelope because they are
emitted inline by the WebSocket handler itself rather than forwarded
from the bus — `started`, the streaming `agent_message` reply, and
the inline `error` frame. Their shapes are documented under
[Inline server frames](#inline-server-frames).

Payload serialization rules (see `agent_websocket` in
`clearwing/ui/web/app.py`):

- `dict`, `list`, `str`, `int`, `float`, `bool`, `None` → passed
  through unchanged.
- dataclass (`__dataclass_fields__`) → `dataclasses.asdict(...)`.
- Anything else → `str(data)`.

## Server → client events

The bus supports 17 `EventType` values; the WebSocket handler
forwards 14 of them. Three are deliberately **not** forwarded:
`STATE_CHANGED`, `USER_INPUT`, `USER_COMMAND` (they describe
client-driven transitions the client already knows about).

### `agent_message`

Fires whenever the agent (or any subsystem) calls
`EventBus().emit_message(...)`.

Payload:

| Field | Type | Notes |
|---|---|---|
| `content` | `string` | Human-readable message text. |
| `type` | `string` | Message category — `"info"`, `"warn"`, `"error"`, or other caller-defined tag. Defaults to `"info"`. |

```json
{
  "type": "agent_message",
  "data": {"content": "Enumerating services on 10.0.0.1", "type": "info"}
}
```

Note: the inline non-bus `agent_message` frame produced by the
agent runtime's streaming loop has a different payload — see
[Inline server frames](#inline-server-frames).

### `tool_start`

Fires when a tool invocation begins
(`emit_tool(name, "start", data)`).

| Field | Type | Notes |
|---|---|---|
| `tool` | `string` | Tool name (e.g. `"scan_ports"`). |
| `phase` | `string` | Always `"start"` for this event. |
| `data` | `any` | Caller-supplied context — usually the tool's input args. |

```json
{
  "type": "tool_start",
  "data": {
    "tool": "scan_ports",
    "phase": "start",
    "data": {"target": "10.0.0.1", "ports": "1-1024"}
  }
}
```

### `tool_result`

Fires when a tool invocation finishes
(`emit_tool(name, "end", data)`).

| Field | Type | Notes |
|---|---|---|
| `tool` | `string` | Tool name. |
| `phase` | `string` | Typically `"end"` / `"result"`. |
| `data` | `any` | Tool output, truncated for transport where applicable. |

```json
{
  "type": "tool_result",
  "data": {
    "tool": "scan_ports",
    "phase": "end",
    "data": {"open": [22, 80, 443], "duration_s": 4.2}
  }
}
```

### `flag_found`

Fires whenever the agent detects a flag-like token
(`emit_flag(flag, context)`).

| Field | Type | Notes |
|---|---|---|
| `flag` | `string` | The captured flag literal. |
| `context` | `any` | Surrounding evidence — usually the file path or tool output line. |

```json
{
  "type": "flag_found",
  "data": {
    "flag": "flag{sql_injection_on_login}",
    "context": "HTTP response body at /login?id=1'"
  }
}
```

### `cost_update`

Periodic running-cost tick (`emit_cost(tokens, cost_usd)`).

| Field | Type | Notes |
|---|---|---|
| `tokens` | `integer` | Cumulative tokens for the session. |
| `cost_usd` | `number` | Cumulative USD cost for the session. |

```json
{"type": "cost_update", "data": {"tokens": 18432, "cost_usd": 0.27}}
```

### `approval_needed`

Fires when the guardrail / approval layer pauses on a destructive
operation and waits for a human `approve` frame.

| Field | Type | Notes |
|---|---|---|
| `prompt` | `string` | Human-readable description of the pending action. |

Other implementation-specific fields (tool name, args) may accompany
`prompt`; consumers should preserve unknown fields.

```json
{
  "type": "approval_needed",
  "data": {"prompt": "Run `msfconsole exploit/multi/http/struts2_namespace_ognl`?"}
}
```

### `error`

Fires on `EventType.ERROR`. Unlike the inline error frame, bus-routed
errors go through the standard `{type, data}` envelope.

| Field | Type | Notes |
|---|---|---|
| `data` | `any` | Whatever the emitter passed — typically a string message or a `{"message": ..., "where": ...}` dict. |

```json
{"type": "error", "data": "provider timeout after 30s"}
```

### `campaign_progress`

Fires from `clearwing/sourcehunt/campaign.py` whenever a project in a
multi-project campaign transitions (start, finish, error). Payload
is `CampaignProgressPayload`.

| Field | Type | Notes |
|---|---|---|
| `campaign_name` | `string` | |
| `projects_completed` | `integer` | Count of targets whose state is `"completed"`. |
| `projects_total` | `integer` | Total targets declared in the campaign config. |
| `current_project` | `string` | Repo currently being processed — `""` between projects. |
| `status` | `string` | One of `"running"`, `"completed"`, `"error"`. |
| `cost_usd` | `number` | Budget spent so far across the campaign. |
| `findings_total` | `integer` | Sum of findings across all projects. |
| `verified_total` | `integer` | Subset of `findings_total` that passed validator gating. |

```json
{
  "type": "campaign_progress",
  "data": {
    "campaign_name": "q2-oss-audit",
    "projects_completed": 3,
    "projects_total": 12,
    "current_project": "https://github.com/FFmpeg/FFmpeg",
    "status": "running",
    "cost_usd": 14.82,
    "findings_total": 27,
    "verified_total": 9
  }
}
```

### `sourcehunt_stage`

Fires at every sourcehunt pipeline transition in
`clearwing/sourcehunt/runner.py`: `preprocess`, `rank`, `hunt`,
`exploit`, `report`. Payload is `SourcehuntStagePayload`.

| Field | Type | Notes |
|---|---|---|
| `session_id` | `string` | Per-run id (hex). |
| `repo` | `string` | Target repo URL. |
| `stage` | `string` | `"preprocess"` \| `"rank"` \| `"hunt"` \| `"exploit"` \| `"report"`. |
| `status` | `string` | `"started"` \| `"completed"` \| `"degraded"` \| `"error"`. |
| `findings_so_far` | `integer` | Running count at the moment the stage emitted. |
| `cost_usd` | `number` | Running per-session LLM cost. |
| `detail` | `string` | Free-form stage context, e.g. `"Enumerated 1842 files"`. |

```json
{
  "type": "sourcehunt_stage",
  "data": {
    "session_id": "7f3a2c91",
    "repo": "https://github.com/FFmpeg/FFmpeg",
    "stage": "hunt",
    "status": "started",
    "findings_so_far": 0,
    "cost_usd": 0.0,
    "detail": "1842 files"
  }
}
```

### `hunt_progress`

Fires from the hunter pool (`clearwing/sourcehunt/pool.py`) after
every per-file worker returns. Payload is `HuntProgressPayload`.

| Field | Type | Notes |
|---|---|---|
| `session_id` | `string` | Matches the parent `sourcehunt_stage` session. |
| `tier` | `string` | Pool tier name (e.g. `"high"`, `"medium"`, `"deep"`). |
| `band` | `string` | File priority band within the tier. |
| `files_completed` | `integer` | Workers in `completed`/`error`/`timeout` state. |
| `files_total` | `integer` | Total files in the hunt config. |
| `findings_this_tier` | `integer` | Findings from `completed` workers in this pool. |
| `cost_usd` | `number` | Cumulative pool spend. |
| `budget_remaining` | `number` | Remaining budget — never negative (`max(0, budget − spent)`). |

```json
{
  "type": "hunt_progress",
  "data": {
    "session_id": "7f3a2c91",
    "tier": "high",
    "band": "A",
    "files_completed": 42,
    "files_total": 180,
    "findings_this_tier": 3,
    "cost_usd": 1.87,
    "budget_remaining": 8.13
  }
}
```

### `validation_result`

Fires from `clearwing/sourcehunt/validator.py` after the adversarial
second-pass validator issues a verdict. Payload is
`ValidationResultPayload`.

| Field | Type | Notes |
|---|---|---|
| `finding_id` | `string` | Stable id of the finding being validated. |
| `axes` | `object<string, boolean>` | Axis-name → pass/fail map (`reachability`, `exploitability`, `impact`, etc.). |
| `advance` | `boolean` | Whether the verdict promotes the finding past the validator gate. |
| `severity` | `string \| null` | Validator-assigned severity; `null` if the verdict refused to rate. |
| `evidence_level` | `string` | One of the evidence-ladder rungs — `"suspicion"`, `"static_corroboration"`, `"crash_reproduced"`, `"root_cause_explained"`, `"exploit_demonstrated"`, `"patch_validated"`. |

```json
{
  "type": "validation_result",
  "data": {
    "finding_id": "sh-7f3a2c91-0004",
    "axes": {"reachability": true, "exploitability": true, "impact": false},
    "advance": false,
    "severity": "medium",
    "evidence_level": "static_corroboration"
  }
}
```

### `disclosure_update`

Fires from `clearwing/ui/commands/disclose.py` on every disclosure
workflow transition. Payload is `DisclosureUpdatePayload`.

| Field | Type | Notes |
|---|---|---|
| `finding_id` | `string` | |
| `action` | `string` | `"validated"` \| `"rejected"` \| `"sent"` (extensible — other workflow transitions may be added). |
| `reviewer` | `string \| null` | Operator handle that triggered the action; `null` for automated transitions. |
| `days_remaining` | `integer \| null` | CVD-clock days left; `90` on `sent`, `null` until the clock starts. |
| `detail` | `string` | Free-form — notes, rejection reason, or status text such as `"CVD 90-day timeline started"`. |

```json
{
  "type": "disclosure_update",
  "data": {
    "finding_id": "sh-7f3a2c91-0004",
    "action": "sent",
    "reviewer": "rob",
    "days_remaining": 90,
    "detail": "CVD 90-day timeline started"
  }
}
```

### `benchmark_progress`

Fires from `clearwing/bench/ossfuzz.py` after every benchmark target
finishes. Payload is `BenchmarkProgressPayload`.

| Field | Type | Notes |
|---|---|---|
| `mode` | `string` | Benchmark mode name (e.g. `"ossfuzz"`). |
| `targets_completed` | `integer` | Targets processed so far. |
| `targets_total` | `integer` | Total targets in this benchmark run. |
| `current_project` | `string` | Project of the target that just finished. |
| `tier_distribution` | `object<string, integer>` | Tier-name → count of findings landing in that tier. |
| `cost_usd` | `number` | Cumulative benchmark cost. |

```json
{
  "type": "benchmark_progress",
  "data": {
    "mode": "ossfuzz",
    "targets_completed": 5,
    "targets_total": 20,
    "current_project": "libxml2",
    "tier_distribution": {"high": 1, "medium": 2, "low": 3},
    "cost_usd": 2.14
  }
}
```

### `eval_progress`

Fires from `clearwing/eval/preprocessing.py` on every eval run —
once per run with `status="running"` or `"cached"`, and once again
with `"completed"` or `"error"` when the run settles. Payload is
`EvalProgressPayload`.

| Field | Type | Notes |
|---|---|---|
| `project` | `string` | Project being evaluated. |
| `config_name` | `string` | Named config under test. |
| `run_index` | `integer` | 0-based run ordinal within this config. |
| `runs_total` | `integer` | Configured runs-per-config. |
| `configs_completed` | `integer` | Configs finished before the current one. |
| `configs_total` | `integer` | Total configs in the eval. |
| `status` | `string` | `"running"` \| `"cached"` \| `"completed"` \| `"error"`. |
| `cost_usd` | `number` | USD cost for this run — `0.0` for `"running"`/`"cached"`/`"error"`. |

```json
{
  "type": "eval_progress",
  "data": {
    "project": "FFmpeg",
    "config_name": "deep-reasoning-v2",
    "run_index": 2,
    "runs_total": 5,
    "configs_completed": 1,
    "configs_total": 4,
    "status": "completed",
    "cost_usd": 0.84
  }
}
```

## Inline server frames

These frames originate in the WebSocket handler itself rather than
the `EventBus`. They share the top-level `type` discriminator but
their fields sit alongside `type`, not nested under `data` (with one
exception — the inline streaming `agent_message` and inline `error`
frames **do** nest under `data`).

### `started`

Sent exactly once in response to a client `start` frame.

```json
{
  "type": "started",
  "session_id": "a1b2c3d4",
  "target": "10.0.0.1",
  "model": "claude-sonnet-4-6"
}
```

### `agent_message` (inline)

Produced by the agent runtime's streaming loop (`NativeAgentGraph.astream`
in `clearwing/agent/runtime.py`) after each `message` turn.
Carries only the final assistant text; intermediate tool turns reach
the client as `tool_start` / `tool_result` bus frames.

```json
{
  "type": "agent_message",
  "data": {"content": "I scanned ports 1-1024; 22, 80, and 443 are open."}
}
```

### `error` (inline)

Produced when the `message` or `approve` handler catches an
exception while driving the graph.

```json
{
  "type": "error",
  "data": {"message": "ProviderTimeout: no response in 30s"}
}
```

## Events that are emitted but not forwarded

For completeness — these `EventType` values exist on the bus but the
`/ws/agent` handler does **not** subscribe to them, so they never
reach WebSocket clients:

- `state_changed`
- `user_input`
- `user_command`
- `route_changed` (see [Adaptive routing](model-roles.md#adaptive-routing))

If you need them, subscribe directly in-process via
`EventBus().subscribe(...)`.

## Proof explorer

The proof explorer shows what a proof-engine run concluded and why. It
reads a proof session directory (the one that holds `manifest.json`
with `"engine": "proof"`) and never writes to it.

### One-file page

```
clearwing visualize --proof <session_dir> -o proof.html
```

This writes a single HTML file with its styles, script and data inline.
It makes no network requests, so it can be opened from disk or attached
to a report. The command exits with status 1 if `<session_dir>` is not
a proof session. Add `--no-open` to skip launching a browser.

For each candidate the page shows:

- the obligation graph, laid out by dependency depth, with each
  obligation's status (proven, disproven, unknown, blocked, conflicting
  evidence, stale, not applicable);
- who settled each obligation: a deterministic rule, the local model,
  the frontier model, or the falsifier;
- every attempt on an obligation in order, and the context packet each
  model was sent, including its completeness manifest;
- the falsification objectives, and which obligation a counterexample
  contradicts;
- the certificate (finding, rejection or incomplete) with its reason;
- a comparison with any other candidate that was checked against the same
  proof plan, obligation by obligation, with the facts each side cites;
- the session's artifacts with their SHA-256 digests, re-hashed at
  export time.

The comparison is how to see what a guard changes: put a vulnerable
function next to its guarded twin and the obligation the guard breaks is
the first row. It only lines up what each candidate recorded. A session
stores no patch and no link between a vulnerable and a fixed version, so
the page does not claim that one candidate is the fix for the other.

A session can be opened while its run is still going. Records that are
only half written are skipped, and a dependency that was never recorded is
reported on the obligation that needs it.

Session content is treated as untrusted. It is embedded as escaped
JSON, placed in the page only as text, and the page's
Content-Security-Policy allows nothing but its own script and style.

### In the web UI

Open the web UI, enter the Web UI API key in the header and choose
**Proof explorer**. The tab lists the sessions under the sessions
directory and shows the same page the command writes, inside a sandboxed
frame that cannot reach the rest of the UI or the key.

### HTTP routes

All three routes are `GET`, require the `X-API-Key` header, and are mounted
only when `CLEARWING_WEB_API_KEY` is set.

| Route | Returns |
|---|---|
| `/api/proof/sessions` | One summary per proof session: `session_id`, `status`, `repository`, `candidate_count`, `certificate_counts`. |
| `/api/proof/sessions/{session_id}/graph` | The same JSON document the page embeds. `404` if the id is not a proof session. |
| `/api/proof/sessions/{session_id}/page` | That document rendered as the one-file page. |

Sessions are looked up as direct sub-directories of
`CLEARWING_PROOF_SESSIONS_DIR`, which defaults to the sourcehunt
results directory. A `session_id` is a single directory name; anything
that would resolve outside that directory is answered with `404`.

The graph document has these top-level keys:

| Key | Contents |
|---|---|
| `session` | Session id, run status, repository, certificate counts. |
| `candidates` | Per candidate: `nodes` (obligations with `status`, `depth`, `origin`, `attempts`, `packet_ids`, `claim_ids`, `missing_dependency_ids`), `edges` (`from` a dependency `to` its dependent), `falsification`, `certificate`, `threat_model`, `assumptions`. |
| `claims`, `evidence`, `facts`, `packets` | Records referenced by the nodes, keyed by logical id. |
| `artifacts` | Stored artifacts with `digest`, `bytes` and whether the digest still matches (`verified`). |
