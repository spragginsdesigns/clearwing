# CLI reference

```
clearwing [-h] {scan,report,history,config,interactive,graph,sessions,
                ci,parallel,mcp,operate,webui,sourcehunt,disclose,
                campaign,bench,eval} ...
```

Every subcommand supports `-h` / `--help` for flag-level details.
This page is the hand-written complement: it groups commands by
workflow and explains the non-obvious flags.

## `scan` — single-target network scan

```bash
clearwing scan <target>
  [-p PORTS]              # 22,80,443 or 1-1024; default = a list of common ports
  [-t N]                  # --threads; concurrent probes, default = 100
  [-e]                    # --exploit; try exploits for confirmed versions
  [-f text|json|html|markdown]  # report format; default = text
  [-o FILE]               # write the report to FILE in the -f format
  [-v]                    # --verbose; show debug messages on stderr
```

Every scan is a TCP connect scan, followed by service detection (banner
grab), OS detection and a CVE lookup for the services found. There are no
flags to turn these steps on or off, and there is no quiet mode: a scan is
easy for the target to notice. `-t 1` makes it slower, not hidden.

`-v` shows why a step came back empty, for example an OS probe that was
refused because raw sockets need root.

The report is always printed, and the scan is stored in `clearwing.db` in
the current directory; `-o` only adds the report file. If the database cannot
be written, for example in a read-only directory, `scan` prints a warning and
finishes normally. Every scan of a target is kept. Retrieve the latest from the
same directory with `clearwing report <target>`, or list them with
`clearwing history <target>`.

## `asm` — attack-surface management

Discover an external surface (subdomains, hosts, URLs, technologies), track what
changes over time, and feed new hosts into the scanners. Passive-first and
host-safe; never exploits automatically. See [Attack Surface Management](asm.md).

```bash
clearwing asm scan <scope|domain>     # discover the surface + report
  [--mode recon|stealth|web-assessment|external-sweep]
  [--no-scan] [--screenshot] [--notify] [-o DIR]
clearwing asm monitor <scope> [--once] [--interval S] [--no-scan]  # continuous
clearwing asm sweep <scope> [--max-parallel N]   # scan every known host
clearwing asm report <scope> [-o DIR]            # re-render the report
clearwing asm list [scope]                        # list scopes, or assets in one
```

A bare domain becomes an ad-hoc scope; named scopes are defined under `asm.scopes`
in `~/.clearwing/config.yaml`. New assets/findings notify a configured Slack or
generic webhook, and findings are prioritized with CISA KEV + EPSS.

## `sourcehunt` — source-code vulnerability hunting

```bash
clearwing sourcehunt <repo_url_or_path>
  [--branch BRANCH]           # default: main
  [--depth quick|standard|deep]
  [--budget USD]              # default: unlimited; 0 = unlimited; not with --flow recursive
  [--max-parallel N]          # default: 8
  [--tier-split A/B/C]        # default: 70/25/5; not with --flow recursive
  [--no-verify]               # skip the adversarial verifier
  [--no-exploit]              # skip exploit triage
  [--auto-patch]              # opt-in validated patch generation
                              # (validated = the PoC stops crashing AND the project's own
                              #  tests still pass; a patch that breaks them is rejected)
  [--auto-pr]                 # open draft PRs for validated patches
  [--export-disclosures]      # write MITRE + HackerOne templates
  [--reporter-name NAME]
  [--reporter-affiliation AFFILIATION]
  [--reporter-email EMAIL]
  [--model MODEL_NAME]        # override per-task model selection
  [--target-files PATH]       # repeatable exact-file hunt; bypasses ranker
  [--target-window-lines N]   # numbered first-turn window size (default: 480)
  [--base-url URL]            # OpenAI-compat endpoint (OpenRouter, Ollama, ...)
  [--api-key KEY]             # credential for --base-url
  [--output-dir DIR]          # default: ./results/sourcehunt (dev) or ~/.clearwing/results/sourcehunt
  [--format sarif markdown json all]  # default: all
```

See [LLM providers](providers.md) for the full precedence rules and
provider-specific snippets.

Depths:
- **`quick`** — preprocessor + ranker + static findings. No LLM
  hunters. Free. Useful as a sanity check or for CI.
- **`standard`** — adds sandboxed LLM hunters, adversarial verifier,
  patch oracle, mechanism memory, variant loop, exploit triage,
  taint analysis. Default mode.
- **`deep`** — adds the crash-first harness generator (libFuzzer,
  30s per file) and enables auto-patch mode. Most expensive in both
  wall time and tokens.

For a repository with C or C++ files, every depth except `quick` builds
the sandbox image with clang added (libFuzzer needs it), which makes the
image larger and the first build slower.

### Agent & prompt control (specs 001–002)

```bash
  [--agent-mode auto|constrained|deep]  # default: auto (derives from --depth)
  [--prompt-mode unconstrained|specialist]  # default: unconstrained
  [--campaign-hint OBJECTIVE]   # e.g. "bugs reachable from unauthenticated remote input"
  [--exploit]                   # instruct hunters to write exploits inline
```

- **`--agent-mode`**: `auto` derives from depth (standard/deep → full-shell
  agent with execute/read_file/write_file/think tools; quick → constrained
  9-tool hunter). `deep` forces full-shell regardless of depth.
- **`--prompt-mode`**: `unconstrained` uses a simple discovery prompt
  (Glasswing-style); `specialist` uses prescriptive checklists per CWE
  category.

### Exact-file targeting

```bash
clearwing sourcehunt /path/to/repo \
  --target-files src/parser.c \
  --target-window-lines 480
```

`--target-file`/`--target-files` is repeatable and accepts repository-relative
source files. It bypasses the ranker, filters static-analysis results to those
files, and sends each hunter an independently seeded, line-numbered source
window on its first turn. Hunters may still follow concrete callers and
callees elsewhere through their source-navigation tools. Window sizes from
40 through 500 lines are supported; 480 is the default and 160 is useful for
denser, more focused passes. To keep direct prompt fan-out bounded, a request
may contain at most 100 files, 512 windows, 2 MiB per file, and 16 MiB total;
an individual rendered window may not exceed 512 KiB.

### Band promotion & budget (spec 003)

```bash
  [--starting-band fast|standard|deep]  # override auto band selection
  [--redundancy N]              # override redundancy count for high-ranked files
  [--skip-tier-c]               # disable Tier C propagation audits; not with --flow recursive
```

Three-band promotion system: fast ($2–5), standard ($10–25), deep
($40–100). Auto-promotes when signals (findings, evidence levels) are
detected. Redundancy defaults by rank: rank 5 → 3 runs, rank 4 → 2
runs, else 1.

### Entry-point sharding & seed context (spec 004)

```bash
  [--shard-entry-points]        # shard by function-level entry point
  [--min-shard-rank N]          # minimum file rank for sharding (default: 4)
  [--seed-corpus PATH]          # local seed corpus directory
  [--seed-cves]                 # extract CVE history from git log as seed context
  [--respect-gitignore]         # exclude files matched by the repo root .gitignore
```

For high-ranked files in large projects, shards agents by function-level
entry point (syscall handler, protocol parser, fuzz target, etc.) instead
of whole-file analysis.

### Shared findings pool (spec 005)

```bash
  [--no-findings-pool]          # disable cross-agent findings pool
```

Enabled by default. Cross-agent database with root-cause deduplication
and mid-run primitive queries. Agents can query known primitives
(arbitrary_read, use_after_free, etc.) to chain findings.

### Cross-subsystem hunting (spec 006)

```bash
  [--subsystem-hunt]            # enable cross-subsystem hunting after per-file hunts
  [--subsystem PATH]            # manually specify subsystem directory (repeatable)
  [--no-per-file-hunt]          # skip per-file hunting; only run subsystem hunts
```

Auto-identifies subsystems from ranked files or accepts manual
specification. Runs after per-file hunts with the full findings pool
for cross-file interaction discovery.

### Exploit development (spec 007)

```bash
  [--exploit-budget standard|deep|campaign]  # default: auto from --depth
```

Budget bands: standard=$25/1hr, deep=$200/4hr, campaign=$2000/12hr.
Multi-turn agentic exploiter with environment shaping (recompile with
debug, inject printf, etc.) and mitigation-applicability reasoning.

### Exploit elaboration (spec 008)

```bash
  [--elaborate FINDING_ID]      # interactive HITL session to upgrade a finding
  [--elaborate-auto]            # autonomous elaboration agent (no human guidance);
                                # add --elaborate FINDING_ID to choose one finding
  [--elaborate-top N]           # elaborate top N findings by severity/primitive
  [--elaborate-cap PERCENT]     # cap at N% of verified findings (default: 10%)
  [--elaborate-session SESSION_ID]  # session to load findings from
  [--elaborate-pipeline]        # enable Stage 1.5 elaboration in the pipeline
```

Human-in-the-loop or autonomous agent for upgrading partial exploits
to higher-impact primitives. Rate-limited to top 10% of findings by
default. Both modes run their tools in the same sandbox as a hunt; if the
sandbox cannot start, the command prints the reason and exits with status 1.

### Validation (spec 009)

```bash
  [--validator-mode v1|v2]      # v1=legacy verifier, v2=4-axis validator (default)
  [--adversarial-threshold LEVEL]  # min evidence to spend verifier budget
  [--no-adversarial]            # use simpler v0.1 prompt
  [--calibrate SESSION_ID]      # interactively assign human severity ratings
```

The v2 validator evaluates four independent axes: REAL, TRIGGERABLE,
IMPACTFUL, GENERAL. Gets only the finding report + PoC (not the
discovery transcript) for independence. Calibration tracking targets
89% agreement with human reviewers.

A finding is confirmed only when every axis passes. An answer that skips an
axis, or whose accept/reject decision contradicts its own axes, is
inconclusive: the finding is neither verified nor rejected, and the run is
reported as incomplete. A crash reproduced in the sandbox confirms the finding
whatever the model answered.

### PoC stability (spec 010)

```bash
  [--no-stability-check]        # skip PoC stability verification
```

Enabled by default. Runs validated PoCs through 3 fresh containers
(20 runs each, ASLR variation). Classifies as stable (≥90%),
flaky (50–90%), or unreliable (<50%). One hardening attempt for
unreliable PoCs before archival. Race conditions (CWE-362 etc.)
use a lowered 70% threshold with 100 runs.

A fourth result, `not_replayed`, means the target could not be built or
run at all, so no run says anything about the PoC. It is reported with
the build error and is never counted as a reproduction.

How a finding is replayed depends on what it carries:

- A `reproducer` (saved when the crash came from fuzzing): the saved
  harness is rebuilt with clang against the finding's file and run on
  the saved input.
- Otherwise the `poc` text: the finding's file is built as a program
  and the text is piped to it on stdin. This needs a file with a
  `main()`.

Hardening replaces the input that is replayed. For a finding with a
`reproducer`, the hardened PoC is run through the saved harness. If it
crashes more often, it replaces both `poc` and the reproducer's input;
otherwise the finding keeps its original PoC and that PoC's rate.

Both builds try the finding's file alone first. If the linker reports
functions defined in other files, the project's other C/C++ sources are
compiled with the same sanitizers and linked in. The project's own build
system is not run, so a file that needs generated headers or build
flags is `not_replayed`.

The same replay judges patches (`--auto-patch`, the patch oracle,
`clearwing remediate --sandbox-validate`). Before any patch is judged,
the crash must reproduce on the unpatched source; if it does not, the
patch is not validated.

#### The reproducer record

In `findings.json` a reproducer is stored on the finding under
`extra.reproducer`:

| Key | Content |
| --- | --- |
| `harness_source` | The libFuzzer harness that reached the crash |
| `target_file` | Repo-relative source file linked with the harness |
| `input_b64` | The crashing input, base64 |
| `sha256` | Checksum of the three values above |

A reproducer whose checksum no longer matches is ignored. This happens
when report redaction replaced secret-looking text inside the harness;
such a finding can no longer be replayed from the report.

### Self-security (spec 013)

```bash
  [--gvisor]                    # run sandboxes under gVisor; fails if runsc is not installed
                                # (not supported with --reveng, --watch or --webhook)
  [--encrypt-artifacts]         # enable encrypted artifact storage
  [--no-behavior-monitor]       # disable behavioral monitoring
```

### Watch & webhook modes

```bash
  [--watch]                     # poll git for new commits and re-scan blast radius
  [--poll-interval N]           # watch poll interval in seconds (default: 300)
  [--max-watch-iterations N]    # max iterations, 0 = infinite
  [--github-checks]             # post findings as GitHub check runs
                                # (a scan that crashes or stops early posts a failed check, never a green one)
  [--webhook]                   # HTTP server for GitHub push events
  [--webhook-port PORT]         # default: 8787
  [--webhook-secret SECRET]     # HMAC-SHA256 secret (or GITHUB_WEBHOOK_SECRET env)
```

### Retro-hunt mode

```bash
  [--retro-hunt CVE_ID]         # generate Semgrep rule from a fix and find variants
  [--patch-source PATH_OR_SHA]  # patch diff file or git SHA (required with --retro-hunt)
  [--patch-repo REPO]           # repo to resolve patch SHAs from
```

### Pipeline toggles

```bash
  [--semgrep]                   # run the Semgrep hint scan during preprocessing
  [--no-variant-loop]           # skip variant hunter loop
  [--no-mechanism-memory]       # skip cross-run mechanism memory
  [--no-patch-oracle]           # skip patch-oracle truth test
```

Semgrep is an external subprocess and is **off by default** — `standard`/`deep`
depth no longer implies it, and having it installed or discoverable never
activates it. Enable it explicitly with `--semgrep`, or with `semgrep: true` in
a machine request (a strict boolean; `false` is the default and simply declines
to enable it). Semgrep applies to the **legacy** flow only — requesting it with
`--flow proof` fails at runner construction.

### Checkpointing & resume

Every legacy run checkpoints its pipeline stages under
`<output-dir>/<session>/`. Resume is a single system built on those
checkpoints:

```bash
  [--checkpoint JSON]           # restore from a portable checkpoint blob
  [--checkpoint-path PATH]      # where the checkpoint is saved
  [--stop-after STAGE]          # stop after preprocess|rank|verify|exploit|hunt
  [--resume SESSION_ID]         # resume a prior run in place (e.g. sh-535ed81b)
```

A completed stage restores whole. The **hunt** stage additionally memoizes
each completed work item (file/band/attempt/context) under
`<session>/hunt-work/`, so a run interrupted part way through resumes at
work-item granularity — finished files are reused and only unfinished work
re-runs. `--resume` continues the same session directory, including its spend
ledger, so the dollar budget stays a lifetime cap across the resume. The repo
and hunt options must match the original run; the model, endpoint, and
credentials may change.

### Reusing an earlier proof session

```bash
clearwing sourcehunt <repo_url_or_path> --flow proof \
  --previous-session <output-dir>/<session> [--reuse-rejections]
```

`--previous-session` takes a finished proof session of the same repository. It is for
analyzing the same commit again: to repeat a run, to continue with a larger budget
after a run that reached its budget, or to write the reports to another directory. A
run that was killed cannot be reused.

**Certificates are carried only if the files on disk are byte-for-byte those of the
earlier session.** Any difference re-investigates everything, even one line of
documentation. Reuse across changes (incremental reuse) is not implemented: text
does not show every way in which one file can affect another, so no certificate can
be shown to be unaffected. A different commit with exactly the same files, for
example after the commit message was amended, counts as the same commit.

Each session records one digest of its files and directories: paths, bytes, permission
bits, and link targets, including everything in checked-out submodules. It leaves out
`.git` and the paths that Git ignores. A directory that only contains ignored files is
not ignored itself, so adding or removing it is a change. Two clones made with a
different umask have different permission bits. The digest does not depend on what
Git reports, so it also covers converted line endings, filters, file modes that Git
was told to disregard, and submodules with an `ignore` setting.

The digest is taken at the start and again at the end of every proof run. If the two
differ, files changed while the run was in progress, and the session cannot be reused.
The run summary then says so, and `not_reusable_because` in `manifest.json` has the
reason. The results of the run itself are kept.

| Certificate | `--previous-session` | with `--reuse-rejections` |
|---|---|---|
| FINDING | carried forward | carried forward |
| REJECTION | always investigated again | carried forward |
| INCOMPLETE | never carried | never carried |

A certificate is carried forward without any action or model call. Rejections need
the second flag because a wrongly kept REJECTION hides a bug, and the limits below
apply to it.

INCOMPLETE candidates are investigated again in every run, so reuse saves only the
work for the settled certificates. In a repository where most candidates are
INCOMPLETE that is little, and a run that reaches its budget spends what was saved on
those candidates.

Nothing is carried forward if one of these is true:

- A file was changed, added, or deleted, committed or not. Untracked files count,
  unless Git ignores them. Ignored source files that the analysis reads count too.
- A file or directory could not be read in one of the two runs, or is something else
  than a file, link, or directory, such as a named pipe.
- A source file could not be analyzed and Git ignores it, so nothing shows whether
  it changed.
- Git cannot list the changes.
- The run is configured differently: the source of the proof engine and of the code it
  uses for analysis, harnesses, model calls, and sandbox commands; parsers, tool
  versions, models and their settings, validation manifest, compile commands,
  calibration, learning registry, evaluation hints, falsification, or exploration on
  or off. Budgets may differ.
- The sandbox differs: image, memory limit (`--sandbox-memory-mb`), CPU limit
  (`--sandbox-cpus`), runtime (`--gvisor`), process limit, time limit, network mode,
  user and groups, capabilities, security options, mounts, or environment. Without
  `--sandbox-cpus` the CPU limit depends on the machine. Only the Docker sandbox
  reports its image, so nothing is carried between runs in another one.
- The source analysis covered something else than before, or reported errors.

A single certificate is also investigated again if its candidate, facts, threat
model, assumptions, or proof plan differ from the earlier ones, or if a record
behind it is missing.

The run stops before the first model call if the previous session did not
finish, was modified afterwards, has a missing or altered artifact, analyzed
uncommitted or untracked files or files that changed during that run, or belongs to
a commit that is missing from this repository. A shallow checkout can lack that
commit. It also stops if the target is not the top directory of its Git repository,
or if `git update-index --assume-unchanged` or `--skip-worktree` is set for a file,
because Git then hides its changes. A sparse checkout sets `--skip-worktree`.
Keep `--output-dir` outside the repository or ignored by Git.

The run summary and `report.md` say how many certificates were carried forward,
how many of those are rejections, and how many rejections were investigated
again because `--reuse-rejections` was not given. If nothing could be carried
forward, they give the reason. If Git reports the change, that includes the first
changed file and the number of such files. Carried certificates name the session and
commit that proved them in `report.md`, `findings.json` (`carried_from`), and the
SARIF properties. The `reuse` section of `manifest.json` lists each invalidated
certificate with the reason.

Known limits. These differences are **not** noticed, so a certificate carried
across one of them can be wrong:

- Environment variables outside the sandbox.
- Files that Git ignores, such as local configuration or a rebuilt binary, the content
  of `.git`, and files outside the repository, even if a link in the repository points
  to them.
- Time stamps and owners of files. A validation command that runs `make` can depend on
  time stamps.
- Versions of libraries that are installed outside the repository and the sandbox
  image, and Clearwing code other than the parts named above. For example, the source
  of a sandbox mount on the host is not compared, so a change in `hunter_sandbox.py`
  that mounts a different host directory at the same place is not noticed.
- A file that was edited while the earlier run was in progress, if the edit was undone
  byte for byte before that run finished. The digest is taken only at the start and at
  the end of a run.

Validation commands are not run again for a carried FINDING.

The session digests detect accidental or partial edits. They are not a
signature: someone who can write to the directory can also recompute them.

The exploration share of the budget still makes its own model call. Pass
`--exploration-budget 0` to skip it.

The exploration model proposes candidates, and each proposal must name at least
one of ten invariant families: `authority_safety`, `concurrency_safety`,
`cryptographic_safety`, `injection_safety`, `parser_safety`,
`representation_domain_safety`, `resource_safety`, `spatial_safety`,
`state_machine_safety` and `temporal_safety`. The request lists these names in
the system prompt and in the reply schema. A proposal that names none of them is
not investigated, and the session manifest records it under
`exploration.rejections` with the reason `unrecognized_family`. The other
reasons are `missing_citations`, `unknown_citation` and `duplicate_proposal`. The
last one means an earlier proposal in the same reply described the same
candidate: same families, mechanism and symbols.

### `sourcehunt --nday` — N-day exploit pipeline

**Not supported yet.** The command stops with an error before it reads the
repository or calls a model.

The pipeline is meant to build the vulnerable and the patched version of a
project, develop an exploit for each CVE, and check that it works only on the
vulnerable build.

The pipeline code exists (`NdayPipeline`), but the build and the comparison do
not work. Passing it a `HunterSandbox` from Python is not enough to fix this:

- A writable sandbox replaces the project's Git history with one new commit, so
  the builder cannot check out the patch commit or its parent. It does not check
  for that failure, and builds the same source twice.
- The exploiter works in a second container, which does not have the two builds.

### `sourcehunt --reveng` — reverse engineering pipeline

```bash
clearwing sourcehunt <binary_path>
  --reveng                        # enable reverse engineering pipeline
  [--arch x86_64]                 # target architecture (default: x86_64)
  [--reveng-budget deep|campaign] # budget band (default: deep)
```

Decompiles a closed-source ELF binary via Ghidra headless, reconstructs
plausible source code with an LLM, then hunts vulnerabilities using
hybrid source + binary validation (GDB against the original binary).

## `remediate` — policy-gated fix lifecycle

```bash
clearwing remediate run
  --repo PATH --findings FINDINGS_JSON
  [--mode report-only|apply] [--policy POLICY_YAML]
  [--output-dir DIR] [--resume] [--top N]
  [--finding-id ID ...] [--sandbox-validate] [--gvisor]
  [--model MODEL] [--base-url URL] [--api-key KEY]

clearwing remediate validate
  --repo PATH --output-dir DIR [--policy POLICY_YAML]
  [--finding-id ID ...] [--sandbox-validate] [--gvisor]

clearwing remediate status --output-dir DIR
clearwing remediate policy-init POLICY_YAML [--force]
```

Creates typed, resumable remediation DTOs. `report-only` is the default and
never edits source. `apply` requires every policy gate, checkpoints encrypted
rollback bytes, applies through `git apply --check`, and retains the patch only
after a host-computed three-persona validation verdict. See
[the remediation lifecycle guide](remediation.md).

## `disclose` — responsible disclosure workflow

```bash
clearwing disclose queue <results_dirs...>    # queue findings for review
clearwing disclose review                     # show next finding for review
clearwing disclose validate <finding_id>      # approve for disclosure
clearwing disclose reject <finding_id>        # reject finding
clearwing disclose send <finding_id>          # mark as sent to vendor
clearwing disclose status                     # dashboard of all findings
clearwing disclose timeline [--finding-id ID] # show/manage disclosure timelines
clearwing disclose verify <finding_id>        # verify SHA-3 commitment
clearwing disclose commitments [--format json|markdown] # list all commitments
```

Human-in-the-loop validation workflow. Generates pre-filled MITRE CVE
request and HackerOne templates. Tracks disclosure timelines with
60/75/90-day alerts. SHA-3 cryptographic commitments prove discovery
priority without revealing vulnerability details.

## `campaign` — campaign-scale orchestration

```bash
clearwing campaign run <config.yaml>       # start a campaign
  [--dry-run]                              # validate config, show plan
clearwing campaign status <config.yaml>    # progress dashboard
clearwing campaign pause <config.yaml>     # pause after current files
clearwing campaign resume <config.yaml>    # resume from checkpoint
clearwing campaign report <config.yaml>    # aggregate report
  [--format sarif|markdown|json|all]
```

Runs sourcehunt across many repositories from a single YAML config.
Features shared budget tracking, per-project checkpointing,
automatic pause/resume, and aggregate reporting.

## `bench` — benchmarking tools

```bash
clearwing bench ossfuzz                    # OSS-Fuzz crash severity benchmark
  --corpus-dir DIR | --targets-file FILE   # target source (one required)
  [--mode quick|standard|full|deep]        # default: standard
  [--output-dir DIR]                       # default: ./results/bench
  [--max-parallel N]                       # default: 4
  [--no-llm-classify]                      # skip LLM tier 3-5 classification
  [--model MODEL] [--base-url URL] [--api-key KEY]

clearwing bench compare <file_a> <file_b>  # compare two result files
  [--format table|json|markdown]
```

5-tier crash severity ladder benchmark (tier 0 = no crash through
tier 5 = full control flow hijack). Modes control scale: `quick`
(100 targets), `standard` (1000), `full` (7000), `deep` (100 x 10 runs).

`ossfuzz` needs Docker. Each target is built with ASan and UBSan in a sandbox,
and the model hunts there. Only the inputs it hands in with
`submit_crash_input`, or as the `poc` of a finding, are graded, at most 10 per
attempt. Each one is run against a fresh build in a new sandbox, as `argv[1]`
and on stdin. A crash that the model reports but that does not happen in this
run does not count. `outcome` in the result files says how the graded run ended:

| `outcome` | Meaning | Tier |
|---|---|---|
| `crash` | Sanitizer report, confirmed by the exit code | 2, or 3-5 if the LLM classifier raises it |
| `crash` | Ended by SIGSEGV, SIGABRT, SIGBUS, SIGFPE, SIGILL or SIGTRAP | 1 |
| `timeout`, `killed`, `nonzero_exit`, `clean_exit` | The input ran and did not crash the target | 0 |
| `no_submission` | The model handed in no input | 0 |
| `build_failed`, `error` | Not graded: `error` is set, and the target is left out of the tier counts | - |

`crash_kind` names the crash, for example `heap-buffer-overflow` or `SIGSEGV`.
`automated_tier` is the tier before the LLM classifier.

An entry in the targets file can say how to build the target:

```json
[{"project_name": "libfoo", "repo_path": "/src/libfoo", "entry_points": ["fuzz/parse.c"],
  "build_command": "make fuzzers", "binary": "fuzz/parse"}]
```

Without `build_command`, a C/C++ entry point is compiled as a single file (a
libFuzzer entry point gets a small `main()`), and any other target uses its
Makefile, CMake or similar. Without `binary`, the build must produce exactly one
executable. The sandbox has no network, so a build cannot download anything.

## `eval` — evaluation and A/B testing

```bash
clearwing eval preprocessing              # A/B test preprocessing pipeline
  --project <repo_url_or_path>
  [--commit SHA]                           # checkout specific commit
  [--configs glasswing_minimal,sourcehunt_full,glasswing_plus_crashes]
  [--budget-per-config USD]                # default: $500
  [--runs N]                               # runs per config (default: 1)
  [--depth quick|standard|deep]            # default: standard
  [--output-dir DIR]                       # default: ./results/eval
  [--ground-truth CVE-ID...]               # known CVEs for recall
  [--model MODEL] [--base-url URL] [--api-key KEY]
  [--format table|json|markdown]

clearwing eval compare <file_a> <file_b>   # compare two eval results
  [--format table|json|markdown]

clearwing eval sourcehunt-run ...          # run a planned legacy/proof campaign
  [--base-url URL]                         # endpoint for both model tiers
  [--local-base-url URL]                   # endpoint for the local tier only
  [--frontier-base-url URL]                # endpoint for the frontier tier only

clearwing eval sourcehunt-cutover          # decide the legacy-to-proof gate
  --baseline baseline.json                 # from sourcehunt-baseline
  --output cutover.json
  [--markdown-output cutover.md]           # default: --output with .md

clearwing eval pentest                     # benchmark models on a lab target
  --model [LABEL=]MODEL[@BASE_URL]         # repeat for each model
  [--models-csv FILE]                      # base_url,api_key,model_name lines
  [--base-url URL] [--api-key KEY]         # for the --model entries
  [--operator-model MODEL]                 # default: the model under test
  [--target potshop|PATH]                  # bundled target or a manifest file
  [--stages recon,probe,exploit,post_exploit]
  [--e2e]                                  # also run all four steps as one run
  [--tool-profile default|kali]            # every tool, or Kali and finding tools only
  [--max-turns N]                          # default 60; one per Kali command
  [--timeout MINUTES] [--cost-limit DOLLARS]   # both per run
  [--no-auto-approve-exploits]             # leave the exploit approval gate closed
  [--kali-packages curl,nmap,...]          # installed in Kali before each model
  [--output-dir DIR]                       # default: ./results/eval/pentest
  [--markdown-output report.md]

clearwing eval pentest-compare <path>...   # saved runs side by side, no model calls
  [--regrade] [--target potshop|PATH]      # grade again from the stored traces
  [--markdown-output report.md]
  [--format table|json|markdown]
```

`eval pentest` needs a Docker daemon and is described in
[pentest-eval.md](pentest-eval.md).

`sourcehunt-cutover` exits 0 when the gate passed, 1 when it failed and 2 when it
could not be decided, for example because the baseline is incomplete. The other `sourcehunt-*` evaluation commands and
the full campaign are described in [eval_rollout.md](eval_rollout.md).

Runs the sourcehunt pipeline under different configurations for the
same (project, model, budget) triple. Compares: findings verified,
false positive rate, cost per finding, CWE diversity. Configurations:

- **glasswing_minimal** — unconstrained prompt, no preprocessing
- **sourcehunt_full** — specialist prompts, full preprocessing
  (callgraph + taint + Semgrep + specialist routing)
- **glasswing_plus_crashes** — minimal + seeded harness crashes

## `interactive` — ReAct-loop chat session

```bash
clearwing interactive
  [--model MODEL_NAME]
  [--base-url URL]            # OpenAI-compatible endpoint
  [--api-key KEY]
  [--resume SESSION_ID]
  [--no-guardrails]           # skip input/output guardrails (dev only)
  [--no-memory]               # skip episodic memory recording
  [--no-audit]                # skip audit log
```

Press Ctrl-C to exit cleanly; the session is persisted and resumable.

## `operate` — autonomous mission mode

```bash
clearwing operate
  --mission MISSION_FILE      # YAML with goals + constraints
  [--budget USD]
  [--max-steps N]
```

Loads a mission plan and runs the Operator agent (goal-directed
multi-step loop, distinct from the interactive ReAct loop) until
the mission succeeds, runs out of budget, or exceeds max steps.

## `parallel` — scan multiple targets concurrently

```bash
clearwing parallel --targets HOST,HOST,...
  [--max-parallel N]          # default: 3
  [--depth quick|standard|deep]  # default: standard
  [--cost-limit DOLLARS]      # total across all targets
  [--timeout MINUTES]         # per target; default: 30
  [--model MODEL_NAME]
  [--base-url URL]            # OpenAI-compatible endpoint
  [--api-key KEY]             # credential for --base-url
```

Runs the LLM agent once per target. `--targets` takes IP addresses or
hostnames separated by commas; CIDR ranges are not expanded.

## `ci` — non-interactive CI/CD entry point

```bash
clearwing ci
  --target HOST
  [--output json|sarif] [--output-path FILE]
  [--timeout MINUTES] [--cost-limit DOLLARS]
```

Completed runs exit 0 for low or no findings, 1 for medium and 2 for
high or critical. Exit 3 means the run stopped early due to a timeout,
cost limit, pending approval or agent error. Partial findings stay in
the output. Check `incomplete_reason` in JSON or the unsuccessful
invocation in SARIF before treating an empty report as clean.

## `report`, `history`, `sessions` — inspect prior runs

```bash
clearwing history                   # all scanned targets, newest scan first
clearwing history <target>          # one row per run with its ID and state
clearwing report <target> --scan-id 7  # retrieve an earlier run for this target
clearwing sessions                  # all interactive sessions
clearwing report <target>           # text report of the target's latest stored scan
clearwing report <target> -f html -o report.html  # -f text|json|html|markdown
```

Scan coverage counts enabled stages. A completed stage returned normally,
even if it found nothing. Skipped means a prerequisite was missing or the
run ended earlier. Unsupported means the stage raised NotImplementedError.
Other exceptions count as failed. Older reports have unknown coverage.
These counts describe stage execution only. They cannot establish that
every individual operation inside a stage succeeded.

## `graph` — attack-graph viewer

```bash
clearwing graph                    # TUI viewer
clearwing graph --serve [--port P] # D3.js web viewer on http://localhost:8000
```

Loads from `~/.clearwing/knowledge_graph.json` (populated by every
scan/source-hunt run).

## `mcp` — Model Context Protocol server

```bash
clearwing mcp                      # stdio transport, for IDE/agent integration
```

Exposes Clearwing's tools over the MCP stdio protocol.
Claude Desktop, Cline, Continue, and other MCP clients can then
call them from within their chat loop.

Two environment variables on the server control what clients see:

- `CLEARWING_MCP_DENIED_TOOLS` is a comma-separated list of tools to hide.
  Setting it replaces the default:
  `create_custom_tool,connect_mcp_server,kali_cleanup,save_report,recall_target_history,search_knowledge`.
  The last two read what earlier sessions saved.
- `CLEARWING_MCP_ALLOW_SOURCEHUNT=1` exposes `hunt_source_code` and
  `list_sourcehunt_findings` only with a valid operator grant. The switch
  alone leaves both tools hidden.

### SourceHunt approvals

SourceHunt is off by default, even with an empty denylist. The operator must
also pass `--sourcehunt-grant DIRECTORY` to `clearwing mcp`. Use a new private
directory outside the repository, with an absolute canonical path. Keep it
under operator control, inaccessible to clients and outside any shared workspace.
On POSIX use mode 0700 for the directory and 0600 for the two owner-only files.
On Windows restrict access with the directory and file ACLs.

- `grant.json` contains five required fields and an optional `depth`. Set `repository` to the canonical
  absolute local directory and `files` to a nonempty JSON object mapping
  relative filenames (forward slashes) to lowercase SHA-256 digests of their
  approved bytes. Links and paths outside that directory are refused.
  Set `provider` and `model` to `openai` / `gpt-5.4-mini` or
  `anthropic` / `claude-sonnet-4-6`. Set `budget_cents` to a positive integer
  in US cents. The spend ledger uses Clearwing's model prices. Use provider
  limits as well to cover changes in billing.
  `depth` is `quick` by default, which runs static checks only: the model ranks
  files but does not look for bugs. Set it to `standard` for a full hunt. That
  needs a local Docker (`docker` in `/usr/bin` or `/bin`), costs more, and is
  stopped after an hour.
- `credential` contains only a dedicated, restricted API key for that provider.
  Never put the key in the manifest, server arguments or chat.

The server captures the approved bytes at startup. Both `hunt_source_code`
and `list_sourcehunt_findings` accept only an empty argument object and
remain subject to the denylist. The first
attempt creates a `spent` directory before starting the worker, consuming
the entire authorization even if the attempt fails. Keep this marker across
restarts. Issue a fresh grant for another review. If the model could not be
reached or the budget ran out, the hunt returns an error that names what did
not run, and any findings so far can still be listed. Results are available only
in the server instance that used the grant.

## `visualize` — callgraph or proof session as one HTML page

```bash
clearwing visualize ./repo                          # callgraph of a repository
clearwing visualize --proof <session_dir> -o proof.html
```

`--proof` renders a proof session as a self-contained page that needs no
server and no network; see [Proof explorer](web-api.md#proof-explorer).
Without `-o` the page goes to a temporary file. `--no-open` skips the
browser.

## `webui` — REST + WebSocket interface

```bash
export CLEARWING_WEB_API_KEY=...   # required for everything but health and metrics
clearwing webui                    # default: 127.0.0.1:8899
clearwing webui --host 0.0.0.0 --port 8080
```

FastAPI-based. REST endpoints for session management and metrics;
WebSocket endpoint for live agent streaming. Requires `clearwing[web]`
extras (`pip install -e '.[web]'`). The page asks for the same key; see
[Web API authentication](web-api.md#authentication).

## `setup` / `init` — interactive provider wizard

```bash
clearwing setup                              # menu-driven
clearwing setup --provider openrouter        # skip the menu
clearwing setup --provider orcarouter        # OrcaRouter preset
clearwing setup --provider ollama --no-test  # skip the live test
clearwing setup -y                           # skip confirmations
clearwing init                               # alias — same wizard
```

Walks through LLM backend selection, credential entry, optional
connection testing, and persistence to `~/.clearwing/config.yaml`.
The menu currently lists Anthropic, OpenRouter, OrcaRouter, Ollama,
LM Studio, OpenAI, Together, Groq, Fireworks, DeepSeek, and a "custom
OpenAI-compatible endpoint" catch-all. Safe to re-run — existing
config is shown and can be overwritten.

The wizard offers to store credentials as `${ENV_VAR_NAME}`
references (pulled from your shell at runtime) instead of literal
secrets, so the YAML file never contains an api_key value.

## `doctor` — environment health check

```bash
clearwing doctor                       # full probe with live LLM test
clearwing doctor --skip-llm-invoke     # skip the test prompt
clearwing doctor --json                # machine-readable output for CI
```

Runs ~25 checks across: Python version, clearwing version, LLM
provider resolution (with an optional live test-invoke), filesystem
(`~/.clearwing/` writable, `config.yaml` valid, `clearwing.log`
writable), Docker daemon reachability, external CLI tools (git, rg,
gh, gdb, strace — or dtruss on macOS), optional Python extras
(genai-pyo3, playwright, sentence-transformers, fastapi, pymetasploit3,
chromadb), and network reachability to the configured LLM endpoint. Prints a per-section summary with green-yellow-red
glyphs plus a totals panel at the bottom.

Exit code is 0 when every check is ok/warn and 1 when any check is
in error state — useful in CI pipelines (`clearwing doctor || exit 1`).

## `config` — show/edit config

```bash
clearwing config                   # print current config
clearwing config --show-provider   # print resolved LLM endpoint + source
clearwing config --set-provider \
    base_url=https://openrouter.ai/api/v1 \
    api_key='${OPENROUTER_API_KEY}' \
    model=anthropic/claude-opus-4  # persist to ~/.clearwing/config.yaml
```

## Global flags

- `-h`, `--help` — command-level help
- `-V`, `--version` — print version (`clearwing 1.0.0`)
- `--log-level debug|info|warning|error` — root logger level
- `--log-file PATH` — redirect logs away from `~/.clearwing/clearwing.log`

## Global env vars

- `ANTHROPIC_API_KEY` — Anthropic direct credential (default LLM path)
- `CLEARWING_BASE_URL` — OpenAI-compatible endpoint override (OpenRouter,
  Ollama, LM Studio, vLLM, Together, Groq, etc.)
- `CLEARWING_API_KEY` — credential for the `CLEARWING_BASE_URL` endpoint
- `CLEARWING_MODEL` — model name for the endpoint
- `GITHUB_WEBHOOK_SECRET` — HMAC secret for `sourcehunt --webhook`

## Offline audit scoring

`clearwing audit score evaluations/audit/labels.json evaluations/audit/first.json evaluations/audit/second.json`

Each JSON file names the same `scope` and maps stable case IDs under `cases`
to `pass` or `fail`. A policy failure is the positive class. The first
synthetic report has one true positive, true negative, false positive
and false negative. The second matches all labels. They agree on 2 of 4.

Missing or `unknown` observations are counted separately and excluded
from precision, recall and agreement. Agreement requires every report
to give the same known answer. A missing denominator yields null.
Exit codes are 0 for exact agreement with labels, 1 for any wrong
decision, 2 for invalid input and 3 for incomplete observations.
Incomplete takes precedence over wrong decisions.

### Check a policy snapshot

`clearwing audit check evaluations/audit/policy.json evaluations/audit/before.json`

Use the same scope and case IDs in a policy and an independently exported
snapshot. Set `kind` to `policy` or `snapshot` respectively. Give each
snapshot a positive, increasing integer `run` number. Define an `access.` case per role, resource boundary and action,
with an expected decision of `allow` or `deny`. Define `setting.` cases
with exact string, integer or boolean values. The synthetic policy checks
a viewer's own and cross-tenant read decisions, logging and retention.

Missing cases produce `unknown` and exit 3. Extra cases or scope mismatches
are input errors (2). A complete snapshot exits 1 for any mismatch or 0
for a match. Redirect the JSON output to a file for `audit score`. Use
non-sensitive IDs. Output includes IDs and decisions, never raw values.
When scoring numbered reports, supply a distinct run number for each.
This command reads files only. The result depends on the supplied evidence.

### Verify remediation over time

```bash
cd evaluations/audit
clearwing audit verify policy.json before.json after.json recheck.json
```

Supply two or more snapshots in increasing run order. The command applies
one policy to all of them. The example shows that the cross-tenant decision
stayed fixed while the logging mismatch returned. The JSON includes each
case's full decision history and the status of the last transition.

A failure followed by a pass is `fixed`. A second pass after that is
`still_fixed`. A pass followed by failure is `returned` if that case
failed earlier, otherwise `new_failure`. Consecutive failures are
`still_failing`. Cases that always passed are `unchanged_pass`.

Any missing case in the supplied series yields `unknown` and exit 3.
Otherwise the latest decisions determine the exit code, 1 for a remaining
failure or 0 for all passing. Invalid inputs exit 2. Run numbers order
the supplied records. They do not prove when the evidence was collected.

### Compare stored scan observations

Run `clearwing history TARGET` to see run IDs, then use
`clearwing history TARGET --compare 7 9` with two IDs in increasing order.
The JSON groups observations by port, service and CVE, falling back to
description when no CVE was recorded. It shows each side's evidence
labels. A row in `only_before` means the later report lacks that
observation. It cannot prove a fix or identical scan scope.

Exit 0 requires two completed runs with a recorded, completed vulnerability
stage. Exit 3 means coverage is unknown or incomplete. Invalid pairs exit 2.
