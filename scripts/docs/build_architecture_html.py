"""Build docs/research/clearwing-architecture-2026-12-24.report.html.

A single-file interactive guide: tabs, filters and inline SVG diagrams,
with fonts embedded so it opens offline. Run from anywhere:

    python scripts/docs/build_architecture_html.py

Repository totals and links come from a single commit. Descriptions and
examples are editorial and require separate review.
"""

import argparse
import pathlib
from collections import Counter
from html import escape
from typing import TYPE_CHECKING

if TYPE_CHECKING or __package__:
    from .guide_metrics import Snapshot, measure
else:
    from guide_metrics import Snapshot, measure

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
FONTS_CSS = HERE / "fonts.css"
OUT_HTML = REPO_ROOT / "docs" / "research" / "clearwing-architecture-2026-12-24.report.html"
COMMIT_URL = "https://github.com/spragginsdesigns/clearwing/commit/"


def extract_embedded_fonts() -> str:
    """Return the six embedded @font-face blocks shared by both guides."""
    return FONTS_CSS.read_text(encoding="utf-8").rstrip("\n")


SVG_EMBLEM = """
<svg viewBox="0 0 64 64" width="44" height="44" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
  <rect x="2" y="2" width="60" height="60" rx="14" fill="#130F21" stroke="#31274F" stroke-width="1.25"/>
  <circle cx="32" cy="32" r="20" stroke="#261F3D" stroke-width="1" stroke-dasharray="2.5 2.5"/>
  <polygon points="32,10 51,24 44,45 32,36" fill="rgba(168,85,247,0.14)" stroke="#A855F7" stroke-width="1.35"/>
  <polygon points="32,10 13,24 20,45 32,36" fill="rgba(168,85,247,0.14)" stroke="#A855F7" stroke-width="1.35"/>
  <polygon points="32,18 44,27 39,41 32,36" fill="rgba(192,132,252,0.18)" stroke="#E9D5FF" stroke-width="1.1"/>
  <polygon points="32,18 20,27 25,41 32,36" fill="rgba(192,132,252,0.18)" stroke="#E9D5FF" stroke-width="1.1"/>
  <polygon points="32,36 38,51 32,46 26,51" fill="#1A142D" stroke="#C084FC" stroke-width="1.15"/>
  <circle cx="32" cy="32" r="2.6" fill="#E9D5FF"/>
</svg>
"""

SVG_TOPOLOGY = """
<svg viewBox="0 0 820 264" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Clearwing topology: the CLI reaches four engines; TUI, Web UI and MCP reach the ReAct agent and its tools; one shared substrate">
  <defs>
    <marker id="arr-p" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#A855F7"/>
    </marker>
    <marker id="arr-m" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#7866A8"/>
    </marker>
  </defs>

  <text x="10" y="34" font-family="JetBrains Mono, monospace" font-size="9.5" fill="#9E92C2" letter-spacing="0.9">SURFACES</text>
  <text x="10" y="121" font-family="JetBrains Mono, monospace" font-size="9.5" fill="#9E92C2" letter-spacing="0.9">ENGINES</text>
  <text x="10" y="213" font-family="JetBrains Mono, monospace" font-size="9.5" fill="#9E92C2" letter-spacing="0.9">SUBSTRATE</text>

  <!-- Surfaces -->
  <g>
    <rect x="96" y="12" width="166" height="46" rx="8" fill="#161224" stroke="#362B57"/>
    <text x="110" y="31" font-family="Inter, sans-serif" font-size="11.5" font-weight="600" fill="#F5F3FF">CLI ({commands} Subcommands)</text>
    <text x="110" y="47" font-family="JetBrains Mono, monospace" font-size="9.2" fill="#C084FC">clearwing/ui/cli.py</text>

    <rect x="276" y="12" width="162" height="46" rx="8" fill="#161224" stroke="#362B57"/>
    <text x="290" y="31" font-family="Inter, sans-serif" font-size="11.5" font-weight="600" fill="#F5F3FF">Textual TUI</text>
    <text x="290" y="47" font-family="JetBrains Mono, monospace" font-size="9.2" fill="#C084FC">ui/tui/app.py</text>

    <rect x="452" y="12" width="176" height="46" rx="8" fill="#161224" stroke="#362B57"/>
    <text x="466" y="31" font-family="Inter, sans-serif" font-size="11.5" font-weight="600" fill="#F5F3FF">FastAPI Web + Proof UI</text>
    <text x="466" y="47" font-family="JetBrains Mono, monospace" font-size="9.2" fill="#C084FC">ui/web/app.py</text>

    <rect x="642" y="12" width="168" height="46" rx="8" fill="#161224" stroke="#362B57"/>
    <text x="656" y="31" font-family="Inter, sans-serif" font-size="11.5" font-weight="600" fill="#F5F3FF">Stdio MCP Server</text>
    <text x="656" y="47" font-family="JetBrains Mono, monospace" font-size="9.2" fill="#C084FC">mcp/server.py (131)</text>
  </g>

  <g stroke="#A855F7" stroke-width="1.25" fill="none">
    <path d="M 140 58 L 140 88" marker-end="url(#arr-p)"/>
    <path d="M 196 58 L 196 78 L 400 78 L 400 88" marker-end="url(#arr-p)"/>
    <path d="M 400 78 L 580 78 L 580 88" marker-end="url(#arr-p)"/>
    <path d="M 580 78 L 770 78 L 770 88" marker-end="url(#arr-p)"/>
    <path d="M 330 58 L 330 67 L 236 67 L 236 88" marker-end="url(#arr-p)"/>
    <path d="M 510 58 L 510 67 L 330 67"/>
    <path d="M 700 58 L 700 67 L 510 67"/>
  </g>

  <!-- Engines -->
  <g>
    <rect x="96" y="92" width="170" height="62" rx="8" fill="#17112B" stroke="#A855F7" stroke-width="1.35"/>
    <text x="110" y="113" font-family="Inter, sans-serif" font-size="11.5" font-weight="600" fill="#FFFFFF">ReAct Pentest Agent</text>
    <text x="110" y="129" font-family="JetBrains Mono, monospace" font-size="9" fill="#E9D5FF">NativeAgentGraph</text>
    <text x="110" y="144" font-family="Inter, sans-serif" font-size="9.5" fill="#CBC2E6">Operator + {builtin} live tools</text>

    <rect x="280" y="92" width="174" height="62" rx="8" fill="#17112B" stroke="#A855F7" stroke-width="1.35"/>
    <text x="294" y="113" font-family="Inter, sans-serif" font-size="11.5" font-weight="600" fill="#FFFFFF">Legacy SourceHunt</text>
    <text x="294" y="129" font-family="JetBrains Mono, monospace" font-size="9" fill="#E9D5FF">sourcehunt/runner.py</text>
    <text x="294" y="144" font-family="Inter, sans-serif" font-size="9.5" fill="#CBC2E6">6 stages, N-day, Ghidra</text>

    <rect x="468" y="92" width="170" height="62" rx="8" fill="#17112B" stroke="#A855F7" stroke-width="1.35"/>
    <text x="482" y="113" font-family="Inter, sans-serif" font-size="11.5" font-weight="600" fill="#FFFFFF">Proof SourceHunt</text>
    <text x="482" y="129" font-family="JetBrains Mono, monospace" font-size="9" fill="#E9D5FF">sourcehunt/proof/</text>
    <text x="482" y="144" font-family="Inter, sans-serif" font-size="9.5" fill="#CBC2E6">Clang AST, DAG, reuse</text>

    <rect x="652" y="92" width="158" height="62" rx="8" fill="#161224" stroke="#362B57"/>
    <text x="666" y="113" font-family="Inter, sans-serif" font-size="11.5" font-weight="600" fill="#F5F3FF">ASM &amp; Remediation</text>
    <text x="666" y="129" font-family="JetBrains Mono, monospace" font-size="9" fill="#C084FC">asm/ · remediation/</text>
    <text x="666" y="144" font-family="Inter, sans-serif" font-size="9.5" fill="#CBC2E6">Discovery, policy fixes</text>
  </g>

  <g stroke="#7866A8" stroke-width="1.15" fill="none">
    <path d="M 181 154 L 181 182" marker-end="url(#arr-m)"/>
    <path d="M 367 154 L 367 182" marker-end="url(#arr-m)"/>
    <path d="M 553 154 L 553 182" marker-end="url(#arr-m)"/>
    <path d="M 731 154 L 731 182" marker-end="url(#arr-m)"/>
  </g>

  <!-- Shared Substrate -->
  <rect x="96" y="186" width="714" height="68" rx="9" fill="#0B0913" stroke="#362B57"/>
  <g>
    <rect x="108" y="196" width="166" height="48" rx="6" fill="#161224" stroke="#261F3D"/>
    <text x="118" y="215" font-family="JetBrains Mono, monospace" font-size="9.2" font-weight="600" fill="#E9D5FF">llm/ &amp; providers/</text>
    <text x="118" y="232" font-family="Inter, sans-serif" font-size="9" fill="#9E92C2">genai-pyo3, SpendLedger, router</text>

    <rect x="284" y="196" width="168" height="48" rx="6" fill="#161224" stroke="#261F3D"/>
    <text x="294" y="215" font-family="JetBrains Mono, monospace" font-size="9.2" font-weight="600" fill="#E9D5FF">sandbox/ &amp; safety/</text>
    <text x="294" y="232" font-family="Inter, sans-serif" font-size="9" fill="#9E92C2">Docker seccomp/gVisor, RPC, K8s</text>

    <rect x="462" y="196" width="164" height="48" rx="6" fill="#161224" stroke="#261F3D"/>
    <text x="472" y="215" font-family="JetBrains Mono, monospace" font-size="9.2" font-weight="600" fill="#E9D5FF">findings/ &amp; data/</text>
    <text x="472" y="232" font-family="Inter, sans-serif" font-size="9" fill="#9E92C2">Finding, GraphReasoner, FTS5</text>

    <rect x="636" y="196" width="162" height="48" rx="6" fill="#161224" stroke="#261F3D"/>
    <text x="646" y="215" font-family="JetBrains Mono, monospace" font-size="9.2" font-weight="600" fill="#E9D5FF">core/ &amp; observability/</text>
    <text x="646" y="232" font-family="Inter, sans-serif" font-size="9" fill="#9E92C2">23-event bus, OTel, CostTracker</text>
  </g>
</svg>
"""

SVG_AGENT_LOOP = """
<svg viewBox="0 0 820 176" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="NativeAgentGraph single-turn execution and guardrail pipeline">
  <defs>
    <marker id="arr-a" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#A855F7"/>
    </marker>
  </defs>

  <rect x="10" y="12" width="178" height="58" rx="8" fill="#161224" stroke="#362B57"/>
  <text x="22" y="32" font-family="Inter, sans-serif" font-size="11" font-weight="600" fill="#F5F3FF">1. Prompt &amp; Compact</text>
  <text x="22" y="47" font-family="Inter, sans-serif" font-size="9.2" fill="#9E92C2">Static prefix + dynamic tail</text>
  <text x="22" y="61" font-family="JetBrains Mono, monospace" font-size="8.6" fill="#C084FC">cache_prefix=True</text>

  <line x1="188" y1="41" x2="216" y2="41" stroke="#A855F7" stroke-width="1.3" marker-end="url(#arr-a)"/>

  <rect x="220" y="12" width="182" height="58" rx="8" fill="#161224" stroke="#362B57"/>
  <text x="232" y="32" font-family="Inter, sans-serif" font-size="11" font-weight="600" fill="#F5F3FF">2. Adaptive Router</text>
  <text x="232" y="47" font-family="Inter, sans-serif" font-size="9.2" fill="#9E92C2">Opt-in: breaker + 1-turn frontier</text>
  <text x="232" y="61" font-family="JetBrains Mono, monospace" font-size="8.6" fill="#C084FC">providers/router.py</text>

  <line x1="402" y1="41" x2="430" y2="41" stroke="#A855F7" stroke-width="1.3" marker-end="url(#arr-a)"/>

  <rect x="434" y="12" width="184" height="58" rx="8" fill="#17112B" stroke="#A855F7" stroke-width="1.3"/>
  <text x="446" y="32" font-family="Inter, sans-serif" font-size="11" font-weight="600" fill="#FFFFFF">3. Rust genai-pyo3</text>
  <text x="446" y="47" font-family="Inter, sans-serif" font-size="9.2" fill="#CBC2E6">Stream + CostTracker</text>
  <text x="446" y="61" font-family="JetBrains Mono, monospace" font-size="8.6" fill="#E9D5FF">llm/native.py + telemetry.py</text>

  <line x1="618" y1="41" x2="646" y2="41" stroke="#A855F7" stroke-width="1.3" marker-end="url(#arr-a)"/>

  <rect x="650" y="12" width="160" height="58" rx="8" fill="#161224" stroke="#362B57"/>
  <text x="662" y="32" font-family="Inter, sans-serif" font-size="11" font-weight="600" fill="#F5F3FF">4. Assistant Reply</text>
  <text x="662" y="47" font-family="Inter, sans-serif" font-size="9.2" fill="#9E92C2">Flag scan, audit, OTel</text>
  <text x="662" y="61" font-family="JetBrains Mono, monospace" font-size="8.6" fill="#C084FC">no tool_calls -&gt; exit</text>

  <path d="M 730 70 L 730 102" stroke="#A855F7" stroke-width="1.3" fill="none" marker-end="url(#arr-a)"/>

  <rect x="606" y="106" width="204" height="58" rx="8" fill="#1B1020" stroke="#FB7185"/>
  <text x="618" y="126" font-family="Inter, sans-serif" font-size="11" font-weight="600" fill="#FFE4E8">5. OutputGuardrail</text>
  <text x="618" y="141" font-family="Inter, sans-serif" font-size="9.2" fill="#E2BAC3">Hard-blocks critical/high cmds</text>
  <text x="618" y="155" font-family="JetBrains Mono, monospace" font-size="8.6" fill="#FB7185">shlex rm-root + 40 patterns</text>

  <line x1="606" y1="135" x2="578" y2="135" stroke="#A855F7" stroke-width="1.3" marker-end="url(#arr-a)"/>

  <rect x="392" y="106" width="182" height="58" rx="8" fill="#1B1626" stroke="#FBBF24"/>
  <text x="404" y="126" font-family="Inter, sans-serif" font-size="11" font-weight="600" fill="#FEF3C7">6. Approval Interrupt</text>
  <text x="404" y="141" font-family="Inter, sans-serif" font-size="9.2" fill="#DECFA8">Answers call 0 only (isolated)</text>
  <text x="404" y="155" font-family="JetBrains Mono, monospace" font-size="8.6" fill="#FBBF24">Command(resume=bool)</text>

  <line x1="392" y1="135" x2="364" y2="135" stroke="#A855F7" stroke-width="1.3" marker-end="url(#arr-a)"/>

  <rect x="196" y="106" width="164" height="58" rx="8" fill="#161224" stroke="#362B57"/>
  <text x="208" y="126" font-family="Inter, sans-serif" font-size="11" font-weight="600" fill="#F5F3FF">7. Tool Execution</text>
  <text x="208" y="141" font-family="Inter, sans-serif" font-size="9.2" fill="#9E92C2">24k clip + 2,000-char audit</text>
  <text x="208" y="155" font-family="JetBrains Mono, monospace" font-size="8.6" fill="#C084FC">InputGuardrail scan</text>

  <line x1="196" y1="135" x2="168" y2="135" stroke="#A855F7" stroke-width="1.3" marker-end="url(#arr-a)"/>

  <rect x="10" y="106" width="154" height="58" rx="8" fill="#161224" stroke="#362B57"/>
  <text x="22" y="126" font-family="Inter, sans-serif" font-size="11" font-weight="600" fill="#F5F3FF">8. State &amp; Graph</text>
  <text x="22" y="141" font-family="Inter, sans-serif" font-size="9.2" fill="#9E92C2">Memory, KG, Audit, Bus</text>
  <text x="22" y="155" font-family="JetBrains Mono, monospace" font-size="8.6" fill="#C084FC">next assistant turn</text>

  <path d="M 87 106 L 87 74" stroke="#A855F7" stroke-width="1.3" fill="none" marker-end="url(#arr-a)"/>
</svg>
"""

SVG_PROOF = """
<svg viewBox="0 0 820 156" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Proof-carrying SourceHunt obligation DAG, guard refutation, and certificate pipeline">
  <defs>
    <marker id="arr-pr" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#A855F7"/>
    </marker>
    <marker id="arr-ok" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#4ADE80"/>
    </marker>
  </defs>

  <rect x="8" y="12" width="146" height="76" rx="8" fill="#161224" stroke="#362B57"/>
  <text x="20" y="32" font-family="Inter, sans-serif" font-size="10.8" font-weight="600" fill="#F5F3FF">Snapshot &amp; Reuse</text>
  <text x="20" y="48" font-family="Inter, sans-serif" font-size="8.8" fill="#9E92C2">Sandboxed Clang AST</text>
  <text x="20" y="61" font-family="Inter, sans-serif" font-size="8.8" fill="#9E92C2">+ compile_commands</text>
  <text x="20" y="76" font-family="JetBrains Mono, monospace" font-size="8.4" fill="#C084FC">proof/reuse.py</text>

  <line x1="154" y1="50" x2="172" y2="50" stroke="#A855F7" stroke-width="1.3" marker-end="url(#arr-pr)"/>

  <rect x="176" y="12" width="154" height="76" rx="8" fill="#161224" stroke="#362B57"/>
  <text x="188" y="32" font-family="Inter, sans-serif" font-size="10.8" font-weight="600" fill="#F5F3FF">Facts &amp; AST Guards</text>
  <text x="188" y="48" font-family="Inter, sans-serif" font-size="8.8" fill="#9E92C2">20-key Completeness</text>
  <text x="188" y="61" font-family="Inter, sans-serif" font-size="8.8" fill="#9E92C2">guard_structure · stores</text>
  <text x="188" y="76" font-family="JetBrains Mono, monospace" font-size="8.4" fill="#C084FC">c_types.py (3363070)</text>

  <line x1="330" y1="50" x2="348" y2="50" stroke="#A855F7" stroke-width="1.3" marker-end="url(#arr-pr)"/>

  <rect x="352" y="12" width="180" height="76" rx="8" fill="#17112B" stroke="#A855F7" stroke-width="1.3"/>
  <text x="364" y="32" font-family="Inter, sans-serif" font-size="10.8" font-weight="600" fill="#FFFFFF">Bounded Resolution</text>
  <text x="364" y="48" font-family="Inter, sans-serif" font-size="8.8" fill="#CBC2E6">1. Mechanical (27 rules)</text>
  <text x="364" y="61" font-family="Inter, sans-serif" font-size="8.8" fill="#CBC2E6">2. Local -&gt; Expand -&gt; Frontier</text>
  <text x="364" y="76" font-family="JetBrains Mono, monospace" font-size="8.4" fill="#E9D5FF">3. Sandboxed Dynamic</text>

  <line x1="532" y1="50" x2="550" y2="50" stroke="#A855F7" stroke-width="1.3" marker-end="url(#arr-pr)"/>

  <rect x="554" y="12" width="124" height="76" rx="8" fill="#1B1626" stroke="#FBBF24"/>
  <text x="566" y="32" font-family="Inter, sans-serif" font-size="10.8" font-weight="600" fill="#FEF3C7">Falsification</text>
  <text x="566" y="48" font-family="Inter, sans-serif" font-size="8.8" fill="#DECFA8">refutation_gap</text>
  <text x="566" y="61" font-family="Inter, sans-serif" font-size="8.8" fill="#DECFA8">counterexamples</text>
  <text x="566" y="76" font-family="JetBrains Mono, monospace" font-size="8.4" fill="#FBBF24">proof_falsifier</text>

  <line x1="678" y1="50" x2="696" y2="50" stroke="#4ADE80" stroke-width="1.3" marker-end="url(#arr-ok)"/>

  <rect x="700" y="12" width="112" height="76" rx="8" fill="#101D18" stroke="#4ADE80"/>
  <text x="712" y="32" font-family="Inter, sans-serif" font-size="10.8" font-weight="600" fill="#DCFCE7">Certificates</text>
  <text x="712" y="49" font-family="JetBrains Mono, monospace" font-size="8.6" fill="#4ADE80">FINDING</text>
  <text x="712" y="63" font-family="JetBrains Mono, monospace" font-size="8.6" fill="#FB7185">REJECTION</text>
  <text x="712" y="77" font-family="JetBrains Mono, monospace" font-size="8.6" fill="#FBBF24">INCOMPLETE</text>

  <rect x="8" y="104" width="804" height="40" rx="7" fill="#0B0913" stroke="#261F3D"/>
  <text x="22" y="121" font-family="JetBrains Mono, monospace" font-size="8.8" fill="#E9D5FF">Append-Only ProofStore:</text>
  <text x="170" y="121" font-family="Inter, sans-serif" font-size="9.2" fill="#9E92C2">fsynced JSONL + SHA-256 artifacts; CertificateCompiler&apos;s EvidencePolicy blocks category errors (317fd7d)</text>
  <text x="22" y="136" font-family="JetBrains Mono, monospace" font-size="8.8" fill="#C084FC">Proof Explorer UI:</text>
  <text x="170" y="136" font-family="Inter, sans-serif" font-size="9.2" fill="#9E92C2">clearwing visualize --proof &lt;session_dir&gt; or Web UI Proof Explorer tab (/api/proof/sessions)</text>
</svg>
"""

SVG_LEGACY = """
<svg viewBox="0 0 820 132" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Legacy SourceHunt six-stage pipeline">
  <defs>
    <marker id="arr-l" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto-start-reverse">
      <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#A855F7"/>
    </marker>
  </defs>

  <g>
    <rect x="8" y="12" width="120" height="74" rx="7" fill="#161224" stroke="#362B57"/>
    <text x="18" y="30" font-family="JetBrains Mono, monospace" font-size="8.3" fill="#C084FC">STAGE 1</text>
    <text x="18" y="46" font-family="Inter, sans-serif" font-size="10.5" font-weight="600" fill="#F5F3FF">Preprocess</text>
    <text x="18" y="61" font-family="Inter, sans-serif" font-size="8.6" fill="#9E92C2">Tree-sitter CG</text>
    <text x="18" y="74" font-family="Inter, sans-serif" font-size="8.6" fill="#9E92C2">Taint, opt-in Semgrep</text>
  </g>
  <line x1="128" y1="49" x2="143" y2="49" stroke="#A855F7" stroke-width="1.25" marker-end="url(#arr-l)"/>

  <g>
    <rect x="146" y="12" width="120" height="74" rx="7" fill="#161224" stroke="#362B57"/>
    <text x="156" y="30" font-family="JetBrains Mono, monospace" font-size="8.3" fill="#C084FC">STAGE 2</text>
    <text x="156" y="46" font-family="Inter, sans-serif" font-size="10.5" font-weight="600" fill="#F5F3FF">3-Axis Rank</text>
    <text x="156" y="61" font-family="Inter, sans-serif" font-size="8.6" fill="#9E92C2">0.5S + 0.2I + 0.3R</text>
    <text x="156" y="74" font-family="Inter, sans-serif" font-size="8.6" fill="#9E92C2">+ fuzz seeding</text>
  </g>
  <line x1="266" y1="49" x2="281" y2="49" stroke="#A855F7" stroke-width="1.25" marker-end="url(#arr-l)"/>

  <g>
    <rect x="284" y="12" width="124" height="74" rx="7" fill="#17112B" stroke="#A855F7" stroke-width="1.25"/>
    <text x="294" y="30" font-family="JetBrains Mono, monospace" font-size="8.3" fill="#E9D5FF">STAGE 3</text>
    <text x="294" y="46" font-family="Inter, sans-serif" font-size="10.5" font-weight="600" fill="#FFFFFF">Tiered Hunt</text>
    <text x="294" y="61" font-family="Inter, sans-serif" font-size="8.6" fill="#CBC2E6">A/B/C 70/25/5</text>
    <text x="294" y="74" font-family="Inter, sans-serif" font-size="8.6" fill="#CBC2E6">fast-&gt;std-&gt;deep</text>
  </g>
  <line x1="408" y1="49" x2="423" y2="49" stroke="#A855F7" stroke-width="1.25" marker-end="url(#arr-l)"/>

  <g>
    <rect x="426" y="12" width="124" height="74" rx="7" fill="#17112B" stroke="#A855F7" stroke-width="1.25"/>
    <text x="436" y="30" font-family="JetBrains Mono, monospace" font-size="8.3" fill="#E9D5FF">STAGE 4</text>
    <text x="436" y="46" font-family="Inter, sans-serif" font-size="10.5" font-weight="600" fill="#FFFFFF">4-Axis Verify</text>
    <text x="436" y="61" font-family="Inter, sans-serif" font-size="8.6" fill="#CBC2E6">Host crash clamp</text>
    <text x="436" y="74" font-family="Inter, sans-serif" font-size="8.6" fill="#CBC2E6">Stability + Variants</text>
  </g>
  <line x1="550" y1="49" x2="565" y2="49" stroke="#A855F7" stroke-width="1.25" marker-end="url(#arr-l)"/>

  <g>
    <rect x="568" y="12" width="118" height="74" rx="7" fill="#161224" stroke="#362B57"/>
    <text x="578" y="30" font-family="JetBrains Mono, monospace" font-size="8.3" fill="#C084FC">STAGE 5</text>
    <text x="578" y="46" font-family="Inter, sans-serif" font-size="10.5" font-weight="600" fill="#F5F3FF">Exploit/Patch</text>
    <text x="578" y="61" font-family="Inter, sans-serif" font-size="8.6" fill="#9E92C2">AgenticExploiter</text>
    <text x="578" y="74" font-family="Inter, sans-serif" font-size="8.6" fill="#9E92C2">AutoPatcher</text>
  </g>
  <line x1="686" y1="49" x2="701" y2="49" stroke="#A855F7" stroke-width="1.25" marker-end="url(#arr-l)"/>

  <g>
    <rect x="704" y="12" width="108" height="74" rx="7" fill="#161224" stroke="#362B57"/>
    <text x="714" y="30" font-family="JetBrains Mono, monospace" font-size="8.3" fill="#C084FC">STAGE 6</text>
    <text x="714" y="46" font-family="Inter, sans-serif" font-size="10.5" font-weight="600" fill="#F5F3FF">Report &amp; CVD</text>
    <text x="714" y="61" font-family="Inter, sans-serif" font-size="8.6" fill="#9E92C2">SARIF, MD, JSON</text>
    <text x="714" y="74" font-family="Inter, sans-serif" font-size="8.6" fill="#9E92C2">SHA-3-224</text>
  </g>

  <rect x="146" y="98" width="540" height="24" rx="5" fill="#0B0913" stroke="#261F3D" stroke-dasharray="3 2"/>
  <text x="416" y="114" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="8.5" fill="#9E92C2">Shared FindingsPool (dedup + chaining) · MechanismStore (Chroma/TF-IDF) · Stage Checkpoints</text>
</svg>
"""


PACKAGES = [
    ("sourcehunt", "runner.py, proof/engine.py, proof/guard_structure.py", "6-stage legacy hunter, N-day, Ghidra RevEng, campaigns, recursive, proof-carrying engine + AST guard refutation"),
    ("agent", "runtime.py, operator.py, tools/__init__.py", "NativeAgentGraph ReAct runtime, OperatorAgent supervisor, 5 specialists, {tools} declared tools"),
    ("ui", "cli.py, tui/app.py, web/app.py, proof_explorer.py", "{commands} CLI subcommands, Rich 4 Hz live panel, Textual TUI, API-key Web UI, visual Proof Explorer"),
    ("providers", "manager.py, router.py, roles.py, openai_oauth.py", "15 presets, 5-tier env cascade, 6 roles across 26 tasks, AdaptiveRoutingPolicy + CircuitBreaker, PKCE OAuth"),
    ("sandbox", "backend.py, container.py, seccomp_profiles.py", "Docker (default-deny seccomp, fail-closed gVisor, digest pinning), Unix/FD JSON-RPC, Kubernetes, offline bundles"),
    ("llm", "native.py, budget.py, json_extract.py", "Rust genai-pyo3 async streaming client, SpendLedger pre-call USD reservation, bounded JSON extraction"),
    ("eval", "sourcehunt.py, proof_flow.py, preprocessing.py", "A/B preprocessing eval, Phase-0 paired ablations, calibration, counterfactuals, cutover gate CLI"),
    ("data", "knowledge/graph.py, knowledge/reasoner.py", "SQLite scan DB, 19-entity NetworkX KnowledgeGraph + Yen's shortest-path GraphReasoner, FTS5 memory"),
    ("remediation", "policy.py, workflow.py, transaction.py, panel.py", "Host-gated fix DTOs, kill switch, git apply + AES-256-GCM rollback, sandboxed PoC check, 3-persona panel"),
    ("safety", "guardrails/, audit/logger.py, scoring/cvss.py", "60-pattern prompt-injection input guardrails, 40-pattern output command blocking, JSONL cost/approval audit, CVSS 3.1"),
    ("exploitation", "exploiters/, payloads/", "Metasploit JSON-RPC 2.0, async SSH/SMB/HTTP/FTP/Telnet crackers, 90 payloads, HMAC watermarking, C2"),
    ("runners", "cicd/runner.py, parallel/, workflow/engine.py", "Headless CI/CD runner + SARIF v2.1.0, flat/tiered ParallelExecutor, checkpointed DAG workflows"),
    ("bench", "ossfuzz.py, crash_classifier.py", "OSS-Fuzz 5-tier sandboxed crash severity ladder and baseline run comparison"),
    ("core", "config.py, events.py, engine.py, skills/loader.py", "Config precedence, classic CoreEngine, 23-event singleton EventBus, 21 built-in markdown playbooks"),
    ("asm", "discovery.py, monitor.py, threatintel.py", "Passive-first external discovery (crt.sh, Wayback, DNS), SQLite delta inventory, CISA KEV + FIRST EPSS"),
    ("analysis", "source_analyzer.py, taint_tracker.py", "8-language static regex + Python AST scanner and intra-procedural Python AST taint tracker"),
    ("findings", "types.py, live_checks.py", "Canonical cross-pipeline Finding dataclass and monotonic 10-rung EVIDENCE_LEVELS contract; live-target findings carry suspicion/observed/reproduced levels and a replayable HTTP check"),
    ("observability", "otel.py, telemetry.py", "Privacy-safe OpenTelemetry + OpenInference LLM spans, Arize Phoenix aliases, Prometheus metrics"),
    ("reporting", "report_generator.py, templates/attack_graph.html, safety.py", "Text/JSON/HTML/Markdown reports, interactive D3 attack graph, outbound secret/PII redaction"),
    ("scanning", "port_scanner.py, vulnerability_scanner.py, ot_scanner.py", "Rust libpnet-pyo3 raw SYN/OS fingerprinting, 9 banner probes, NVD REST v2.0, 6 ICS/OT TCP ports"),
    ("crypto", "srp.py, stats.py", "Pure-Python RFC 2945/5054 SRP-6a + 1Password 2SKD and Welch t-test timing statistics"),
    ("mcp", "server.py, client.py", "JSON-RPC 2.0 stdio MCP server exposing up to 131 tools and external MCP subprocess client (confinement lives in ops/mcp_tools.py)"),
]

CLI_COMMANDS = [
    ("Setup & Config", "setup", "init, --provider", "Interactive wizard for API keys, PKCE OAuth, local LLMs, and roles writing ~/.clearwing/config.yaml"),
    ("Setup & Config", "doctor", "--json, --skip-llm-invoke", "Checks Python, credentials + live PONG, Docker daemon, CLI tools, optional extras, and network"),
    ("Setup & Config", "config", "--set, --show-provider", "Inspects or updates dot-path YAML settings and prints the resolved LLM endpoint"),
    ("Setup & Config", "models", "--list-providers, --task", "Previews vendor-neutral model role resolution, failover chains, and live inference validation"),
    ("Setup & Config", "prestage", "preload-images, --export", "Digest-pins sandbox base images and exports/imports checksummed air-gapped offline bundles"),
    ("Pentest & ASM", "interactive", "TUI (default), --no-tui", "Interactive ReAct pentest chat in Textual TUI or Rich REPL with session resume and USD cost cap"),
    ("Pentest & ASM", "operate", "--mission, --machine-fd", "Autonomous supervisor loop (OperatorAgent) with verified read-only scan auto-approval and escalations"),
    ("Pentest & ASM", "scan", "-p, -s, -e, -f", "Classic CoreEngine port, service, OS, vulnerability scan, and optional exploitation"),
    ("Pentest & ASM", "asm", "scan, monitor, sweep, list", "Passive-first external asset discovery, SQLite delta monitoring, sweeps, and KEV/EPSS triage"),
    ("Pentest & ASM", "webui", "--host, --port 8899", "Starts FastAPI + WebSocket SPA console with Proof Explorer tab and CLEARWING_WEB_API_KEY auth"),
    ("SourceHunt & Fixes", "sourcehunt", "--flow legacy|proof|rec", "Dual-engine vulnerability hunter plus --nday, --reveng, --retro-hunt, --previous-session, --watch"),
    ("SourceHunt & Fixes", "campaign", "run, status, pause, resume", "Multi-repo SourceHunt orchestration from YAML with shared findings pool and global budget"),
    ("SourceHunt & Fixes", "remediate", "run, validate, policy-init", "Policy-gated fix DTOs, report-only or transactional git apply, encrypted rollback, 3-LLM panel"),
    ("SourceHunt & Fixes", "disclose", "queue, review, send, verify", "Human-in-the-loop 90-day CVD workflow, MITRE/HackerOne templates, and SHA-3-224 commitments"),
    ("CI, Eval & Views", "ci", "--output json|sarif", "Headless non-interactive pentest scan with cost/time limits and severity exit codes (0/1/2)"),
    ("CI, Eval & Views", "parallel", "--targets, --max-parallel", "Concurrent multi-target scans via flat or tiered ParallelExecutor"),
    ("CI, Eval & Views", "mcp", "stdio", "Runs JSON-RPC 2.0 MCP server exposing up to 131 Clearwing tools to external agents and IDEs"),
    ("CI, Eval & Views", "tool", "catalog, call NAME", "Prints tool JSON schemas or invokes any registered agent tool directly (--machine-fd supported)"),
    ("CI, Eval & Views", "bench", "ossfuzz, compare", "Runs OSS-Fuzz 5-tier sandboxed crash benchmark and diffs result JSON files"),
    ("CI, Eval & Views", "eval", "preprocessing, sourcehunt-*", "A/B preprocessing eval, Phase-0 ablations, calibration, counterfactuals, and sourcehunt-cutover"),
    ("CI, Eval & Views", "visualize", "--proof, vis-network", "Renders dark-mode callgraphs OR self-contained Proof Explorer HTML from a proof session directory"),
    ("CI, Eval & Views", "graph", "D3.js v7", "Renders interactive HTML attack graph from ~/.clearwing/knowledge_graph.json"),
    ("CI, Eval & Views", "sessions", "--target", "Lists past interactive sessions, USD costs, and captured flags from SessionStore"),
    ("CI, Eval & Views", "history", "target filter", "Queries SQLite scan history from clearwing.db"),
    ("CI, Eval & Views", "report", "-f, -o", "Renders a target's latest stored scan as text, JSON, HTML or Markdown; -o writes it to a file"),
]

TOOL_CATEGORIES = [
    ("recon/", 9, "Playwright browser (11), passive discovery (6), HTTP proxy (6), MITM proxy (5), WebCrypto hooks (5), auth recorder (3), JS bundle miner (3), session tester (3), JWT checks (3), confidential-compute fuzzer (2), SSH/Chisel pivot (2), GraphQL probes (2), replayable finding checks (2)"),
    ("hunt/", 0, "SourceHunt-only NativeToolSpec tools (24 unique names): shell/callgraph deep agent (7), discovery/Semgrep (5), ASan/fuzz analysis (4), potentials (4), bounded verification (3), reporting (2), pool query (1), exploit tools"),
    ("crypto/", 15, "SRP-6a handshake/fuzz/timing (4), 2SKD credential analysis (4), KDF benchmark/oracle (4), JWE/vault key hierarchy (4), Mycelium device pairing (4), 1Password recovery codes (3), statistical HTTP timing probes (3)"),
    ("ops/", 3, "Isolated Kali container lifecycle (4), OOB HTTP callback listener (3), external MCP bridge (3), Docker-sandboxed dynamic tool creator (2), markdown skill loader (1)"),
    ("meta/", 0, "Report generation & history (4), remediation patch helpers (2), SourceHunt bridge (2), target/CVSS utilities (2), OT/ICS scanner (1), CTF wargame simulator (1)"),
    ("exploit/", 5, "RCE, privesc, credential cracking & Metasploit RPC (6), payload obfuscation/watermark/C2 beacon (3), Exploit-DB search & download (2)"),
    ("data/", 1, "Static source & taint analysis (3), NVD CVE search/update (3), episodic/semantic FTS5 memory (3), KnowledgeGraph & GraphReasoner attack-path query (1)"),
    ("scan/", 2, "Port, service, vuln, OS scanners & finding recorder (5), TLS cert/cipher/downgrade suite (4)"),
]


CSS = """
@property --fade-start {
  syntax: "<length>";
  inherits: false;
  initial-value: 0px;
}

@property --fade-end {
  syntax: "<length>";
  inherits: false;
  initial-value: 0px;
}

:root {
  color-scheme: dark;
  --bg: #07060C;
  --bg-elev: #0D0B16;
  --surface: #120F1E;
  --surface-2: #1B162C;
  --surface-hover: #201A36;
  --border: #322A46;
  --border-strong: #48395F;
  --accent: #A855F7;
  --accent-bright: #C084FC;
  --accent-soft: #E9D5FF;
  --accent-tint: rgba(168, 85, 247, 0.12);
  --accent-tint-strong: rgba(168, 85, 247, 0.2);
  --ink: #F5F3FF;
  --ink-2: #D8D3EC;
  --ink-3: #B7AFCF;
  --ok: #4ADE80;
  --warn: #FBBF24;
  --danger: #FB7185;
  --scrollbar-thumb: #4B3A75;
  --scrollbar-track: #0B0913;
  accent-color: var(--accent);
  scrollbar-color: var(--scrollbar-thumb) var(--scrollbar-track);
}

@supports not (scrollbar-color: auto) {
  ::-webkit-scrollbar {
    width: 10px;
    height: 10px;
  }
  ::-webkit-scrollbar-thumb {
    background: var(--scrollbar-thumb);
    border-radius: 5px;
  }
  ::-webkit-scrollbar-track {
    background: var(--scrollbar-track);
  }
}

*, *::before, *::after {
  box-sizing: border-box;
  margin: 0;
  padding: 0;
}

html {
  background: var(--bg);
  color: var(--ink);
  font-family: "Inter", system-ui, -apple-system, sans-serif;
  font-size: 112.5%;
  scroll-padding-top: 5rem;
  overflow-wrap: anywhere;
  line-height: 1.6;
  scroll-behavior: smooth;
  -webkit-text-size-adjust: 100%;
}

@media (prefers-reduced-motion: reduce) {
  html {
    scroll-behavior: auto;
  }
}

body {
  min-height: 100dvh;
  background:
    radial-gradient(70% 340px at 50% 0%, rgba(147, 51, 234, 0.13), transparent 75%),
    var(--bg);
  color: var(--ink);
}

@media (max-width: 51.25rem) {
  html {
    font-size: 106.25%;
    scroll-padding-top: 7.5rem;
  }
}

::selection {
  background: rgba(168, 85, 247, 0.32);
  color: #FFFFFF;
}

:focus-visible {
  outline: 2px solid var(--accent-bright);
  outline-offset: 2px;
}

a {
  color: var(--accent-soft);
  text-decoration: underline;
  text-underline-offset: 0.2em;
  text-decoration-color: rgba(192, 132, 252, 0.45);
}

a:hover {
  color: #FFFFFF;
  text-decoration-color: var(--accent-bright);
}

code, pre, .mono {
  font-family: "JetBrains Mono", ui-monospace, monospace;
}

code {
  font-size: max(.85rem, .88em);
  color: var(--accent-soft);
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 5px;
  padding: 0.1em 0.38em;
}

pre code {
  background: none;
  border: none;
  padding: 0;
  font-size: inherit;
  color: inherit;
}

/* Hide JS-only controls when scripts are sandboxed/disabled */
html:not([data-js]) .js-only {
  display: none !important;
}

html[data-js] .no-js-only {
  display: none !important;
}

.shell {
  max-width: 1460px;
  margin-inline: auto;
  padding-inline: clamp(1rem, 2.6vw, 2rem);
}

/* Masthead */
.masthead {
  padding-block: clamp(1.5rem, 3vw, 2.6rem) 1.4rem;
  border-block-end: 1px solid var(--border);
}

.masthead-row {
  display: flex;
  align-items: flex-start;
  gap: 1.1rem;
}

.brand-mark {
  flex-shrink: 0;
  margin-block-start: 0.15rem;
}

.masthead h1 {
  font-family: "Newsreader", Georgia, serif;
  font-weight: 500;
  font-size: clamp(1.9rem, 3.65vw, 2.9rem);
  line-height: 1.1;
  letter-spacing: -0.026em;
  color: var(--ink);
  text-wrap: balance;
}

.masthead-sub {
  margin-block-start: 0.55rem;
  font-size: 1.05rem;
  line-height: 1.55;
  color: var(--ink-2);
  max-width: 85ch;
  text-wrap: pretty;
}

.vitals-bar {
  display: grid;
  grid-template-columns: 1.05fr 1.2fr .85fr .8fr 1fr .95fr 1.15fr;
  gap: .7rem;
  margin-block-start: 1.55rem;
}

.vital-item {
  display: grid;
  min-inline-size: 0;
  grid-template-columns: auto 1fr;
  grid-template-rows: auto 1fr;
  align-items: center;
  gap: .65rem .55rem;
  padding: 1rem .9rem;
  background: var(--surface-2);
  border: 1px solid var(--border-strong);
  border-radius: .8rem;
}

.vital-item svg {
  inline-size: 1.55rem;
  block-size: 1.55rem;
  color: var(--accent-bright);
}

.vital-item:nth-child(3) svg { color: #7EC8FF; }
.vital-item:nth-child(4) svg { color: #FFC787; }
.vital-item:nth-child(5) svg { color: #7AE4C1; }

.vital-item dt {
  display: contents;
}

.vital-item .label {
  grid-column: 1 / -1;
  grid-row: 2;
  align-self: start;
  font-size: .88rem;
  font-weight: 500;
  color: var(--ink-2);
  line-height: 1.4;
}

.vital-item dd {
  font-size: clamp(1.25rem, 1.85vw, 1.45rem);
  font-weight: 650;
  letter-spacing: -.035em;
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
  line-height: 1.15;
}

.vital-item small {
  display: block;
  color: var(--ink-3);
  font-size: .82rem;
  font-weight: 450;
}

.vital-item:last-child dd {
  font: 600 1.12rem "JetBrains Mono", monospace;
}

.vital-item:last-child small {
  display: block;
}

.vital-item a {
  text-underline-offset: .18em;
  text-decoration-color: var(--accent-bright);
}

.vital-item small a {
  color: var(--accent-bright);
  display: inline-block;
  padding-block: .15rem;
}

@media (max-width: 86rem) {
  .vital-item { padding-inline: .75rem; gap: .6rem .45rem; }
  .vital-item:last-child dd { font-size: 1rem; }
}

@media (max-width: 78rem) {
  .vitals-bar { grid-template-columns: repeat(4, minmax(0, 1fr)); }
  .vital-item:nth-child(6) { grid-column: span 2; }
  .vital-item small { display: inline; }
}

@media (max-width: 46rem) {
  .vitals-bar { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .55rem; }
  .vital-item { padding: .8rem; gap: .4rem .5rem; }
  .vital-item:nth-child(6) { grid-column: auto; }
  .vital-item small { display: block; }
  .vital-item:last-child { grid-column: 1 / -1; grid-template-rows: auto; grid-template-columns: auto 1fr auto; }
  .vital-item:last-child .label { grid-area: 1 / 2; align-self: center; }
  .vital-item:last-child dd { grid-column: 3; }
  .masthead-row { display: block; }
  .brand-mark { float: left; margin: 0 .6rem 0 0; line-height: 0; }
  .brand-mark svg { width: 1.8rem; height: 1.8rem; }
  .masthead h1 { text-wrap: pretty; }
  .masthead-sub { margin-block-start: .8rem; }
}

@media (max-width: 24rem) {
  .vital-item { padding: .65rem; gap: .4rem; }
  .vital-item dd { font-size: 1.18rem; }
  .vital-item svg { inline-size: 1.25rem; block-size: 1.25rem; }
}


/* Sticky Navigation & Search Bar */
.control-bar {
  position: sticky;
  inset-block-start: 0;
  z-index: 30;
  background: rgba(7, 6, 12, 0.88);
  backdrop-filter: blur(14px);
  border-block-end: 1px solid var(--border);
}

.control-inner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.9rem;
  min-height: 3.1rem;
}

/* Modern single-row scrollable tablist per modern-web-guidance */
.tablist-scroller {
  display: flex;
  align-items: stretch;
  overflow-x: auto;
  scrollbar-width: none;
  scroll-snap-type: inline proximity;
  --fade-size: 2.2rem;
  --fade-dir: right;
  --fade-start-pos: 0;
  --fade-end-pos: 100%;
  scroll-padding-inline: var(--fade-size);
  flex: 1 1 auto;
  min-inline-size: 0;
}

.tablist-scroller::-webkit-scrollbar {
  display: none;
}

@supports (animation-timeline: scroll(self inline)) {
  .tablist-scroller {
    mask:
      linear-gradient(black, black) no-clip subtract,
      linear-gradient(to var(--fade-dir), black, transparent) var(--fade-start-pos) 0 / var(--fade-start) 100% no-repeat no-clip,
      linear-gradient(to var(--fade-dir), transparent, black) var(--fade-end-pos) 0 / var(--fade-end) 100% no-repeat no-clip;
    animation: reveal-fade-start linear both, hide-fade-end linear both;
    animation-timeline: scroll(self inline);
    animation-range: 0 var(--fade-size), calc(100% - var(--fade-size)) 100%;
  }
}

@keyframes reveal-fade-start {
  to { --fade-start: var(--fade-size); }
}

@keyframes hide-fade-end {
  from { --fade-end: var(--fade-size); }
}

[role="tab"], .anchor-pill {
  position: relative;
  flex: none;
  scroll-snap-align: start;
  appearance: none;
  background: transparent;
  border: none;
  color: var(--ink-3);
  font-family: "Inter", sans-serif;
  font-size: .9rem;
  font-weight: 500;
  padding: .85rem .65rem;
  min-block-size: 44px;
  cursor: pointer;
  white-space: nowrap;
  text-decoration: none;
  display: inline-flex;
  align-items: center;
  gap: 0.36rem;
  transition: color 0.16s ease;
}

[role="tab"]:hover, .anchor-pill:hover {
  color: var(--ink);
}

[role="tab"]:first-child, .anchor-pill:first-child {
  padding-inline-start: 0;
}

/* Selected state uses shape (3px bottom border) + hue, zero layout shift */
[role="tab"][aria-selected="true"] {
  color: var(--accent-soft);
}

[role="tab"][aria-selected="true"]::after {
  content: "";
  position: absolute;
  inset: auto 0.45rem 0;
  border-block-end: 2.5px solid var(--accent-bright);
}

[role="tab"]:first-child[aria-selected="true"]::after {
  inset-inline-start: 0;
}

.tab-count {
  font-family: "JetBrains Mono", monospace;
  font-size: .82rem;
  font-variant-numeric: tabular-nums;
  padding: 0.08rem 0.38rem;
  border-radius: 999px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--ink-3);
}

[role="tab"][aria-selected="true"] .tab-count {
  color: var(--accent-soft);
  border-color: var(--border-strong);
  background: var(--accent-tint);
}

/* Search Box */
.search-wrap {
  position: relative;
  flex: 0 0 15rem;
  display: flex;
  align-items: center;
}

.search-icon {
  position: absolute;
  inset-inline-start: 0.65rem;
  color: var(--ink-3);
  pointer-events: none;
}

.search-input {
  inline-size: 100%;
  min-block-size: 44px;
  padding: 0.38rem 2rem 0.38rem 2rem;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--ink);
  font-family: "Inter", sans-serif;
  font-size: max(.9rem, 16px);
}

.search-input::placeholder {
  color: var(--ink-3);
}

.search-input:focus {
  outline: none;
  border-color: var(--accent-bright);
  background: var(--surface-2);
}

.search-kbd {
  position: absolute;
  inset-inline-end: 0.55rem;
  font-family: "JetBrains Mono", monospace;
  font-size: 0.7rem;
  color: var(--ink-3);
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 0.04rem 0.34rem;
  pointer-events: none;
}

.search-clear {
  position: absolute;
  inset-inline-end: 0.4rem;
  appearance: none;
  border: none;
  background: transparent;
  color: var(--ink-2);
  cursor: pointer;
  padding: 0.25rem;
  border-radius: 999px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.search-clear[hidden] {
  display: none;
}

@media (max-width: 820px) {
  .control-inner {
    flex-wrap: wrap;
    padding-block: 0.35rem;
    gap: 0.35rem;
  }
  .tablist-scroller {
    flex-basis: 100%;
    order: 2;
  }
  .search-wrap {
    flex: 1 1 100%;
    order: 1;
    margin-block-start: 0.2rem;
  }
}

/* Main & Tab Panels (no padding/border on [role="tabpanel"] directly per hidden=until-found spec!) */
main {
  padding-block: 1.75rem 3.5rem;
}

.panel-inner {
  padding-block-end: 2.25rem;
}

.panel-inner + .panel-inner {
  border-block-start: 1px solid var(--border);
  padding-block-start: 2rem;
}

.section-head {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: 0.75rem;
  margin-block-end: 1rem;
}

h2 {
  font-family: "Newsreader", Georgia, serif;
  font-weight: 500;
  font-size: clamp(1.65rem, 2.7vw, 2.1rem);
  line-height: 1.2;
  letter-spacing: -0.02em;
  color: var(--ink);
  text-wrap: balance;
}

h3 {
  font-family: "Newsreader", Georgia, serif;
  font-weight: 500;
  font-size: 1.4rem;
  line-height: 1.28;
  letter-spacing: -0.014em;
  color: var(--ink);
  margin-block: 1.5rem 0.6rem;
  text-wrap: balance;
}

.section-lead {
  color: var(--ink-2);
  max-width: 70ch;
  font-size: 1rem;
  margin-block-end: 1.25rem;
  text-wrap: pretty;
}

/* Diagram Frame */
.diagram-frame {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: clamp(0.85rem, 2vw, 1.25rem);
  margin-block: 1rem 1.4rem;
}

.diagram-scroll {
  overflow-x: auto;
}

.diagram-scroll svg {
  display: block;
  inline-size: 100%;
  min-inline-size: 70rem;
  block-size: auto;
}

.diagram-frame { container-type: inline-size; }
.diagram-scroll.fit svg { min-inline-size: 0; }
.diagram-controls { display: none; }

@container (width < 70rem) {
  .diagram-controls {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: .5rem;
    font-size: .88rem;
    color: var(--ink-2);
    margin-block-end: .5rem;
  }

  .diagram-controls button { flex-shrink: 0; }
}

.diagram-caption {
  margin-block-start: 0.7rem;
  padding-block-start: 0.6rem;
  border-block-start: 1px solid var(--border);
  font-size: .94rem;
  color: var(--ink-2);
}

.diagram-caption strong {
  color: var(--accent-soft);
  font-weight: 600;
}

/* Editorial Split Layout (Asymmetric rail + reading column) */
.split-band {
  display: grid;
  grid-template-columns: minmax(245px, 18rem) minmax(0, 1fr);
  gap: 1.5rem;
  align-items: start;
  margin-block: 1.25rem;
}

@media (max-width: 760px) {
  .split-band {
    grid-template-columns: 1fr;
    gap: 0.75rem;
  }
}

.rail-note {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 0.95rem 1.05rem;
  font-size: .9rem;
  color: var(--ink-2);
}

.rail-note-title {
  font-family: "JetBrains Mono", monospace;
  font-size: .82rem;
  font-weight: 600;
  color: var(--accent-bright);
  margin-block-end: 0.4rem;
}

.rail-files {
  list-style: none;
  margin-block-start: 0.55rem;
  display: flex;
  flex-direction: column;
  gap: 0.28rem;
}

.rail-files code {
  background: transparent;
  border: none;
  padding: 0;
  font-size: .88rem;
}

.prose p {
  max-width: 70ch;
  color: var(--ink-2);
  margin-block-end: 0.8rem;
  text-wrap: pretty;
}

.prose p strong {
  color: var(--ink);
  font-weight: 600;
}

/* First-5-Files Ordered Ledger */
.reading-ledger {
  list-style: none;
  border: 1px solid var(--border);
  border-radius: 14px;
  background: var(--surface);
  overflow: hidden;
}

.reading-ledger li {
  display: grid;
  grid-template-columns: 2.2rem minmax(245px, 18rem) minmax(0, 1fr);
  gap: 0.85rem;
  align-items: baseline;
  padding: 0.8rem 1.05rem;
  border-block-end: 1px solid var(--border);
}

.reading-ledger li:last-child {
  border-block-end: none;
}

.step-idx {
  font-family: "JetBrains Mono", monospace;
  font-size: 0.8rem;
  font-weight: 600;
  color: var(--accent-bright);
  font-variant-numeric: tabular-nums;
}

.step-path {
  font-family: "JetBrains Mono", monospace;
  font-size: .88rem;
  color: var(--accent-soft);
}

.step-why {
  font-size: .97rem;
  color: var(--ink-2);
}

@media (max-width: 680px) {
  .reading-ledger li {
    grid-template-columns: 1.8rem 1fr;
    gap: 0.35rem 0.6rem;
  }
  .step-why {
    grid-column: 2;
  }
}

/* Modern <details> Accordions per modern-web-guidance */
.accordion-toolbar {
  display: flex;
  justify-content: flex-end;
  margin-block-end: 0.55rem;
}

.ghost-btn {
  appearance: none;
  background: var(--surface);
  border: 1px solid var(--border);
  color: var(--ink-2);
  border-radius: 999px;
  padding: 0.35rem 0.8rem;
  min-block-size: 44px;
  font-family: "Inter", sans-serif;
  font-size: .9rem;
  font-weight: 500;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 0.4rem;
  transition: border-color 0.15s ease, background 0.15s ease, color 0.15s ease;
}

.ghost-btn:hover {
  background: var(--surface-2);
  border-color: var(--border-strong);
  color: var(--ink);
}

.ghost-btn[aria-pressed="true"] {
  background: var(--accent-tint);
  border-color: var(--accent);
  color: var(--accent-soft);
}

.accordion-stack {
  display: flex;
  flex-direction: column;
  gap: 0.55rem;
}

details.module-row {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  transition: border-color 0.15s ease;
}

details.module-row[open] {
  border-color: var(--border-strong);
}

details.module-row > summary {
  list-style: none;
  cursor: pointer;
  padding: 0.85rem 1rem;
  min-block-size: 48px;
  display: flex;
  align-items: center;
  gap: 0.65rem;
  user-select: none;
}

details.module-row > summary::-webkit-details-marker {
  display: none;
}

details.module-row > summary:hover {
  background: rgba(168, 85, 247, 0.05);
  border-radius: 12px;
}

/* Marker right before label text per modern-web-guidance accordion spec */
details.module-row > summary::before {
  content: "";
  inline-size: 1rem;
  block-size: 1rem;
  flex-shrink: 0;
  background-color: var(--accent-bright);
  mask: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16' fill='none' stroke='black' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M4 6l4 4 4-4'/%3E%3C/svg%3E") no-repeat center / contain;
  rotate: -90deg;
}

details.module-row[open] > summary::before {
  rotate: 0deg;
}

@media (prefers-reduced-motion: no-preference) {
  details.module-row > summary::before {
    transition: rotate 0.18s ease;
  }
  details.module-row::details-content {
    transition: block-size 0.24s ease, content-visibility 0.24s ease;
    transition-behavior: allow-discrete;
  }
}

details.module-row::details-content {
  interpolate-size: allow-keywords;
  overflow: clip;
  contain: layout;
}

details.module-row:not([open])::details-content {
  block-size: 0;
}

.row-tag {
  font-family: "JetBrains Mono", monospace;
  font-size: .82rem;
  font-weight: 500;
  padding: 0.14rem 0.5rem;
  border-radius: 999px;
  background: var(--accent-tint);
  border: 1px solid var(--border-strong);
  color: var(--accent-soft);
  flex-shrink: 0;
}

.row-title {
  font-weight: 600;
  color: var(--ink);
  font-size: 1rem;
  flex: 1 1 auto;
}

.row-where {
  font-family: "JetBrains Mono", monospace;
  font-size: .82rem;
  color: var(--ink-3);
  margin-inline-start: auto;
  max-width: 40%;
}

@media (max-width: 65rem) {
  details.module-row > summary {
    flex-wrap: wrap;
  }
  .row-title { flex-basis: 60%; }
  .row-where {
    max-width: none;
    flex-basis: 100%;
    margin-inline-start: 1.65rem;
  }
}

.details-body {
  padding: 0.2rem 1.1rem 1.05rem 2.65rem;
  border-block-start: 1px solid var(--border);
  padding-block-start: 0.85rem;
  color: var(--ink-2);
  font-size: .97rem;
}

@media (max-width: 640px) {
  .details-body {
    padding-inline: 1rem;
  }
}

.details-body p {
  max-width: 72ch;
  margin-block-end: 0.65rem;
}

.details-body ul {
  margin-inline-start: 1.15rem;
  display: flex;
  flex-direction: column;
  gap: .8rem;
  max-width: 84ch;
}

.details-body li::marker {
  color: var(--accent-bright);
}

@media (max-width: 36rem) {
  details.module-row > summary { display: grid; grid-template-columns: 1rem minmax(0, 1fr); }
  .row-tag { justify-self: start; }
  .row-title, .row-where { grid-column: 1 / -1; margin: 0; }
  .details-body ul { margin-inline-start: 1rem; }
}

/* Responsive Data Tables with Container Queries per modern-web-guidance */
.table-wrapper {
  overflow-x: auto;
  max-inline-size: 100%;
  container-type: inline-size;
  border: 1px solid var(--border);
  border-radius: 14px;
  background: var(--surface);
}

table.data-table {
  inline-size: 100%;
  border-collapse: separate;
  border-spacing: 0;
  font-size: .94rem;
  line-height: 1.55;
}

table.data-table caption {
  position: absolute;
  inline-size: 1px;
  block-size: 1px;
  overflow: hidden;
  clip-path: inset(50%);
  white-space: nowrap;
}

table.data-table thead {
  position: sticky;
  inset-block-start: 0;
  z-index: 2;
}

table.data-table thead th {
  text-align: left;
  font-family: "JetBrains Mono", monospace;
  font-size: .82rem;
  font-weight: 600;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  color: var(--accent-soft);
  background: var(--surface-2);
  padding: 0.7rem 0.9rem;
  border-block-end: 1px solid var(--border-strong);
  white-space: nowrap;
}

table.data-table tbody th,
table.data-table tbody td {
  padding: .85rem .9rem;
  border-block-end: 1px solid var(--border);
  vertical-align: top;
  text-align: left;
}

table.data-table tbody tr:last-child th,
table.data-table tbody tr:last-child td {
  border-block-end: none;
}

table.data-table tbody tr:hover th,
table.data-table tbody tr:hover td {
  background: rgba(168, 85, 247, 0.045);
}

table.data-table tbody th {
  font-family: "JetBrains Mono", monospace;
  font-weight: 600;
  font-size: .88rem;
  color: var(--accent-soft);
  white-space: nowrap;
  background: var(--surface);
}

th.num, td.num {
  text-align: right !important;
  font-family: "JetBrains Mono", monospace;
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}

td.path-cell {
  font-family: "JetBrains Mono", monospace;
  font-size: .88rem;
  color: var(--ink-2);
}

td.desc-cell {
  color: var(--ink-2);
}

.sort-btn {
  appearance: none;
  background: none;
  border: none;
  color: inherit;
  font: inherit;
  letter-spacing: inherit;
  text-transform: inherit;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 0.3rem;
}

.sort-btn:hover {
  color: #FFFFFF;
}

/* Proportional LOC Bar */
.bar-track {
  inline-size: 84px;
  block-size: 6px;
  background: #1E1833;
  border-radius: 999px;
  overflow: hidden;
  display: inline-block;
  vertical-align: middle;
}

.bar-fill {
  display: block;
  block-size: 100%;
  background: linear-gradient(90deg, #9333EA, #C084FC);
  border-radius: 999px;
}

/* Keep filters authoritative even when table rows become blocks. */
[data-filter-row][hidden] { display: none !important; }

@container (width < 52rem) {
  table.data-table.stackable,
  table.data-table.stackable thead,
  table.data-table.stackable tbody,
  table.data-table.stackable tr,
  table.data-table.stackable th,
  table.data-table.stackable td {
    display: block;
  }

  table.data-table.stackable thead {
    display: none;
  }

  /* Keep package sorting available when the other column headings collapse. */
  html[data-js] #panel-atlas table.stackable thead,
  #panel-atlas table.stackable thead tr {
    display: flex;
    flex-wrap: wrap;
    background: var(--surface-2);
  }

  #panel-atlas table.stackable thead th { display: none; }
  #panel-atlas table.stackable thead th:has(.sort-btn) {
    display: block;
    padding: 0;
    border: none;
  }

  .sort-btn { min-height: 44px; padding: .4rem .6rem; }

  table.data-table.stackable tbody tr {
    padding: 0.75rem 0.9rem;
    border-block-end: 1px solid var(--border);
  }

  table.data-table.stackable tbody th {
    padding: 0 0 0.35rem 0;
    border: none;
    font-size: 1rem;
    white-space: normal;
    background: transparent;
  }

  table.data-table.stackable tbody td {
    padding: 0.2rem 0;
    border: none;
    text-align: left !important;
    white-space: normal;
  }

  table.data-table.stackable tbody td[data-label]::before {
    content: attr(data-label);
    display: block;
    margin-bottom: .125rem;
    font-family: "JetBrains Mono", monospace;
    font-size: .82rem;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--ink-3);
  }
}

/* Filter Pill Strip */
.filter-strip {
  display: flex;
  flex-wrap: wrap;
  gap: 0.45rem;
  margin-block-end: 0.9rem;
}

/* Terminal Code Block with Copy Button */
.code-panel {
  position: relative;
  background: #0B0914;
  border: 1px solid var(--border);
  border-radius: 12px;
  overflow: hidden;
  margin-block: 0.75rem 1.25rem;
}

.code-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: .5rem;
  padding: 0.5rem 0.9rem;
  background: var(--surface);
  border-block-end: 1px solid var(--border);
  font-family: "JetBrains Mono", monospace;
  font-size: .82rem;
  color: var(--ink-3);
}

.code-panel pre {
  padding: 0.95rem 1.1rem;
  overflow-x: auto;
  font-size: .88rem;
  line-height: 1.55;
  color: var(--ink);
}

.c-muted { color: var(--ink-3); }
.c-cmd { color: var(--accent-bright); font-weight: 500; }

/* Status Badges */
.badge {
  display: inline-flex;
  align-items: center;
  font-family: "JetBrains Mono", monospace;
  font-size: .82rem;
  padding: 0.1rem 0.48rem;
  border-radius: 999px;
  border: 1px solid var(--border-strong);
  background: var(--surface-2);
  color: var(--accent-soft);
  white-space: nowrap;
}

.badge-ok {
  color: var(--ok);
  border-color: rgba(74, 222, 128, 0.35);
  background: rgba(74, 222, 128, 0.08);
}

.badge-warn {
  color: var(--warn);
  border-color: rgba(251, 191, 36, 0.35);
  background: rgba(251, 191, 36, 0.08);
}

/* Empty Filter State */
.empty-state {
  padding: 2rem 1.25rem;
  text-align: center;
  border: 1px dashed var(--border-strong);
  border-radius: 14px;
  background: var(--surface);
  color: var(--ink-2);
  margin-block: 1rem;
}

.empty-state[hidden] {
  display: none;
}

.empty-state p {
  margin-block-end: 0.75rem;
}

footer.colophon {
  border-block-start: 1px solid var(--border);
  padding-block: 1.4rem 2.4rem;
  font-family: "JetBrains Mono", monospace;
  font-size: .82rem;
  color: var(--ink-3);
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 0.6rem;
}
"""


def build_package_rows(snapshot: Snapshot) -> str:
    notes = {name: (entry, desc) for name, entry, desc in PACKAGES}
    ordered = sorted(snapshot.packages.items(), key=lambda item: -item[1].lines)
    max_loc = ordered[0][1].lines or 1
    rows = []
    for name, counts in ordered:
        pkg = escape(name)
        files, loc = counts.files, counts.lines
        entry, desc = notes.get(name, ("", "Description pending review"))
        desc = desc.format(tools=snapshot.tools, commands=len(snapshot.commands))
        pct = max(3, round(100 * loc / max_loc))
        rows.append(
            f'<tr data-filter-row data-pkg="{pkg}" data-files="{files}" data-loc="{loc}">'
            f'<th>{pkg}/</th>'
            f'<td class="num" data-label="Files">{files}</td>'
            f'<td class="num" data-label="Lines">{loc:,}</td>'
            f'<td data-label="Share"><span class="bar-track"><span class="bar-fill" style="width:{pct}%"></span></span></td>'
            f'<td class="path-cell" data-label="Start here">{entry}</td>'
            f'<td class="desc-cell" data-label="Responsibility">{desc}</td>'
            f'</tr>'
        )
    return "\n".join(rows)


def build_cli_rows(snapshot: Snapshot) -> tuple[str, str]:
    notes = {cmd: (group, flags, desc) for group, cmd, flags, desc in CLI_COMMANDS}
    rows = []
    groups: Counter[str] = Counter()
    ordered = [cmd for cmd in notes if cmd in snapshot.commands]
    ordered.extend(cmd for cmd in snapshot.commands if cmd not in notes)
    for cmd in ordered:
        group, flags, desc = notes.get(cmd, ("Other", "", "Description pending review"))
        groups[group] += 1
        group = escape(group)
        cmd = escape(cmd)
        rows.append(
            f'<tr data-filter-row data-cli-group="{group}">'
            f'<th>{cmd}</th>'
            f'<td data-label="Workflow"><span class="badge">{group}</span></td>'
            f'<td class="path-cell" data-label="Flags">{flags}</td>'
            f'<td class="desc-cell" data-label="Behavior">{desc}</td>'
            f'</tr>'
        )
    buttons = [
        f'<button type="button" class="ghost-btn" data-cli-filter="{escape(group)}" '
        f'aria-pressed="false">{escape(group)} ({count})</button>'
        for group, count in groups.items()
    ]
    return "\n".join(rows), "\n          ".join(buttons)


def build_tool_rows(snapshot: Snapshot) -> str:
    notes = {cat.rstrip("/"): (gated, desc) for cat, gated, desc in TOOL_CATEGORIES}
    rows = []
    for name, counts in sorted(snapshot.categories.items(), key=lambda item: -item[1].tools):
        cat = escape(name) + "/"
        mods, tools = counts.modules, counts.tools
        gated, desc = notes.get(name, ("?", "Description pending review"))
        rows.append(
            f'<tr data-filter-row data-tool-cat="{cat.rstrip("/")}">'
            f'<th>{cat}</th>'
            f'<td class="num" data-label="Modules">{mods}</td>'
            f'<td class="num" data-label="Tools">{tools}</td>'
            f'<td class="num" data-label="Approval-Gated">{gated}</td>'
            f'<td class="desc-cell" data-label="Capabilities">{desc}</td>'
            f'</tr>'
        )
    return "\n".join(rows)


JS = """
(() => {
  document.documentElement.dataset.js = "1";

  const tablist = document.getElementById("main-tablist");
  const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
  const panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));
  const searchInput = document.getElementById("global-filter");
  const searchClear = document.getElementById("filter-clear");
  const searchKbd = document.getElementById("filter-kbd");
  const emptyBox = document.getElementById("filter-empty");
  const emptyTerm = document.getElementById("filter-empty-term");
  const emptyReset = document.getElementById("filter-reset-btn");
  const atlasBody = document.getElementById("atlas-tbody");

  let activeTabId = "tab-overview";
  let activeCliGroup = "all";
  let sortState = { key: "loc", dir: "desc" };

  function syncPanelVisibility() {
    const showAll = activeTabId === "tab-all";
    for (const p of panels) {
      const match = showAll || p.getAttribute("aria-labelledby") === activeTabId;
      if (match) {
        p.removeAttribute("hidden");
      } else {
        p.setAttribute("hidden", "until-found");
      }
    }
  }

  function applyFilter({ fromSearchInput = false } = {}) {
    const q = searchInput.value.trim().toLowerCase();
    searchClear.hidden = !q;
    searchKbd.hidden = Boolean(q);

    // Filter rows across the entire DOM first
    const filterables = document.querySelectorAll("[data-filter-row], details.module-row");
    let totalMatches = 0;
    let activePanelMatches = 0;

    for (const el of filterables) {
      const cliGrp = el.getAttribute("data-cli-group");
      const groupOk = !cliGrp || activeCliGroup === "all" || cliGrp === activeCliGroup;
      const textOk = !q || el.textContent.toLowerCase().includes(q);
      const show = groupOk && textOk;
      el.hidden = !show;
      if (show) {
        totalMatches += 1;
        const ownerPanel = el.closest('[role="tabpanel"]');
        if (
          activeTabId === "tab-all" ||
          (ownerPanel && ownerPanel.getAttribute("aria-labelledby") === activeTabId)
        ) {
          activePanelMatches += 1;
        }
        if (q && el.tagName === "DETAILS") {
          el.open = true;
        }
      }
    }

    // If typing a search query that has matches elsewhere but 0 on the current tab, switch cleanly to All
    if (fromSearchInput && q && activeTabId !== "tab-all" && activePanelMatches === 0 && totalMatches > 0) {
      const allTab = document.getElementById("tab-all");
      if (allTab) {
        activeTabId = "tab-all";
        for (const t of tabs) {
          const sel = t === allTab;
          t.setAttribute("aria-selected", sel ? "true" : "false");
          t.tabIndex = sel ? 0 : -1;
          t.toggleAttribute("focusgroupstart", sel);
        }
        activePanelMatches = totalMatches;
      }
    }

    syncPanelVisibility();

    const visibleCount = activeTabId === "tab-all" ? totalMatches : activePanelMatches;
    emptyBox.hidden = !(q && visibleCount === 0);
    if (q && visibleCount === 0) {
      emptyTerm.textContent = searchInput.value.trim();
    }
  }

  function selectTab(nextTab, { focus = false, initial = false } = {}) {
    if (!nextTab) return;
    activeTabId = nextTab.id;
    for (const t of tabs) {
      const sel = t === nextTab;
      t.setAttribute("aria-selected", sel ? "true" : "false");
      t.tabIndex = sel ? 0 : -1;
      t.toggleAttribute("focusgroupstart", sel);
    }
    if (focus) {
      nextTab.focus();
    }
    if (!initial) {
      nextTab.scrollIntoView({ block: "nearest", inline: "nearest" });
    }
    applyFilter({ fromSearchInput: false });
  }

  for (const tab of tabs) {
    tab.addEventListener("click", () => selectTab(tab));
  }

  // Keyboard roving navigation (Selection follows focus)
  tablist.addEventListener("keydown", (e) => {
    const idx = tabs.indexOf(document.activeElement);
    if (idx === -1) return;
    let nextIdx = -1;
    if (e.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
    else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = tabs.length - 1;
    if (nextIdx !== -1) {
      e.preventDefault();
      selectTab(tabs[nextIdx], { focus: true });
    }
  });

  // Sync tab selection when native Find-in-Page reveals a hidden="until-found" panel
  for (const panel of panels) {
    panel.addEventListener("beforematch", () => {
      const ownerId = panel.getAttribute("aria-labelledby");
      const ownerTab = document.getElementById(ownerId);
      if (ownerTab) selectTab(ownerTab);
    });
  }

  // "/" shortcut to focus filter
  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && document.activeElement !== searchInput && !e.ctrlKey && !e.metaKey && !e.altKey) {
      e.preventDefault();
      searchInput.focus();
    } else if (e.key === "Escape" && document.activeElement === searchInput && searchInput.value) {
      searchInput.value = "";
      applyFilter({ fromSearchInput: true });
    }
  });

  searchInput.addEventListener("input", () => applyFilter({ fromSearchInput: true }));
  searchClear.addEventListener("click", () => {
    searchInput.value = "";
    applyFilter({ fromSearchInput: true });
    searchInput.focus();
  });
  emptyReset.addEventListener("click", () => {
    searchInput.value = "";
    activeCliGroup = "all";
    for (const b of document.querySelectorAll("[data-cli-filter]")) {
      b.setAttribute("aria-pressed", b.dataset.cliFilter === "all" ? "true" : "false");
    }
    selectTab(document.getElementById(activeTabId));
  });

  // CLI Workflow filter pills
  for (const btn of document.querySelectorAll("[data-cli-filter]")) {
    btn.addEventListener("click", () => {
      activeCliGroup = btn.dataset.cliFilter;
      for (const b of document.querySelectorAll("[data-cli-filter]")) {
        b.setAttribute("aria-pressed", b === btn ? "true" : "false");
      }
      applyFilter({ fromSearchInput: false });
    });
  }

  // Expand / Collapse all accordions inside a section
  for (const btn of document.querySelectorAll("[data-toggle-details]")) {
    const targetId = btn.dataset.toggleDetails;
    const container = document.getElementById(targetId);
    if (!container) continue;
    const syncBtn = () => {
      const items = Array.from(container.querySelectorAll("details.module-row"));
      const allOpen = items.length > 0 && items.every((d) => d.open);
      btn.setAttribute("aria-expanded", allOpen ? "true" : "false");
      btn.querySelector(".toggle-label").textContent = allOpen ? "Collapse all" : "Expand all";
    };
    btn.addEventListener("click", () => {
      const expand = btn.getAttribute("aria-expanded") !== "true";
      for (const d of container.querySelectorAll("details.module-row")) d.open = expand;
      syncBtn();
    });
    container.addEventListener("toggle", syncBtn, { capture: true });
    syncBtn();
  }

  // Package Atlas sorting
  for (const btn of document.querySelectorAll("[data-sort-atlas]")) {
    btn.addEventListener("click", () => {
      const key = btn.dataset.sortAtlas;
      if (sortState.key === key) {
        sortState.dir = sortState.dir === "desc" ? "asc" : "desc";
      } else {
        sortState = { key, dir: key === "pkg" ? "asc" : "desc" };
      }
      const rows = Array.from(atlasBody.querySelectorAll("tr"));
      rows.sort((a, b) => {
        let cmp = 0;
        if (key === "pkg") cmp = a.dataset.pkg.localeCompare(b.dataset.pkg);
        else cmp = Number(a.dataset[key]) - Number(b.dataset[key]);
        return sortState.dir === "asc" ? cmp : -cmp;
      });
      atlasBody.append(...rows);
      for (const other of document.querySelectorAll("[data-sort-atlas]")) {
        const selected = other === btn;
        const direction = sortState.dir === "asc" ? "ascending" : "descending";
        other.closest("th").setAttribute("aria-sort", selected ? direction : "none");
        const arrow = sortState.dir === "asc" ? "↑" : "↓";
        other.querySelector("span").textContent = selected ? arrow : "↕";
      }
    });
  }

  // Copy terminal snippet
  for (const btn of document.querySelectorAll("[data-copy-target]")) {
    btn.addEventListener("click", async () => {
      const pre = document.getElementById(btn.dataset.copyTarget);
      if (!pre) return;
      try {
        await navigator.clipboard.writeText(pre.innerText);
        const label = btn.querySelector(".copy-label");
        const prev = label.textContent;
        label.textContent = "Copied";
        setTimeout(() => { label.textContent = prev; }, 1600);
      } catch {}
    });
  }

  // Keep diagram labels legible on narrow screens, with an optional full view.
  for (const diagram of document.querySelectorAll(".diagram-scroll")) {
    diagram.tabIndex = 0;
    const controls = document.createElement("div");
    controls.className = "diagram-controls";
    const hint = document.createElement("span");
    const toggle = document.createElement("button");
    toggle.type = "button";
    toggle.className = "ghost-btn";
    function setFit(fit) {
      diagram.classList.toggle("fit", fit);
      hint.textContent = fit ? "Full diagram" : "Scroll sideways to explore";
      toggle.textContent = fit ? "Enlarge" : "Fit to width";
    }
    setFit(false);
    toggle.onclick = () => setFit(!diagram.classList.contains("fit"));
    controls.append(hint, toggle);
    diagram.before(controls);
  }

  // Initialize tabs after all state and listeners are ready
  selectTab(document.getElementById("tab-overview"), { initial: true });
})();
"""


def commit_link(ref: str, label: str) -> str:
    return f'<a href="{COMMIT_URL}{ref}" target="_blank" rel="noopener noreferrer">{label}</a>'


def build_vitals(snapshot: Snapshot) -> str:
    latest = commit_link("main", "Latest on main")
    metrics = [
        ("python", f"{snapshot.source.files:,}", "Python modules"),
        ("code", f"{snapshot.source.lines:,}", "Lines of code"),
        ("package", str(len(snapshot.packages)), "Packages"),
        ("tools", str(snapshot.tools), "Tools"),
        ("terminal", str(len(snapshot.commands)), "CLI commands"),
        ("pytest", f"{snapshot.tests.files:,}", f"Test files <small>{snapshot.tests.lines:,} lines</small>"),
        ("git", commit_link(snapshot.commit, snapshot.commit[:7]), f"Main snapshot <small>{latest}</small>"),
    ]
    return "\n".join(
        f"""        <div class="vital-item">
          <dt>
            <svg aria-hidden="true"><use href="#metric-{icon}"/></svg>
            <span class="label">{label}</span>
          </dt>
          <dd>{value}</dd>
        </div>"""
        for icon, value, label in metrics
    )


def build_html(snapshot: Snapshot) -> str:
    fonts_css = extract_embedded_fonts()
    icons = (HERE / "guide-icons.svg").read_text(encoding="utf-8").strip()
    pkg_rows = build_package_rows(snapshot)
    cli_rows, cli_filters = build_cli_rows(snapshot)
    tool_rows = build_tool_rows(snapshot)
    commands = len(snapshot.commands)
    packages = len(snapshot.packages)
    builtin = snapshot.tools - snapshot.hunt
    topology = SVG_TOPOLOGY.format(commands=commands, builtin=builtin)
    sourcehunt = snapshot.packages["sourcehunt"]

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="color-scheme" content="dark" />
<meta name="clearwing-snapshot" content="{snapshot.commit}" />
<title>Clearwing Architecture &amp; Onboarding Guide</title>
<style>
{fonts_css}
{CSS}
</style>
</head>
<body>
{icons}
  <header class="masthead">
    <div class="shell">
      <div class="masthead-row">
        <div class="brand-mark">{SVG_EMBLEM}</div>
        <div>
          <h1>Clearwing Architecture &amp; Onboarding Guide</h1>
          <p class="masthead-sub">
            Interactive reference to Clearwing&rsquo;s dual-engine security platform: a live {builtin}-tool ReAct
            pentest agent paired with legacy and proof-carrying SourceHunt engines over one Rust
            <code>genai-pyo3</code> runtime, sandbox isolation boundary, and 10-rung evidence model.
          </p>
        </div>
      </div>
      <dl class="vitals-bar" aria-label="Verified repository vitals">
{build_vitals(snapshot)}
      </dl>
    </div>
  </header>

  <div class="control-bar">
    <div class="shell control-inner">
      <div id="main-tablist" class="tablist-scroller js-only" role="tablist" focusgroup="tablist nomemory" aria-label="Architecture sections">
        <button type="button" role="tab" id="tab-overview" aria-selected="true" focusgroupstart>Overview</button>
        <button type="button" role="tab" id="tab-boot" aria-selected="false" tabindex="-1">Boot &amp; UI <span class="tab-count">4</span></button>
        <button type="button" role="tab" id="tab-agent" aria-selected="false" tabindex="-1">Agent &amp; LLM <span class="tab-count">15</span></button>
        <button type="button" role="tab" id="tab-tools" aria-selected="false" tabindex="-1">Tools <span class="tab-count">{snapshot.tools}</span></button>
        <button type="button" role="tab" id="tab-hunt" aria-selected="false" tabindex="-1">SourceHunt &amp; Proof</button>
        <button type="button" role="tab" id="tab-atlas" aria-selected="false" tabindex="-1">Packages <span class="tab-count">{packages}</span></button>
        <button type="button" role="tab" id="tab-cli" aria-selected="false" tabindex="-1">CLI &amp; Runbook <span class="tab-count">{commands}</span></button>
        <button type="button" role="tab" id="tab-all" aria-selected="false" tabindex="-1">All</button>
      </div>

      <nav class="tablist-scroller no-js-only" aria-label="Section jump links">
        <a class="anchor-pill" href="#panel-overview">Overview</a>
        <a class="anchor-pill" href="#panel-boot">Boot &amp; UI</a>
        <a class="anchor-pill" href="#panel-agent">Agent &amp; LLM</a>
        <a class="anchor-pill" href="#panel-tools">{snapshot.tools} Tools</a>
        <a class="anchor-pill" href="#panel-hunt">SourceHunt &amp; Proof</a>
        <a class="anchor-pill" href="#panel-atlas">{packages} Packages</a>
        <a class="anchor-pill" href="#panel-cli">{commands} CLI &amp; Runbook</a>
      </nav>

      <div class="search-wrap js-only">
        <svg class="search-icon" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true">
          <circle cx="7" cy="7" r="4.8"/><path d="M10.8 10.8L14 14" stroke-linecap="round"/>
        </svg>
        <input id="global-filter" class="search-input" type="search" placeholder="Filter files, tools, CLI..." aria-label="Filter modules, tools, packages, and CLI commands" />
        <span id="filter-kbd" class="search-kbd" aria-hidden="true">/</span>
        <button id="filter-clear" class="search-clear" type="button" hidden aria-label="Clear filter">
          <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M4.5 4.5l7 7M11.5 4.5l-7 7" stroke-linecap="round"/></svg>
        </button>
      </div>
    </div>
  </div>

  <main class="shell">
    <div id="filter-empty" class="empty-state" hidden>
      <p>No packages, modules, tools, or CLI commands matched &ldquo;<strong id="filter-empty-term"></strong>&rdquo;.</p>
      <button id="filter-reset-btn" type="button" class="ghost-btn">Reset active filters</button>
    </div>

    <!-- PANEL 1: OVERVIEW -->
    <section id="panel-overview" role="tabpanel" aria-labelledby="tab-overview" tabindex="0">
      <div class="panel-inner">
        <div class="section-head">
          <h2>Mental Model &amp; System Topology</h2>
        </div>
        <p class="section-lead">
          Clearwing is a shared security-engineering substrate hosting two autonomous workflows: an interactive
          or supervisor-driven live network pentest loop (<code>clearwing/agent/</code>) and an offline,
          sandboxed vulnerability-hunting platform (<code>clearwing/sourcehunt/</code>) offering both a
          tiered 6-stage ReAct pipeline and an opt-in proof-carrying certificate engine.
        </p>

        <figure class="diagram-frame">
          <div class="diagram-scroll">{topology}</div>
          <figcaption class="diagram-caption">
            <strong>System Topology.</strong> The CLI reaches all four engines. The TUI and Web UI drive the
            ReAct agent (the Web UI also serves read-only ASM and proof views and the disclosure queue); the MCP server
            calls that agent&rsquo;s registry tools directly, with no agent loop. All share one LLM, sandbox, safety, and
            <code>Finding</code> substrate. <code>sourcehunt/</code> ({snapshot.share("sourcehunt")}%),
            <code>agent/</code> ({snapshot.share("agent")}%), and <code>ui/</code> ({snapshot.share("ui")}%)
            account for {snapshot.share("sourcehunt", "agent", "ui")}% of the Python source lines.
          </figcaption>
        </figure>

        <h3>Read these five files in your first 30 minutes</h3>
        <ol class="reading-ledger">
          <li data-filter-row>
            <span class="step-idx">01</span>
            <span class="step-path">clearwing/ui/cli.py</span>
            <span class="step-why">Lazy <code>Config</code> and <code>CoreEngine</code> boot, <code>ALL_COMMANDS</code> registration across {commands} subcommands; <code>--machine-fd</code> IPC is in <code>ui/machine.py</code>.</span>
          </li>
          <li data-filter-row>
            <span class="step-idx">02</span>
            <span class="step-path">clearwing/agent/runtime.py</span>
            <span class="step-why"><code>NativeAgentGraph</code> ReAct loop, static prompt-cache prefixing, single-pass history compaction, guardrails, and isolated single-call <code>interrupt()</code> approvals.</span>
          </li>
          <li data-filter-row>
            <span class="step-idx">03</span>
            <span class="step-path">clearwing/llm/native.py</span>
            <span class="step-why">Rust <code>genai-pyo3</code> streaming client, unbilled-only retries, HTTP/SSE gateway fallback, and pre-call <code>SpendLedger</code> USD budget reservation (SourceHunt runs only).</span>
          </li>
          <li data-filter-row>
            <span class="step-idx">04</span>
            <span class="step-path">sourcehunt/runner.py &amp; proof/engine.py</span>
            <span class="step-why">Side-by-side orchestrators for the default 6-stage legacy pipeline (<code>--flow legacy</code>) and the proof-carrying obligation DAG engine (<code>--flow proof</code>).</span>
          </li>
          <li data-filter-row>
            <span class="step-idx">05</span>
            <span class="step-path">clearwing/findings/types.py</span>
            <span class="step-why">Universal cross-pipeline <code>Finding</code> dataclass and monotonic 10-rung <code>EVIDENCE_LEVELS</code> ladder consumed by reporting, remediation, and disclosure.</span>
          </li>
        </ol>
      </div>
    </section>

    <!-- PANEL 2: BOOT, CORE & UI -->
    <section id="panel-boot" role="tabpanel" aria-labelledby="tab-boot">
      <div class="panel-inner">
        <div class="section-head">
          <h2>Boot Sequence, Core Substrate &amp; Four UI Surfaces</h2>
          <button type="button" class="ghost-btn js-only" data-toggle-details="boot-accordions" aria-expanded="true">
            <span class="toggle-label">Collapse all</span>
          </button>
        </div>
        <p class="section-lead">
          Every invocation enters <code>clearwing/__init__.py::main()</code>, bootstraps OpenTelemetry from env
          vars, runs <code>CLI().run()</code>, and streams typed telemetry over a 23-event singleton
          <code>EventBus</code> so broken UI subscribers never abort an active assessment.
        </p>

        <div id="boot-accordions" class="accordion-stack">
          <details class="module-row" open>
            <summary>
              <span class="row-tag">Entry</span>
              <span class="row-title">CLI Dispatcher, Lazy Engine &amp; Machine-FD IPC</span>
              <span class="row-where">clearwing/__init__.py · ui/cli.py · ui/machine.py</span>
            </summary>
            <div class="details-body">
              <p><code>pyproject.toml</code> wires <code>clearwing = "clearwing:main"</code> (running root <code>clearwing.py</code> directly skips OTel bootstrap). <code>CLI</code> keeps <code>Config</code> and <code>CoreEngine</code> lazy so <code>doctor</code>, <code>models</code>, and <code>config</code> run instantaneously.</p>
              <ul>
                <li><strong>{commands} Command Modules (<code>ui/commands/</code>):</strong> Registered in <code>ALL_COMMANDS</code> plus the aliases <code>init</code> (&rarr; <code>setup</code>) and <code>preload-images</code> (&rarr; <code>prestage</code>).</li>
                <li><strong>Machine Mode (<code>ui/machine.py</code>):</strong> Hidden <code>--machine-fd &lt;int&gt;</code> on <code>sourcehunt</code>, <code>operate</code>, <code>tool catalog</code>, and <code>tool call</code> emits v1 newline-delimited JSON envelopes over an inherited file descriptor while keeping human stdout/stderr clean.</li>
                <li><strong>Capability Probing (<code>capabilities.py</code>):</strong> Import-time detection of 6 optional subsystems (<code>guardrails</code>, <code>memory</code>, <code>telemetry</code>, <code>events</code>, <code>audit</code>, <code>knowledge</code>).</li>
              </ul>
            </div>
          </details>

          <details class="module-row" open>
            <summary>
              <span class="row-tag">Core</span>
              <span class="row-title">Config Precedence, 23-Event Bus &amp; 21 Built-in Playbooks</span>
              <span class="row-where">core/config.py · core/events.py · core/skills/loader.py</span>
            </summary>
            <div class="details-body">
              <ul>
                <li><strong>Configuration Merge Order:</strong> Built-in <code>DEFAULT_CONFIG</code> &rarr; <code>$CLEARWING_HOME/config.yaml</code> &rarr; <code>~/.clearwing/config.yaml</code> (preserving personal credentials when <code>CLEARWING_HOME</code> overrides session storage) &rarr; explicit file path.</li>
                <li><strong>Thread-Safe EventBus:</strong> 23 <code>EventType</code> values with 9 frozen typed payloads (<code>event_payloads.py</code>) and subscriber exception isolation.</li>
                <li><strong>Markdown Playbooks:</strong> <code>SkillLoader</code> loads 14 files under <code>vulnerabilities/</code> (SQLi, XSS, SSRF, XXE, IDOR, API testing, command injection, auth bypass, file upload, CVE research, Linux/Windows privesc, plus the IronRainDemo and TacticalEdge mission plans) and 7 crypto guides (SRP, KDF, key hierarchy, AEAD misuse, padding oracle, timing, TLS) plus <code>~/.clearwing/skills/custom</code>.</li>
              </ul>
            </div>
          </details>

          <details class="module-row">
            <summary>
              <span class="row-tag">Terminal</span>
              <span class="row-title">Rich 4 Hz Live Activity Panel &amp; Textual TUI</span>
              <span class="row-where">ui/llm_activity.py · ui/tui/app.py</span>
            </summary>
            <div class="details-body">
              <ul>
                <li><strong>Rich Live Panel (<code>ui/llm_activity.py</code>):</strong> Pins a 4 Hz bottom dashboard showing active model calls, input/output/cached tokens, running USD cost, budget bar, stage progress, and recent shell/file operations.</li>
                <li><strong>Textual TUI (<code>ui/tui/app.py</code>):</strong> Full terminal workspace with <code>ActivityFeed</code>, <code>ProgressPanel</code>, live <code>StatusBar</code> (running token &amp; USD totals fixed in <code>5837bbc</code>), <code>InputBar</code>; flag capture comes from the runtime&rsquo;s <code>detect_flags</code> (the 5-regex <code>StreamingParser</code> is unused).</li>
              </ul>
            </div>
          </details>

          <details class="module-row">
            <summary>
              <span class="row-tag">Web &amp; MCP</span>
              <span class="row-title">API-Key FastAPI Web Console, Proof Explorer &amp; Stdio MCP</span>
              <span class="row-where">ui/web/app.py · ui/proof_explorer.py · mcp/server.py</span>
            </summary>
            <div class="details-body">
              <ul>
                <li><strong>FastAPI Web UI (<code>ui/web/app.py</code>):</strong> Serves a dark SPA plus REST and <code>WS /ws/agent</code>. Session, operate, disclosure, ASM and proof routes require <code>CLEARWING_WEB_API_KEY</code> (<code>X-API-Key</code> header); health and metrics routes are public, and browsers authenticate on the first WebSocket frame (<code>c3f7e51</code>).</li>
                <li><strong>Visual Proof Explorer (<code>12af781</code>):</strong> Inspect obligation DAGs, context packets, solver judgments, and candidate diffs via <code>clearwing visualize --proof &lt;dir&gt;</code> or the Web UI Proof Explorer tab (<code>/api/proof/sessions</code>) under a hash-pinned CSP.</li>
                <li><strong>MCP Server &amp; Client (<code>mcp/</code>):</strong> Exposes up to 131 tools over JSON-RPC 2.0 stdio (denying <code>create_custom_tool</code>, <code>connect_mcp_server</code>, and <code>kali_cleanup</code>); the <code>connect_mcp_server</code> tool (<code>agent/tools/ops/mcp_tools.py</code>) confines outbound servers to <code>~/.clearwing/mcp_servers</code>.</li>
              </ul>
            </div>
          </details>
        </div>
      </div>
    </section>

    <!-- PANEL 3: AGENT & LLM -->
    <section id="panel-agent" role="tabpanel" aria-labelledby="tab-agent">
      <div class="panel-inner">
        <div class="section-head">
          <h2>Native ReAct Agent, Operator &amp; Adaptive LLM Layer</h2>
          <button type="button" class="ghost-btn js-only" data-toggle-details="agent-accordions" aria-expanded="true">
            <span class="toggle-label">Collapse all</span>
          </button>
        </div>
        <p class="section-lead">
          Clearwing replaced LangGraph with a custom async ReAct runtime (<code>NativeAgentGraph</code>) built
          directly over Rust <code>genai-pyo3</code>, combining prompt-cache stability, per-call cost tracking,
          isolated single-call human approvals, and opt-in adaptive frontier escalation.
        </p>

        <figure class="diagram-frame">
          <div class="diagram-scroll">{SVG_AGENT_LOOP}</div>
          <figcaption class="diagram-caption">
            <strong>Single-Turn Lifecycle.</strong> Static system prompts preserve provider prefix caches while
            dynamic scan state rides at the message tail. <code>kali_execute</code> passes <code>OutputGuardrail</code>,
            the 35 gated tools pause on <code>interrupt()</code>, and scan-tool output gets an <code>InputGuardrail</code> warning scan.
          </figcaption>
        </figure>

        <div id="agent-accordions" class="accordion-stack">
          <details class="module-row" open>
            <summary>
              <span class="row-tag">Runtime</span>
              <span class="row-title">Prompt-Cache Stability, Single-Pass Compaction &amp; Isolated Interrupts</span>
              <span class="row-where">agent/runtime.py · agent/tooling.py · data/memory/summarizer.py</span>
            </summary>
            <div class="details-body">
              <ul>
                <li><strong>Cache-Warm Prefixing (<code>3afe3f4</code>):</strong> <code>build_system_prompt()</code> stays constant per target while <code>build_dynamic_context()</code> appends changing scan state only when modified with <code>cache_prefix=True</code>.</li>
                <li><strong>Persistent Compaction:</strong> Near context limits, <code>ContextSummarizer</code> summarizes older turns once via the <code>context_summary</code> utility role and persists the compacted message list back to state without breaking <code>tool_call_id</code> pairs.</li>
                <li><strong>Single-Call Interrupt Isolation (<code>d82df65</code>):</strong> Pausing on an approval-gated tool stores remaining calls in <code>_pending</code>; resuming via <code>Command(resume=bool)</code> answers <em>only</em> index <code>0</code> so approving a scan never silently approves a queued exploit behind it.</li>
              </ul>
            </div>
          </details>

          <details class="module-row" open>
            <summary>
              <span class="row-tag">Operator</span>
              <span class="row-title">Autonomous OperatorAgent &amp; Specialist Agents</span>
              <span class="row-where">agent/operator.py · agent/specialists/</span>
            </summary>
            <div class="details-body">
              <ul>
                <li><strong>OperatorAgent (<code>agent/operator.py</code>):</strong> Wraps the inner ReAct graph with a supervisor model, enforces a real-recon scan gate before honoring <code>GOALS_COMPLETE</code>, escalates via <code>ESCALATE:</code>, and auto-approves only verified single-binary read-only scan interrupts inspected via structured <code>tool_name</code> and <code>tool_args</code>.</li>
                <li><strong>Specialists &amp; Dynamic Tools:</strong> Includes <code>ReconAgent</code>, <code>ExploitAgent</code>, <code>ReporterAgent</code>, <code>PlannerAgent</code>, and <code>BlueAgent</code>, plus container-isolated runtime custom tools gated behind <code>CLEARWING_ENABLE_DYNAMIC_TOOLS=1</code> and <code>interrupt()</code>.</li>
              </ul>
            </div>
          </details>

          <details class="module-row" open>
            <summary>
              <span class="row-tag">LLM &amp; Router</span>
              <span class="row-title">Rust genai-pyo3, SpendLedger &amp; AdaptiveRoutingPolicy</span>
              <span class="row-where">llm/native.py · llm/budget.py · providers/router.py</span>
            </summary>
            <div class="details-body">
              <ul>
                <li><strong>AsyncLLMClient (<code>llm/native.py</code>):</strong> Semaphore concurrency, selective retries (rate limits and provably unbilled transport failures only, never mid-stream drops), HTTP/1.1 + SSE gateway fallback, and reasoning-effort mapping.</li>
                <li><strong>Hard USD Caps (<code>llm/budget.py</code>):</strong> <code>SpendLedger</code> (built only by SourceHunt&rsquo;s runner) reserves worst-case prompt + output USD cost in append-only <code>spend-ledger.jsonl</code> before dispatch, clamping <code>max_output_tokens</code> or raising <code>BudgetExceeded</code>.</li>
                <li><strong>15 Providers, 6 Roles &amp; Adaptive Router (<code>3b1c309</code>):</strong> 5-tier config cascade (machine routing &gt; CLI &gt; env &gt; <code>config.yaml</code> &gt; Anthropic default), PKCE browser OAuth for Anthropic and OpenAI Codex, 6 vendor-neutral roles across 26 tasks, and <code>AdaptiveRoutingPolicy</code> + <code>CircuitBreaker</code> granting single-turn <code>frontier</code> escalation on repeated tool loops, error streaks, or cut-off replies.</li>
              </ul>
            </div>
          </details>
        </div>
      </div>
    </section>

    <!-- PANEL 4: TOOLS -->
    <section id="panel-tools" role="tabpanel" aria-labelledby="tab-tools">
      <div class="panel-inner">
        <div class="section-head">
          <h2>The {snapshot.tools}-Tool Arsenal &amp; Domain Backends</h2>
        </div>
        <p class="section-lead">
          The source declares <strong>{builtin} built-in tools</strong>
          across {len(snapshot.categories) - 1} categories. The separate directory, <code>hunt/</code>,
          declares <strong>{snapshot.hunt} sandboxed tools</strong> exclusively for SourceHunt workers.
          Counts include repeated declarations. Approval counts and descriptions reflect the manual review at
          <code>1197e63</code>.
        </p>

        <div tabindex="0" role="region" aria-labelledby="tools-caption" class="table-wrapper">
          <table class="data-table stackable">
            <caption id="tools-caption">All Clearwing tool categories and module counts</caption>
            <thead>
              <tr>
                <th>Category</th>
                <th class="num">Modules</th>
                <th class="num">Tools</th>
                <th class="num">Gated</th>
                <th>Primary modules &amp; capabilities</th>
              </tr>
            </thead>
            <tbody>
              {tool_rows}
            </tbody>
          </table>
        </div>

        <div class="split-band">
          <aside class="rail-note">
            <div class="rail-note-title">TOOL-FIRST PRINCIPLE</div>
            <p><code>CLAUDE.md</code> mandates using registered Clearwing tools or <code>kali_execute</code> before ad-hoc host scripts so audit logs, approval interrupts, and <code>KnowledgeGraph</code> hooks remain intact.</p>
            <ul class="rail-files">
              <li><code>scanning/port_scanner.py</code></li>
              <li><code>exploitation/exploiters/</code></li>
              <li><code>asm/discovery.py</code></li>
              <li><code>analysis/source_analyzer.py</code></li>
              <li><code>crypto/srp.py</code></li>
            </ul>
          </aside>
          <div class="prose">
            <p><strong>Scanning (<code>clearwing/scanning/</code>):</strong> Pairs Rust <code>libpnet-pyo3</code> raw SYN scanning and TTL/window OS fingerprinting with an async TCP connect scan type, 9 protocol banner probes, local + live NVD REST v2.0 lookup, and 6 ICS/OT TCP ports (Modbus TCP, ISO-TSAP for Siemens S7 and IEC 61850 MMS, DNP3, EtherNet/IP CIP, BACnet/IP, Niagara Fox).</p>
            <p><strong>Exploitation (<code>clearwing/exploitation/</code>):</strong> Integrates Metasploit JSON-RPC 2.0, async SSH/SMB/HTTP/FTP/Telnet credential crackers, 90 built-in fuzzing payloads, HMAC-SHA256 payload watermarking, and <code>AuthorizationGate</code>-protected obfuscation and C2 beacons.</p>
            <p><strong>Attack Surface Management (<code>clearwing/asm/</code>):</strong> Passive-first external discovery (crt.sh CT logs, Wayback CDX, GitHub code search, DNS enumeration, HTTP probing, Playwright screenshots), SQLite delta tracking (<code>~/.clearwing/asm/assets.db</code>), CISA KEV + FIRST EPSS prioritization, and webhook/Slack alerts.</p>
            <p><strong>Static Analysis &amp; Crypto (<code>analysis/</code>, <code>crypto/</code>):</strong> 8-language static regex + Python AST taint scanning reused by SourceHunt preprocessors, alongside pure-Python RFC 2945/5054 SRP-6a, 1Password 2SKD key derivation, and Welch&rsquo;s t-test timing side-channel statistics.</p>
          </div>
        </div>
      </div>
    </section>

    <!-- PANEL 5: SOURCEHUNT, PROOF & REMEDIATION -->
    <section id="panel-hunt" role="tabpanel" aria-labelledby="tab-hunt">
      <div class="panel-inner">
        <div class="section-head">
          <h2>Dual-Engine SourceHunt, Proof Certificates &amp; Remediation</h2>
          <button type="button" class="ghost-btn js-only" data-toggle-details="hunt-accordions" aria-expanded="true">
            <span class="toggle-label">Collapse all</span>
          </button>
        </div>
        <p class="section-lead">
          Accounting for {snapshot.share("sourcehunt")}% of the codebase ({sourcehunt.lines:,} lines across {sourcehunt.files} modules), <code>clearwing/sourcehunt/</code>
          runs two distinct offline discovery engines inside network-disabled sanitizer sandboxes, feeding a
          host-gated remediation workflow and Yen&rsquo;s shortest-path attack-graph reasoner.
        </p>

        <figure class="diagram-frame">
          <div class="diagram-scroll">{SVG_PROOF}</div>
          <figcaption class="diagram-caption">
            <strong>Proof-Carrying Engine (<code>--flow proof</code>).</strong> Externalizes state into append-only
            <code>StrictModel</code> JSONL artifacts with AST guard refutation (<code>3363070</code>), category-safe
            <code>EvidencePolicy</code> (<code>317fd7d</code>), and byte-for-byte certificate reuse (<code>771ba5b</code>).
          </figcaption>
        </figure>

        <figure class="diagram-frame">
          <div class="diagram-scroll">{SVG_LEGACY}</div>
          <figcaption class="diagram-caption">
            <strong>Legacy 6-Stage Pipeline (<code>--flow legacy</code>, CLI default).</strong> The six are the stage
            names <code>runner.py</code> emits (preprocess, rank, hunt, verify, exploit, report); the sandbox build
            between preprocess and rank emits none. Zero-LLM tree-sitter/taint
            preprocessing, 3-axis ranking, 70/25/5 Tier A/B/C hunting, adversarial 4-axis verification with host-observed
            crash clamping, stability replay, exploitation, and SHA-3-224 CVD disclosure.
          </figcaption>
        </figure>

        <div id="hunt-accordions" class="accordion-stack">
          <details class="module-row" open>
            <summary>
              <span class="row-tag">Proof</span>
              <span class="row-title">AST Guard Refutation (3363070), Soundness &amp; Certificate Reuse (771ba5b)</span>
              <span class="row-where">proof/guard_structure.py · stores.py · c_types.py · reuse.py</span>
            </summary>
            <div class="details-body">
              <ul>
                <li><strong>Fail-Closed Extraction:</strong> C/C++ requires sandboxed Clang + <code>compile_commands.json</code> (blocking <code>-fplugin</code>, <code>@</code> response files, and wrappers) with a 20-key <code>CompletenessManifest</code> and 9 versioned proof plans in <code>ProofPlanRegistry</code> (<code>plans.py</code>).</li>
                <li><strong>Syntax-Tree Guard Refutation (<code>3363070</code>):</strong> <code>guard_structure.py</code> (933L), <code>stores.py</code> (639L), and <code>c_types.py</code> (426L) verify from tree-sitter ASTs and C/C++ declared widths that a cited early-exit guard actually dominates every suspected operation without intervening mutation or signed-to-unsigned wraparound (such as <code>-1</code> passing <code>n &gt;= 0xFFFF</code>).</li>
                <li><strong>Soundness &amp; Reuse:</strong> <code>CertificateCompiler</code> never accepts model prose for runtime predicates; <code>proof/reuse.py</code> carries sealed <code>FINDING</code> (and opt-in <code>--reuse-rejections</code>) certificates across reruns when tree bytes, parsers, models, and sandbox digests match byte for byte.</li>
              </ul>
            </div>
          </details>

          <details class="module-row" open>
            <summary>
              <span class="row-tag">Legacy</span>
              <span class="row-title">Tiered Hunters, Host Crash Clamping &amp; Five Specialized Modes</span>
              <span class="row-where">runner.py · hunter.py · validator.py · nday.py · reveng.py</span>
            </summary>
            <div class="details-body">
              <ul>
                <li><strong>3-Axis Rank &amp; 70/25/5 Tiers:</strong> Ranks files by <code>0.5*surface + 0.2*influence + 0.3*reachability</code>, seeds ASan libFuzzer crashes under <code>--depth deep</code>, and promotes productive hunters across <code>fast</code> &rarr; <code>standard</code> &rarr; <code>deep</code> bands.</li>
                <li><strong>Host-Observed Clamping:</strong> <code>dynamic_verification.py</code> clamps verifier evidence to <code>static_corroboration</code> unless the host observes a real sanitizer/SEGV crash; <code>AutoPatcher</code> rejects patches that swap one crash signature for another (<code>aca6e51</code>).</li>
                <li><strong>5 Sibling Modes:</strong> <code>--nday</code> (vulnerable <code>&lt;sha&gt;~1</code> vs patched <code>&lt;sha&gt;</code> differential builder), <code>--retro-hunt</code> (patch-to-Semgrep sibling scanner), <code>--reveng</code> (hardened headless Ghidra + LLM C reconstruction + GDB ELF verification), <code>campaign</code> (multi-repo YAML orchestrator), and <code>--watch</code> / <code>--flow recursive</code>.</li>
              </ul>
            </div>
          </details>

          <details class="module-row" open>
            <summary>
              <span class="row-tag">Fixes &amp; Graph</span>
              <span class="row-title">10-Rung Evidence Ladder, Kill-Switched Remediation &amp; GraphReasoner</span>
              <span class="row-where">findings/types.py · remediation/ · data/knowledge/reasoner.py</span>
            </summary>
            <div class="details-body">
              <ul>
                <li><strong>10-Rung Evidence Ladder:</strong> <code>0 suspicion</code> &rarr; <code>1 static_corroboration</code> &rarr; <code>2 parameter_anomaly</code> &rarr; <code>3 timing_confirmed</code> &rarr; <code>4 crash_reproduced</code> (exploiter/stability gate) &rarr; <code>5 root_cause_explained</code> (autopatcher/CVD gate) &rarr; <code>6 assumption_broken</code> &rarr; <code>7 exploit_demonstrated</code> &rarr; <code>8 key_material_recovered</code> &rarr; <code>9 patch_validated</code>.</li>
                <li><strong>Policy-Gated Remediation:</strong> Host-owned <code>RemediationPolicy</code> enforces forbidden paths, hunk line caps, and kill switches (<code>CLEARWING_REMEDIATION_DISABLED</code> / <code>.clearwing-remediation-off</code>); <code>apply</code> mode snapshots AES-256-GCM backups, runs <code>git apply</code>, replays PoCs in a no-network sandbox, and requires a <code>0.80</code> weighted score from a 3-persona review panel.</li>
                <li><strong>Attack-Path GraphReasoner (<code>84f4f87</code>):</strong> Computes ranked attack paths and blast radius over the 19-entity NetworkX <code>KnowledgeGraph</code> using Yen&rsquo;s shortest-path algorithm weighted by CISA KEV, CVSS, and EPSS.</li>
              </ul>
            </div>
          </details>

          <details class="module-row">
            <summary>
              <span class="row-tag">Isolation</span>
              <span class="row-title">Default-Deny Seccomp, Fail-Closed gVisor, RPC/K8s Sandboxes &amp; Evals</span>
              <span class="row-where">sandbox/ · safety/guardrails/ · bench/ · eval/</span>
            </summary>
            <div class="details-body">
              <ul>
                <li><strong>Three Sandbox Backends:</strong> Docker default (<code>network_mode="none"</code>, <code>cap_drop=["ALL"]</code>, default-deny seccomp <code>aa6d24a</code>, fail-closed gVisor (<code>runsc</code>) <code>669bb26</code>, verified air-gapped bundles <code>3246cea</code>), Unix/FD JSON-RPC 2.0 (<code>rpc_backend.py</code>), and short-lived Kubernetes pods (<code>kubernetes.py</code>).</li>
                <li><strong>Guardrails &amp; Benchmarks:</strong> <code>InputGuardrail</code> decodes recursive base64/homographs across 60 injection patterns; <code>OutputGuardrail</code> matches 40 command patterns (<code>shlex</code> for recursive <code>rm</code> of root) and hard-blocks critical/high risks. <code>eval/</code> drives paired legacy/proof campaigns and <code>clearwing eval sourcehunt-cutover</code> (<code>6fce853</code>).</li>
              </ul>
            </div>
          </details>
        </div>
      </div>
    </section>

    <!-- PANEL 6: PACKAGE ATLAS -->
    <section id="panel-atlas" role="tabpanel" aria-labelledby="tab-atlas">
      <div class="panel-inner">
        <div class="section-head">
          <h2>Complete {packages}-Package Atlas</h2>
        </div>
        <p class="section-lead">
          Every package under <code>clearwing/</code> measured at commit <code>{commit_link(snapshot.commit, snapshot.commit[:7])}</code> (including root modules, totaling <strong>{snapshot.source.files:,} files</strong> and
          <strong>{snapshot.source.lines:,} lines</strong>). Click column headers to sort by package name, file count, or lines.
        </p>

        <div tabindex="0" role="region" aria-labelledby="atlas-caption" class="table-wrapper">
          <table class="data-table stackable">
            <caption id="atlas-caption">All {packages} packages under clearwing/ ranked by physical line count</caption>
            <thead>
              <tr>
                <th><button type="button" class="sort-btn js-only" data-sort-atlas="pkg">Package <span aria-hidden="true">↕</span></button><span class="no-js-only">Package</span></th>
                <th class="num"><button type="button" class="sort-btn js-only" data-sort-atlas="files">Files <span aria-hidden="true">↕</span></button><span class="no-js-only">Files</span></th>
                <th class="num" aria-sort="descending"><button type="button" class="sort-btn js-only" data-sort-atlas="loc">Lines <span aria-hidden="true">↓</span></button><span class="no-js-only">Lines</span></th>
                <th>Scale</th>
                <th>Start here</th>
                <th>Responsibility</th>
              </tr>
            </thead>
            <tbody id="atlas-tbody">
              {pkg_rows}
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- PANEL 7: CLI COMMANDS & DAY-ONE RUNBOOK -->
    <section id="panel-cli" role="tabpanel" aria-labelledby="tab-cli">
      <div class="panel-inner">
        <div class="section-head">
          <h2>All {commands} CLI Subcommands &amp; Day-One Runbook</h2>
        </div>
        <p class="section-lead">
          Filter subcommands by operational workflow, grab the five-minute verification commands, and review the
          known sharp edges in the tree before opening a branch.
        </p>

        <div class="filter-strip js-only" role="group" aria-label="Filter CLI commands by workflow">
          <button type="button" class="ghost-btn" data-cli-filter="all" aria-pressed="true">All {commands}</button>
          {cli_filters}
        </div>

        <div tabindex="0" role="region" aria-labelledby="cli-caption" class="table-wrapper">
          <table class="data-table stackable">
            <caption id="cli-caption">All {commands} Clearwing CLI subcommands grouped by operational workflow</caption>
            <thead>
              <tr>
                <th>Command</th>
                <th>Workflow</th>
                <th>Aliases &amp; Key Flags</th>
                <th>What it does</th>
              </tr>
            </thead>
            <tbody>
              {cli_rows}
            </tbody>
          </table>
        </div>

        <h3>Five-minute local setup &amp; verification</h3>
        <div class="code-panel">
          <div class="code-bar">
            <span>shell · uv + quality gates + Proof Explorer</span>
            <button type="button" class="ghost-btn js-only" data-copy-target="quickstart-pre">
              <span class="copy-label">Copy commands</span>
            </button>
          </div>
<pre id="quickstart-pre"><code><span class="c-muted"># 1. Install locked environment (on Windows native without libpnet wheel, add --no-install-package libpnet-pyo3)</span>
<span class="c-cmd">uv</span> sync --all-extras

<span class="c-muted"># 2. Configure an LLM provider and verify environment health</span>
<span class="c-cmd">clearwing</span> setup
<span class="c-cmd">clearwing</span> doctor --skip-llm-invoke

<span class="c-muted"># 3. Run lint, the Makefile mypy scope (CI's mypy step omits clearwing/remediation), and pytest</span>
<span class="c-cmd">ruff</span> check clearwing/
<span class="c-cmd">mypy</span> --follow-imports=silent clearwing/findings clearwing/sourcehunt \\
  clearwing/remediation clearwing/capabilities.py clearwing/agent/tools clearwing/core
<span class="c-cmd">python</span> -m pytest tests/ -q

<span class="c-muted"># 4. Open the bundled fixture session in the visual Proof Explorer</span>
<span class="c-cmd">clearwing</span> visualize --proof tests/fixtures/proof_explorer/session --no-open</code></pre>
        </div>

        <h3>Day-One sharp edges &amp; repo conventions</h3>
        <div tabindex="0" role="region" aria-labelledby="edges-caption" class="table-wrapper">
          <table class="data-table stackable">
            <caption id="edges-caption">Known documentation drift, stubs, and repository rules</caption>
            <thead>
              <tr>
                <th>Area</th>
                <th>Status</th>
                <th>What to know upfront</th>
              </tr>
            </thead>
            <tbody>
              <tr data-filter-row>
                <th>Legacy docs drift</th>
                <td data-label="Status"><span class="badge badge-warn">Drift</span></td>
                <td class="desc-cell" data-label="Details">The code registers {builtin} built-in + {snapshot.hunt} hunt tools ({snapshot.tools}); check any other tool count you read against <code>get_all_tools()</code>. <code>mkdocs.yml</code> still says &ldquo;built on LangGraph&rdquo;, and <code>docs/index.md</code> links to <code>1password_ctf.md</code>, which lives at the repository root under <code>projects/1password/</code>.</td>
              </tr>
              <tr data-filter-row>
                <th>Specialist callers</th>
                <td data-label="Status"><span class="badge badge-warn">Mismatch</span></td>
                <td class="desc-cell" data-label="Details"><code>planner_agent.py</code> and <code>blue_agent.py</code> still call <code>self.llm.invoke(...)</code>, whereas <code>_create_llm()</code> returns <code>AsyncLLMClient</code> (<code>chat</code> / <code>achat</code> / <code>aask_text</code>).</td>
              </tr>
              <tr data-filter-row>
                <th>Packaging extras</th>
                <td data-label="Status"><span class="badge badge-warn">Unused dep</span></td>
                <td class="desc-cell" data-label="Details"><code>pyproject.toml</code> lists <code>reportlab&gt;=4.0.0</code> with no PDF writer inside <code>clearwing/reporting/</code>, and omits <code>core/skills/crypto/*.md</code> from wheel <code>package-data</code>. On Windows, run Docker sandboxes and <code>libpnet-pyo3</code> tests inside WSL Ubuntu.</td>
              </tr>
              <tr data-filter-row>
                <th>Stubbed paths</th>
                <td data-label="Status"><span class="badge">Stubs</span></td>
                <td class="desc-cell" data-label="Details"><code>PrivilegeEscalator._execute_command</code> raises <code>NotImplementedError</code> and two SMB/RDP CVEs (CVE-2017-0144, CVE-2019-0708) in <code>rce_exploits.py</code> report &ldquo;not implemented&rdquo;; Shodan/Censys appear only in <code>discovery_tools.py</code>&rsquo;s docstring and <code>core/config.py</code> keys, with no code; <code>OTScanner</code> is omitted from <code>scanning/__init__.py</code>.</td>
              </tr>
              <tr data-filter-row>
                <th>PR &amp; authorship rules</th>
                <td data-label="Status"><span class="badge badge-ok">Enforced</span></td>
                <td class="desc-cell" data-label="Details"><code>AGENTS.md</code> and <code>CLAUDE.md</code> strictly forbid AI attribution anywhere in commits, PRs, code, or docs, and require conflict/architecture checks plus tests before declaring a branch ready.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>
  </main>

  <footer class="shell colophon">
    <span>Repository counts at commit {commit_link(snapshot.commit, snapshot.commit[:7])} · {snapshot.date}</span>
    <span>Companion docs: clearwing-onboarding-guide.pdf · clearwing-codebase-guide.md</span>
  </footer>

<script>
{JS}
</script>
</body>
</html>
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ref", default="origin/main", help="Local Git revision to measure")
    parser.add_argument("--output", type=pathlib.Path, default=OUT_HTML)
    args = parser.parse_args()
    snapshot = measure(REPO_ROOT, args.ref)
    html = build_html(snapshot)
    args.output.write_text(html, encoding="utf-8", newline="\n")
    print(f"Wrote {args.output} at {snapshot.commit}")


if __name__ == "__main__":
    main()
