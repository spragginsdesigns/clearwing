"""Build docs/research/clearwing-onboarding-guide.pdf.

The guide is written here as HTML strings and inline SVG, then printed to
PDF with headless Chrome. Run from anywhere:

    python scripts/docs/build_onboarding_pdf.py

Set CHROME_BIN when Chrome or Chromium is not in a standard location.
Every number and claim in the text is typed by hand: after changing it,
check it against the code at the commit named in the page footer.
"""

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
FONTS_CSS = HERE / "fonts.css"
PDF_OUT = REPO_ROOT / "docs" / "research" / "clearwing-onboarding-guide.pdf"

CHROME_CANDIDATES = (
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "google-chrome",
    "chromium",
    "chromium-browser",
)


def find_chrome() -> str:
    """Return the Chrome binary to print with, or exit with a clear message."""
    override = os.environ.get("CHROME_BIN")
    if override:
        return override
    for candidate in CHROME_CANDIDATES:
        if pathlib.Path(candidate).is_file():
            return candidate
        found = shutil.which(candidate)
        if found:
            return found
    sys.exit("Chrome not found. Set CHROME_BIN to a Chrome or Chromium binary.")


def build_font_css() -> str:
    """Return the six embedded @font-face blocks shared by both guides."""
    return FONTS_CSS.read_text(encoding="utf-8").rstrip("\n")


CSS = """
:root {
  --bg: #09080F;
  --surface: #110F1B;
  --surface-2: #181427;
  --border: #2B2443;
  --border-strong: #3E3363;
  --accent: #A855F7;
  --accent-bright: #C084FC;
  --accent-soft: #E9D5FF;
  --accent-wash: rgba(168, 85, 247, 0.11);
  --ink: #F3F0FA;
  --ink-secondary: #C6BCDF;
  --ink-muted: #9A8EB8;
  --positive: #4ADE80;
  --warning: #FBBF24;
  --danger: #FB7185;
}

@page {
  size: letter;
  margin: 0;
}

* {
  box-sizing: border-box;
  margin: 0;
  padding: 0;
}

html, body {
  background: var(--bg);
  color: var(--ink);
  font-family: "Inter", sans-serif;
  font-size: 8.55pt;
  line-height: 1.48;
  letter-spacing: 0.005em;
  -webkit-print-color-adjust: exact;
  print-color-adjust: exact;
}

.page {
  position: relative;
  width: 8.5in;
  height: 11in;
  background: var(--bg);
  padding: 0.48in 0.62in 0.50in 0.62in;
  display: flex;
  flex-direction: column;
  break-after: page;
  page-break-after: always;
  overflow: hidden;
}

.page:last-child {
  break-after: auto;
  page-break-after: auto;
}

/* Running header and footer */
.running-head {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  padding-bottom: 6.5pt;
  margin-bottom: 13pt;
  border-bottom: 0.75pt solid var(--border);
  font-family: "JetBrains Mono", monospace;
  font-size: 7pt;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--ink-muted);
  flex-shrink: 0;
}

.running-head .book-mark {
  color: var(--accent-bright);
  font-weight: 500;
}

.page-body {
  flex: 1 1 auto;
  display: flex;
  flex-direction: column;
  min-height: 0;
  padding-bottom: 8pt;
}

.running-foot {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  padding-top: 6.5pt;
  margin-top: auto;
  border-top: 0.75pt solid var(--border);
  font-family: "JetBrains Mono", monospace;
  font-size: 7pt;
  color: var(--ink-muted);
  font-variant-numeric: tabular-nums;
  flex-shrink: 0;
}

.running-foot .page-num {
  color: var(--accent-soft);
  font-weight: 500;
}

/* Editorial asymmetric grid: margin rail + calm reading column */
.editorial {
  display: grid;
  grid-template-columns: 1.54in 1fr;
  column-gap: 0.28in;
  align-items: start;
}

.editorial + .editorial {
  margin-top: 10pt;
}

.rail {
  padding-top: 1.5pt;
  font-size: 7.35pt;
  line-height: 1.4;
  color: var(--ink-muted);
}

.rail-title {
  font-family: "JetBrains Mono", monospace;
  font-size: 6.75pt;
  font-weight: 600;
  letter-spacing: 0.045em;
  color: var(--accent-bright);
  margin-bottom: 3.5pt;
  text-transform: uppercase;
}

.rail code {
  font-size: 6.85pt;
  background: transparent;
  border: none;
  padding: 0;
  color: var(--accent-soft);
  white-space: nowrap;
}

.rail ul {
  list-style: none;
  margin: 0;
  padding: 0;
}

.rail li {
  margin-bottom: 2.8pt;
}

.col {
  min-width: 0;
}

/* Full-width band for diagrams and wide tables */
.band {
  margin-top: 9pt;
  margin-bottom: 9pt;
}

.band-tight {
  margin-top: 6pt;
  margin-bottom: 9pt;
}

/* Typography */
h1.chapter-title {
  font-family: "Newsreader", serif;
  font-weight: 500;
  font-size: 19.5pt;
  line-height: 1.14;
  letter-spacing: -0.022em;
  color: var(--ink);
  margin-bottom: 5.5pt;
  text-wrap: balance;
}

.chapter-lead {
  font-size: 9.2pt;
  line-height: 1.46;
  color: var(--ink-secondary);
  margin-bottom: 10pt;
  max-width: 68ch;
  text-wrap: pretty;
}

h2 {
  font-family: "Newsreader", serif;
  font-weight: 500;
  font-size: 12.1pt;
  line-height: 1.22;
  letter-spacing: -0.015em;
  color: var(--ink);
  margin-top: 9pt;
  margin-bottom: 4pt;
  text-wrap: balance;
}

.col > h2:first-child {
  margin-top: 0;
}

h3 {
  font-family: "Inter", sans-serif;
  font-weight: 600;
  font-size: 8.6pt;
  line-height: 1.28;
  color: var(--accent-soft);
  margin-top: 6pt;
  margin-bottom: 2.5pt;
}

p {
  margin-bottom: 5.5pt;
  color: var(--ink);
  text-wrap: pretty;
}

p:last-child {
  margin-bottom: 0;
}

strong {
  color: #FFFFFF;
  font-weight: 600;
}

code {
  font-family: "JetBrains Mono", monospace;
  font-size: 7.4pt;
  color: var(--accent-soft);
  background: var(--surface-2);
  border: 0.5pt solid var(--border);
  border-radius: 2.5pt;
  padding: 0.3pt 2.6pt;
}

pre {
  font-family: "JetBrains Mono", monospace;
  font-size: 7.15pt;
  line-height: 1.42;
  color: var(--ink);
  background: var(--surface);
  border: 0.75pt solid var(--border);
  border-radius: 5.5pt;
  padding: 7.5pt 9.5pt;
  margin-top: 4pt;
  margin-bottom: 4pt;
  white-space: pre;
  overflow: hidden;
}

pre code {
  background: none;
  border: none;
  padding: 0;
  font-size: inherit;
  color: inherit;
}

.cmd-comment {
  color: var(--ink-muted);
}

.cmd-accent {
  color: var(--accent-bright);
}

ul.prose-list, ol.prose-list {
  margin-left: 13pt;
  margin-bottom: 5.5pt;
}

ul.prose-list li, ol.prose-list li {
  margin-bottom: 3pt;
  padding-left: 2pt;
}

ul.prose-list li::marker, ol.prose-list li::marker {
  color: var(--accent-bright);
}

/* Subtle bordered callout (full border, no side bar) */
.note-box {
  background: var(--surface);
  border: 0.75pt solid var(--border);
  border-radius: 5.5pt;
  padding: 7pt 9.5pt;
  margin-top: 6pt;
  margin-bottom: 0;
}

.note-box-label {
  font-family: "JetBrains Mono", monospace;
  font-size: 6.8pt;
  font-weight: 600;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  color: var(--accent-bright);
  margin-bottom: 3pt;
}

.note-box p {
  font-size: 7.95pt;
  line-height: 1.42;
  color: var(--ink-secondary);
}

/* Tables */
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 7.65pt;
  line-height: 1.35;
  background: var(--surface);
  border: 0.75pt solid var(--border);
  border-radius: 5.5pt;
  overflow: hidden;
}

thead th {
  text-align: left;
  font-family: "JetBrains Mono", monospace;
  font-size: 6.65pt;
  font-weight: 600;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  color: var(--accent-soft);
  background: var(--surface-2);
  padding: 4.5pt 6.5pt;
  border-bottom: 0.75pt solid var(--border-strong);
}

tbody td {
  padding: 4pt 6.5pt;
  border-bottom: 0.5pt solid var(--border);
  color: var(--ink);
  vertical-align: top;
}

tbody tr:last-child td {
  border-bottom: none;
}

td.num, th.num {
  text-align: right;
  font-family: "JetBrains Mono", monospace;
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}

td.mono {
  font-family: "JetBrains Mono", monospace;
  font-size: 7.15pt;
  color: var(--accent-soft);
  white-space: nowrap;
}

td.muted {
  color: var(--ink-secondary);
}

table.compact {
  font-size: 7.35pt;
  line-height: 1.28;
}

table.compact thead th {
  padding: 3.8pt 5.8pt;
}

table.compact tbody td {
  padding: 2.9pt 5.8pt;
}

table.atlas {
  font-size: 6.95pt;
  line-height: 1.24;
}

table.atlas thead th {
  padding: 3.8pt 5.2pt;
  font-size: 6.4pt;
}

table.atlas tbody td {
  padding: 2.95pt 5.2pt;
}

table.atlas td.mono {
  font-size: 6.75pt;
}

table.cli-table {
  font-size: 6.95pt;
  line-height: 1.24;
}

table.cli-table thead th {
  padding: 3.3pt 5.5pt;
  font-size: 6.35pt;
}

table.cli-table tbody td {
  padding: 2.65pt 5.5pt;
}

table.cli-table td.mono {
  font-size: 6.75pt;
}

table.cli-table code {
  font-size: 6.55pt;
  padding: 0.2pt 2pt;
  white-space: nowrap;
}

/* Proportional bar inside atlas */
.bar-track {
  width: 44pt;
  height: 4.5pt;
  background: #1F1936;
  border-radius: 2pt;
  overflow: hidden;
  display: inline-block;
  vertical-align: middle;
}

.bar-fill {
  display: block;
  height: 100%;
  background: linear-gradient(90deg, #9333EA, #C084FC);
  border-radius: 2pt;
}

/* Diagram figure container */
.figure {
  background: var(--surface);
  border: 0.75pt solid var(--border);
  border-radius: 6pt;
  padding: 8pt 10pt 6.5pt 10pt;
}

.figure svg {
  width: 100%;
  height: auto;
  display: block;
}

.figure-caption {
  margin-top: 5pt;
  font-size: 7.3pt;
  line-height: 1.36;
  color: var(--ink-muted);
}

.figure-caption strong {
  color: var(--accent-soft);
  font-weight: 500;
}

/* Cover page */
.cover-page {
  padding: 0.72in 0.74in 0.66in 0.74in;
  justify-content: space-between;
}

.cover-top {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding-bottom: 12pt;
  border-bottom: 0.75pt solid var(--border);
  font-family: "JetBrains Mono", monospace;
  font-size: 7.6pt;
  letter-spacing: 0.07em;
  text-transform: uppercase;
  color: var(--ink-muted);
}

.cover-top .brand-name {
  color: var(--accent-bright);
  font-weight: 600;
}

.cover-hero {
  display: grid;
  grid-template-columns: 1fr 2.05in;
  gap: 0.35in;
  align-items: center;
  margin-top: 26pt;
  margin-bottom: 24pt;
}

.cover-title {
  font-family: "Newsreader", serif;
  font-weight: 500;
  font-size: 40pt;
  line-height: 1.04;
  letter-spacing: -0.03em;
  color: var(--ink);
  margin-bottom: 11pt;
}

.cover-subtitle {
  font-family: "Newsreader", serif;
  font-weight: 400;
  font-size: 16.5pt;
  line-height: 1.3;
  letter-spacing: -0.012em;
  color: var(--accent-soft);
  margin-bottom: 14pt;
}

.cover-blurb {
  font-size: 9.8pt;
  line-height: 1.62;
  color: var(--ink-secondary);
  max-width: 52ch;
}

.cover-emblem {
  display: flex;
  justify-content: flex-end;
  align-items: center;
}

.toc-block {
  border-top: 0.75pt solid var(--border-strong);
  padding-top: 14pt;
  margin-top: 4pt;
}

.toc-heading {
  font-family: "JetBrains Mono", monospace;
  font-size: 7.4pt;
  font-weight: 600;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--accent-bright);
  margin-bottom: 9pt;
}

.toc-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  column-gap: 0.36in;
  row-gap: 6.5pt;
}

.toc-item {
  display: grid;
  grid-template-columns: 20pt 1fr;
  column-gap: 6pt;
  align-items: baseline;
  padding-bottom: 5.5pt;
  border-bottom: 0.5pt solid var(--border);
}

.toc-num {
  font-family: "JetBrains Mono", monospace;
  font-size: 7.8pt;
  color: var(--accent-bright);
  font-variant-numeric: tabular-nums;
}

.toc-title {
  font-weight: 600;
  font-size: 8.7pt;
  color: var(--ink);
  margin-bottom: 1pt;
}

.toc-desc {
  font-size: 7.7pt;
  line-height: 1.35;
  color: var(--ink-muted);
}

.cover-colophon {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  padding-top: 11pt;
  border-top: 0.75pt solid var(--border);
  font-family: "JetBrains Mono", monospace;
  font-size: 7.4pt;
  color: var(--ink-muted);
  font-variant-numeric: tabular-nums;
}

.cover-colophon strong {
  color: var(--accent-soft);
  font-weight: 500;
}

/* Inline status tags (subtle border pill, no neon) */
.tag {
  display: inline-block;
  font-family: "JetBrains Mono", monospace;
  font-size: 6.9pt;
  font-weight: 500;
  padding: 0.5pt 4.5pt;
  border-radius: 3pt;
  border: 0.5pt solid var(--border-strong);
  background: var(--surface-2);
  color: var(--accent-soft);
  vertical-align: baseline;
}

.tag-ok {
  color: var(--positive);
  border-color: rgba(74, 222, 128, 0.35);
  background: rgba(74, 222, 128, 0.08);
}

.tag-warn {
  color: var(--warning);
  border-color: rgba(251, 191, 36, 0.35);
  background: rgba(251, 191, 36, 0.08);
}

.tag-block {
  color: var(--danger);
  border-color: rgba(251, 113, 133, 0.35);
  background: rgba(251, 113, 133, 0.08);
}

/* Two-column split inside reading area */
.two-col {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 8.5pt;
}

.panel {
  background: var(--surface);
  border: 0.75pt solid var(--border);
  border-radius: 5.5pt;
  padding: 7.5pt 9.5pt;
}

.panel h3 {
  margin-top: 0;
  margin-bottom: 3pt;
}

.panel p {
  font-size: 7.85pt;
  line-height: 1.4;
  color: var(--ink-secondary);
}

.panel ul {
  margin-left: 11pt;
  font-size: 7.75pt;
  line-height: 1.38;
  color: var(--ink-secondary);
}

.panel li {
  margin-bottom: 2.5pt;
}

.panel li::marker {
  color: var(--accent-bright);
}

.cli-group-head {
  font-family: "JetBrains Mono", monospace;
  font-size: 6.75pt;
  font-weight: 600;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--accent-bright);
  margin-top: 6.5pt;
  margin-bottom: 2.5pt;
}

.cli-group-head:first-child {
  margin-top: 0;
}
"""

# Geometric hairline cover emblem (pure architectural wing lattice)
SVG_COVER_EMBLEM = """
<svg viewBox="0 0 210 210" width="185" height="185" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Clearwing geometric lattice emblem">
  <rect x="6" y="6" width="198" height="198" rx="14" fill="#110F1B" stroke="#2B2443" stroke-width="1"/>
  <g stroke="#2B2443" stroke-width="0.75" fill="none">
    <line x1="105" y1="22" x2="105" y2="188"/>
    <line x1="22" y1="105" x2="188" y2="105"/>
    <circle cx="105" cy="105" r="64"/>
    <circle cx="105" cy="105" r="40" stroke-dasharray="3 3"/>
  </g>
  <g stroke="#A855F7" stroke-width="1.3" fill="rgba(168,85,247,0.08)">
    <polygon points="105,34 166,78 142,146 105,118"/>
    <polygon points="105,34 44,78 68,146 105,118"/>
  </g>
  <g stroke="#D8B4FE" stroke-width="1.15" fill="rgba(192,132,252,0.12)">
    <polygon points="105,56 146,88 128,134 105,118"/>
    <polygon points="105,56 64,88 82,134 105,118"/>
  </g>
  <polygon points="105,118 124,166 105,152 86,166" fill="#181427" stroke="#A855F7" stroke-width="1.15"/>
  <circle cx="105" cy="105" r="5" fill="#C084FC"/>
  <circle cx="105" cy="34" r="2.8" fill="#E9D5FF"/>
  <circle cx="166" cy="78" r="2.5" fill="#A855F7"/>
  <circle cx="44" cy="78" r="2.5" fill="#A855F7"/>
</svg>
"""

SVG_TOPOLOGY = """
<svg viewBox="0 0 740 248" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Clearwing system topology diagram">
  <defs>
    <marker id="arr" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#A855F7"/>
    </marker>
    <marker id="arr-soft" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#6D5A99"/>
    </marker>
  </defs>

  <!-- Row labels -->
  <text x="8" y="29" font-family="JetBrains Mono, monospace" font-size="8.5" fill="#9A8EB8" letter-spacing="0.8">SURFACES</text>
  <text x="8" y="109" font-family="JetBrains Mono, monospace" font-size="8.5" fill="#9A8EB8" letter-spacing="0.8">ENGINES</text>
  <text x="8" y="196" font-family="JetBrains Mono, monospace" font-size="8.5" fill="#9A8EB8" letter-spacing="0.8">SUBSTRATE</text>

  <!-- Row 1: Surfaces -->
  <g>
    <rect x="82" y="10" width="148" height="42" rx="6" fill="#181427" stroke="#3E3363" stroke-width="1"/>
    <text x="94" y="28" font-family="Inter, sans-serif" font-size="10.5" font-weight="600" fill="#F3F0FA">CLI (25 Commands)</text>
    <text x="94" y="43" font-family="JetBrains Mono, monospace" font-size="8.3" fill="#C084FC">clearwing/ui/cli.py</text>

    <rect x="246" y="10" width="144" height="42" rx="6" fill="#181427" stroke="#3E3363" stroke-width="1"/>
    <text x="258" y="28" font-family="Inter, sans-serif" font-size="10.5" font-weight="600" fill="#F3F0FA">Textual TUI</text>
    <text x="258" y="43" font-family="JetBrains Mono, monospace" font-size="8.3" fill="#C084FC">ui/tui/app.py</text>

    <rect x="406" y="10" width="154" height="42" rx="6" fill="#181427" stroke="#3E3363" stroke-width="1"/>
    <text x="418" y="28" font-family="Inter, sans-serif" font-size="10.5" font-weight="600" fill="#F3F0FA">FastAPI Web + Proof UI</text>
    <text x="418" y="43" font-family="JetBrains Mono, monospace" font-size="8.3" fill="#C084FC">ui/web/app.py</text>

    <rect x="576" y="10" width="156" height="42" rx="6" fill="#181427" stroke="#3E3363" stroke-width="1"/>
    <text x="588" y="28" font-family="Inter, sans-serif" font-size="10.5" font-weight="600" fill="#F3F0FA">Stdio MCP Server</text>
    <text x="588" y="43" font-family="JetBrains Mono, monospace" font-size="8.3" fill="#C084FC">mcp/server.py (131)</text>
  </g>

  <!-- Connectors Row 1 -> Row 2 -->
  <g stroke="#A855F7" stroke-width="1.15" fill="none">
    <path d="M 156 52 L 156 80" marker-end="url(#arr)"/>
    <path d="M 318 52 L 318 60"/>
    <path d="M 483 52 L 483 60"/>
    <path d="M 483 70 L 483 80" marker-end="url(#arr)"/>
    <path d="M 654 52 L 654 60 L 210 60 L 210 80" marker-end="url(#arr)"/>
    <path d="M 654 70 L 654 80" marker-end="url(#arr)"/>
    <path d="M 156 70 L 654 70"/>
    <path d="M 336 70 L 336 80" marker-end="url(#arr)"/>
  </g>

  <!-- Row 2: Engines -->
  <g>
    <rect x="82" y="84" width="154" height="58" rx="6" fill="#161128" stroke="#A855F7" stroke-width="1.25"/>
    <text x="94" y="103" font-family="Inter, sans-serif" font-size="10.5" font-weight="600" fill="#FFFFFF">ReAct Pentest Agent</text>
    <text x="94" y="118" font-family="JetBrains Mono, monospace" font-size="8.1" fill="#E9D5FF">NativeAgentGraph</text>
    <text x="94" y="132" font-family="Inter, sans-serif" font-size="8.5" fill="#A69BC4">Operator + 134 tools</text>

    <rect x="250" y="84" width="158" height="58" rx="6" fill="#161128" stroke="#A855F7" stroke-width="1.25"/>
    <text x="262" y="103" font-family="Inter, sans-serif" font-size="10.5" font-weight="600" fill="#FFFFFF">Legacy SourceHunt</text>
    <text x="262" y="118" font-family="JetBrains Mono, monospace" font-size="8.1" fill="#E9D5FF">sourcehunt/runner.py</text>
    <text x="262" y="132" font-family="Inter, sans-serif" font-size="8.5" fill="#A69BC4">6 stages, N-day, RevEng</text>

    <rect x="422" y="84" width="152" height="58" rx="6" fill="#161128" stroke="#A855F7" stroke-width="1.25"/>
    <text x="434" y="103" font-family="Inter, sans-serif" font-size="10.5" font-weight="600" fill="#FFFFFF">Proof SourceHunt</text>
    <text x="434" y="118" font-family="JetBrains Mono, monospace" font-size="8.1" fill="#E9D5FF">sourcehunt/proof/</text>
    <text x="434" y="132" font-family="Inter, sans-serif" font-size="8.5" fill="#A69BC4">Facts, DAG, certificates</text>

    <rect x="588" y="84" width="144" height="58" rx="6" fill="#181427" stroke="#3E3363" stroke-width="1"/>
    <text x="600" y="103" font-family="Inter, sans-serif" font-size="10.5" font-weight="600" fill="#F3F0FA">ASM &amp; Remediation</text>
    <text x="600" y="118" font-family="JetBrains Mono, monospace" font-size="8.1" fill="#C084FC">asm/ · remediation/</text>
    <text x="600" y="132" font-family="Inter, sans-serif" font-size="8.5" fill="#A69BC4">Discovery, policy fixes</text>
  </g>

  <!-- Connectors Row 2 -> Row 3 -->
  <g stroke="#6D5A99" stroke-width="1" fill="none">
    <path d="M 159 142 L 159 168" marker-end="url(#arr-soft)"/>
    <path d="M 329 142 L 329 168" marker-end="url(#arr-soft)"/>
    <path d="M 498 142 L 498 168" marker-end="url(#arr-soft)"/>
    <path d="M 660 142 L 660 168" marker-end="url(#arr-soft)"/>
  </g>

  <!-- Row 3: Shared Substrate -->
  <rect x="82" y="172" width="650" height="66" rx="7" fill="#0D0B15" stroke="#3E3363" stroke-width="1"/>
  <g font-family="JetBrains Mono, monospace" font-size="8.3">
    <rect x="94" y="182" width="148" height="46" rx="4" fill="#181427" stroke="#2B2443"/>
    <text x="103" y="199" fill="#E9D5FF" font-weight="600">llm/ &amp; providers/</text>
    <text x="103" y="214" font-family="Inter, sans-serif" font-size="8.2" fill="#A69BC4">genai-pyo3, SpendLedger, router</text>

    <rect x="252" y="182" width="150" height="46" rx="4" fill="#181427" stroke="#2B2443"/>
    <text x="261" y="199" fill="#E9D5FF" font-weight="600">sandbox/ &amp; safety/</text>
    <text x="261" y="214" font-family="Inter, sans-serif" font-size="8.2" fill="#A69BC4">Docker/RPC/K8s, guardrails</text>

    <rect x="412" y="182" width="146" height="46" rx="4" fill="#181427" stroke="#2B2443"/>
    <text x="421" y="199" fill="#E9D5FF" font-weight="600">findings/ &amp; data/</text>
    <text x="421" y="214" font-family="Inter, sans-serif" font-size="8.2" fill="#A69BC4">Finding, GraphReasoner, FTS5</text>

    <rect x="568" y="182" width="152" height="46" rx="4" fill="#181427" stroke="#2B2443"/>
    <text x="577" y="199" fill="#E9D5FF" font-weight="600">core/ &amp; observability/</text>
    <text x="577" y="214" font-family="Inter, sans-serif" font-size="8.2" fill="#A69BC4">EventBus, OTel, CostTracker</text>
  </g>
</svg>
"""

SVG_AGENT_LOOP = """
<svg viewBox="0 0 740 162" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="ReAct agent turn lifecycle diagram">
  <defs>
    <marker id="a2" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto-start-reverse">
      <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#A855F7"/>
    </marker>
    <marker id="a2r" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto-start-reverse">
      <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#FB7185"/>
    </marker>
  </defs>

  <!-- Top row: Prompt -> Route -> LLM -->
  <rect x="8" y="12" width="158" height="52" rx="6" fill="#181427" stroke="#3E3363"/>
  <text x="19" y="30" font-family="Inter, sans-serif" font-size="9.8" font-weight="600" fill="#F3F0FA">1. Prompt &amp; Compact</text>
  <text x="19" y="44" font-family="Inter, sans-serif" font-size="8.1" fill="#A69BC4">Static system + dynamic tail</text>
  <text x="19" y="56" font-family="JetBrains Mono, monospace" font-size="7.6" fill="#C084FC">cache_prefix=True</text>

  <line x1="166" y1="38" x2="192" y2="38" stroke="#A855F7" stroke-width="1.2" marker-end="url(#a2)"/>

  <rect x="196" y="12" width="164" height="52" rx="6" fill="#181427" stroke="#3E3363"/>
  <text x="207" y="30" font-family="Inter, sans-serif" font-size="9.8" font-weight="600" fill="#F3F0FA">2. Adaptive Router (opt-in)</text>
  <text x="207" y="44" font-family="Inter, sans-serif" font-size="8.1" fill="#A69BC4">Circuit breaker + escalation</text>
  <text x="207" y="56" font-family="JetBrains Mono, monospace" font-size="7.6" fill="#C084FC">providers/router.py</text>

  <line x1="360" y1="38" x2="386" y2="38" stroke="#A855F7" stroke-width="1.2" marker-end="url(#a2)"/>

  <rect x="390" y="12" width="166" height="52" rx="6" fill="#161128" stroke="#A855F7" stroke-width="1.2"/>
  <text x="401" y="30" font-family="Inter, sans-serif" font-size="9.8" font-weight="600" fill="#FFFFFF">3. Rust genai-pyo3</text>
  <text x="401" y="44" font-family="Inter, sans-serif" font-size="8.1" fill="#C6BCDF">Semaphore, retries, stream</text>
  <text x="401" y="56" font-family="JetBrains Mono, monospace" font-size="7.6" fill="#E9D5FF">llm/native.py</text>

  <line x1="556" y1="38" x2="582" y2="38" stroke="#A855F7" stroke-width="1.2" marker-end="url(#a2)"/>

  <rect x="586" y="12" width="146" height="52" rx="6" fill="#181427" stroke="#3E3363"/>
  <text x="597" y="30" font-family="Inter, sans-serif" font-size="9.8" font-weight="600" fill="#F3F0FA">4. Assistant Reply</text>
  <text x="597" y="44" font-family="Inter, sans-serif" font-size="8.1" fill="#A69BC4">Flag scan, cost, audit</text>
  <text x="597" y="56" font-family="JetBrains Mono, monospace" font-size="7.6" fill="#C084FC">no tool_calls -&gt; exit</text>

  <!-- Down from step 4 to tool pipeline -->
  <path d="M 659 64 L 659 86 L 659 94" stroke="#A855F7" stroke-width="1.2" fill="none" marker-end="url(#a2)"/>

  <!-- Bottom row (right to left loop back to step 1) -->
  <rect x="546" y="98" width="186" height="52" rx="6" fill="#1B1020" stroke="#FB7185" stroke-width="1"/>
  <text x="557" y="116" font-family="Inter, sans-serif" font-size="9.8" font-weight="600" fill="#FFE4E8">5. OutputGuardrail</text>
  <text x="557" y="130" font-family="Inter, sans-serif" font-size="8.1" fill="#D9B2BC">Blocks critical/high kali cmds</text>
  <text x="557" y="142" font-family="JetBrains Mono, monospace" font-size="7.6" fill="#FB7185">shlex rm-root + 40 patterns</text>

  <line x1="546" y1="124" x2="520" y2="124" stroke="#A855F7" stroke-width="1.2" marker-end="url(#a2)"/>

  <rect x="352" y="98" width="164" height="52" rx="6" fill="#1B1729" stroke="#FBBF24" stroke-width="1"/>
  <text x="363" y="116" font-family="Inter, sans-serif" font-size="9.8" font-weight="600" fill="#FEF3C7">6. Approval Interrupt</text>
  <text x="363" y="130" font-family="Inter, sans-serif" font-size="8.1" fill="#D5C8A3">Scoped to 1 call (index 0)</text>
  <text x="363" y="142" font-family="JetBrains Mono, monospace" font-size="7.6" fill="#FBBF24">Command(resume=bool)</text>

  <line x1="352" y1="124" x2="326" y2="124" stroke="#A855F7" stroke-width="1.2" marker-end="url(#a2)"/>

  <rect x="176" y="98" width="146" height="52" rx="6" fill="#181427" stroke="#3E3363"/>
  <text x="187" y="116" font-family="Inter, sans-serif" font-size="9.8" font-weight="600" fill="#F3F0FA">7. Tool Execution</text>
  <text x="187" y="130" font-family="Inter, sans-serif" font-size="8.1" fill="#A69BC4">24k convo clip + audit log</text>
  <text x="187" y="142" font-family="JetBrains Mono, monospace" font-size="7.6" fill="#C084FC">InputGuardrail check</text>

  <line x1="176" y1="124" x2="152" y2="124" stroke="#A855F7" stroke-width="1.2" marker-end="url(#a2)"/>

  <rect x="8" y="98" width="140" height="52" rx="6" fill="#181427" stroke="#3E3363"/>
  <text x="19" y="116" font-family="Inter, sans-serif" font-size="9.8" font-weight="600" fill="#F3F0FA">8. State &amp; Graph</text>
  <text x="19" y="130" font-family="Inter, sans-serif" font-size="8.1" fill="#A69BC4">Memory, KG, Audit, Bus</text>
  <text x="19" y="142" font-family="JetBrains Mono, monospace" font-size="7.6" fill="#C084FC">next assistant turn</text>

  <path d="M 78 98 L 78 68" stroke="#A855F7" stroke-width="1.2" fill="none" marker-end="url(#a2)"/>
</svg>
"""

SVG_LEGACY_PIPELINE = """
<svg viewBox="0 0 740 126" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Legacy SourceHunt six-stage pipeline diagram">
  <defs>
    <marker id="a3" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto-start-reverse">
      <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#A855F7"/>
    </marker>
  </defs>

  <g>
    <rect x="6" y="14" width="108" height="72" rx="6" fill="#181427" stroke="#3E3363"/>
    <text x="15" y="31" font-family="JetBrains Mono, monospace" font-size="7.6" fill="#C084FC">STAGE 1</text>
    <text x="15" y="46" font-family="Inter, sans-serif" font-size="9.8" font-weight="600" fill="#F3F0FA">Preprocess</text>
    <text x="15" y="61" font-family="Inter, sans-serif" font-size="7.8" fill="#A69BC4">Tree-sitter CG</text>
    <text x="15" y="73" font-family="Inter, sans-serif" font-size="7.8" fill="#A69BC4">Taint, opt. Semgrep</text>
  </g>
  <line x1="114" y1="50" x2="128" y2="50" stroke="#A855F7" stroke-width="1.2" marker-end="url(#a3)"/>

  <g>
    <rect x="131" y="14" width="108" height="72" rx="6" fill="#181427" stroke="#3E3363"/>
    <text x="140" y="31" font-family="JetBrains Mono, monospace" font-size="7.6" fill="#C084FC">STAGE 2</text>
    <text x="140" y="46" font-family="Inter, sans-serif" font-size="9.8" font-weight="600" fill="#F3F0FA">3-Axis Rank</text>
    <text x="140" y="61" font-family="Inter, sans-serif" font-size="7.8" fill="#A69BC4">0.5S + 0.2I + 0.3R</text>
    <text x="140" y="73" font-family="Inter, sans-serif" font-size="7.8" fill="#A69BC4">+ fuzz harness</text>
  </g>
  <line x1="239" y1="50" x2="253" y2="50" stroke="#A855F7" stroke-width="1.2" marker-end="url(#a3)"/>

  <g>
    <rect x="256" y="14" width="112" height="72" rx="6" fill="#161128" stroke="#A855F7" stroke-width="1.2"/>
    <text x="265" y="31" font-family="JetBrains Mono, monospace" font-size="7.6" fill="#E9D5FF">STAGE 3</text>
    <text x="265" y="46" font-family="Inter, sans-serif" font-size="9.8" font-weight="600" fill="#FFFFFF">Tiered Hunt</text>
    <text x="265" y="61" font-family="Inter, sans-serif" font-size="7.8" fill="#C6BCDF">A/B/C 70/25/5</text>
    <text x="265" y="73" font-family="Inter, sans-serif" font-size="7.8" fill="#C6BCDF">fast-&gt;std-&gt;deep</text>
  </g>
  <line x1="368" y1="50" x2="382" y2="50" stroke="#A855F7" stroke-width="1.2" marker-end="url(#a3)"/>

  <g>
    <rect x="385" y="14" width="112" height="72" rx="6" fill="#161128" stroke="#A855F7" stroke-width="1.2"/>
    <text x="394" y="31" font-family="JetBrains Mono, monospace" font-size="7.6" fill="#E9D5FF">STAGE 4</text>
    <text x="394" y="46" font-family="Inter, sans-serif" font-size="9.8" font-weight="600" fill="#FFFFFF">4-Axis Verify</text>
    <text x="394" y="61" font-family="Inter, sans-serif" font-size="7.8" fill="#C6BCDF">Fresh sandbox</text>
    <text x="394" y="73" font-family="Inter, sans-serif" font-size="7.8" fill="#C6BCDF">Stability + Variants</text>
  </g>
  <line x1="497" y1="50" x2="511" y2="50" stroke="#A855F7" stroke-width="1.2" marker-end="url(#a3)"/>

  <g>
    <rect x="514" y="14" width="106" height="72" rx="6" fill="#181427" stroke="#3E3363"/>
    <text x="523" y="31" font-family="JetBrains Mono, monospace" font-size="7.6" fill="#C084FC">STAGE 5</text>
    <text x="523" y="46" font-family="Inter, sans-serif" font-size="9.8" font-weight="600" fill="#F3F0FA">Exploit/Patch</text>
    <text x="523" y="61" font-family="Inter, sans-serif" font-size="7.8" fill="#A69BC4">AgenticExploiter</text>
    <text x="523" y="73" font-family="Inter, sans-serif" font-size="7.8" fill="#A69BC4">AutoPatcher gate</text>
  </g>
  <line x1="620" y1="50" x2="634" y2="50" stroke="#A855F7" stroke-width="1.2" marker-end="url(#a3)"/>

  <g>
    <rect x="637" y="14" width="97" height="72" rx="6" fill="#181427" stroke="#3E3363"/>
    <text x="646" y="31" font-family="JetBrains Mono, monospace" font-size="7.6" fill="#C084FC">STAGE 6</text>
    <text x="646" y="46" font-family="Inter, sans-serif" font-size="9.8" font-weight="600" fill="#F3F0FA">Report</text>
    <text x="646" y="61" font-family="Inter, sans-serif" font-size="7.8" fill="#A69BC4">SARIF, MD, JSON</text>
    <text x="646" y="73" font-family="Inter, sans-serif" font-size="7.8" fill="#A69BC4">SHA-3 + CVD</text>
  </g>

  <!-- Bottom shared pool bar -->
  <rect x="131" y="98" width="489" height="22" rx="4" fill="#110F1B" stroke="#2B2443" stroke-dasharray="3 2"/>
  <text x="375" y="112" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="7.6" fill="#A69BC4">Shared FindingsPool (dedup + chaining)  ·  MechanismStore (TF-IDF/Chroma)  ·  Stage Checkpoints &amp; HuntWorkCache</text>
</svg>
"""

SVG_PROOF_ENGINE = """
<svg viewBox="0 0 740 148" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Proof-carrying SourceHunt DAG and escalation diagram">
  <defs>
    <marker id="a4" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto-start-reverse">
      <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#A855F7"/>
    </marker>
    <marker id="a4g" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto-start-reverse">
      <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#4ADE80"/>
    </marker>
  </defs>

  <rect x="6" y="14" width="132" height="68" rx="6" fill="#181427" stroke="#3E3363"/>
  <text x="16" y="31" font-family="Inter, sans-serif" font-size="9.5" font-weight="600" fill="#F3F0FA">Snapshot &amp; Reuse</text>
  <text x="16" y="45" font-family="Inter, sans-serif" font-size="7.8" fill="#A69BC4">Fail-closed Clang AST</text>
  <text x="16" y="57" font-family="Inter, sans-serif" font-size="7.8" fill="#A69BC4">+ compile_commands</text>
  <text x="16" y="70" font-family="JetBrains Mono, monospace" font-size="7.4" fill="#C084FC">proof/reuse.py</text>

  <line x1="138" y1="48" x2="154" y2="48" stroke="#A855F7" stroke-width="1.2" marker-end="url(#a4)"/>

  <rect x="158" y="14" width="136" height="68" rx="6" fill="#181427" stroke="#3E3363"/>
  <text x="168" y="31" font-family="Inter, sans-serif" font-size="9.5" font-weight="600" fill="#F3F0FA">Facts &amp; Plans</text>
  <text x="168" y="45" font-family="Inter, sans-serif" font-size="7.8" fill="#A69BC4">20-key Completeness</text>
  <text x="168" y="57" font-family="Inter, sans-serif" font-size="7.8" fill="#A69BC4">9 Generators + 10% Expl.</text>
  <text x="168" y="70" font-family="JetBrains Mono, monospace" font-size="7.4" fill="#C084FC">ProofGraph DAG</text>

  <line x1="294" y1="48" x2="310" y2="48" stroke="#A855F7" stroke-width="1.2" marker-end="url(#a4)"/>

  <rect x="314" y="14" width="166" height="68" rx="6" fill="#161128" stroke="#A855F7" stroke-width="1.2"/>
  <text x="324" y="31" font-family="Inter, sans-serif" font-size="9.5" font-weight="600" fill="#FFFFFF">Bounded Resolution</text>
  <text x="324" y="45" font-family="Inter, sans-serif" font-size="7.8" fill="#C6BCDF">1. Mechanical (27 rules)</text>
  <text x="324" y="57" font-family="Inter, sans-serif" font-size="7.8" fill="#C6BCDF">2. Local -&gt; Expand -&gt; Frontier</text>
  <text x="324" y="70" font-family="JetBrains Mono, monospace" font-size="7.4" fill="#E9D5FF">3. Sandboxed Dynamic</text>

  <line x1="480" y1="48" x2="496" y2="48" stroke="#A855F7" stroke-width="1.2" marker-end="url(#a4)"/>

  <rect x="500" y="14" width="110" height="68" rx="6" fill="#181427" stroke="#FBBF24" stroke-width="1"/>
  <text x="510" y="31" font-family="Inter, sans-serif" font-size="9.5" font-weight="600" fill="#FEF3C7">Falsification</text>
  <text x="510" y="45" font-family="Inter, sans-serif" font-size="7.8" fill="#D5C8A3">Independent</text>
  <text x="510" y="57" font-family="Inter, sans-serif" font-size="7.8" fill="#D5C8A3">counterexample</text>
  <text x="510" y="70" font-family="JetBrains Mono, monospace" font-size="7.4" fill="#FBBF24">proof_falsifier</text>

  <line x1="610" y1="48" x2="626" y2="48" stroke="#4ADE80" stroke-width="1.2" marker-end="url(#a4g)"/>

  <rect x="630" y="14" width="104" height="68" rx="6" fill="#111C18" stroke="#4ADE80" stroke-width="1"/>
  <text x="640" y="31" font-family="Inter, sans-serif" font-size="9.5" font-weight="600" fill="#DCFCE7">Certificates</text>
  <text x="640" y="45" font-family="JetBrains Mono, monospace" font-size="7.5" fill="#4ADE80">FINDING</text>
  <text x="640" y="57" font-family="JetBrains Mono, monospace" font-size="7.5" fill="#FB7185">REJECTION</text>
  <text x="640" y="69" font-family="JetBrains Mono, monospace" font-size="7.5" fill="#FBBF24">INCOMPLETE</text>

  <!-- Bottom persistence + explorer strip -->
  <rect x="6" y="98" width="728" height="38" rx="5" fill="#110F1B" stroke="#2B2443"/>
  <text x="18" y="114" font-family="JetBrains Mono, monospace" font-size="7.7" fill="#E9D5FF">Append-Only ProofStore:</text>
  <text x="148" y="114" font-family="Inter, sans-serif" font-size="8.1" fill="#A69BC4">fsynced JSONL collections + SHA-256 content-addressed artifacts</text>
  <text x="18" y="128" font-family="JetBrains Mono, monospace" font-size="7.7" fill="#C084FC">Inspectable UI:</text>
  <text x="108" y="128" font-family="Inter, sans-serif" font-size="8.1" fill="#A69BC4">clearwing visualize --proof &lt;session_dir&gt; and Web UI Proof Explorer tab (/api/proof/sessions)</text>
</svg>
"""


def page_shell(page_num: int, total: int, chapter: str, body_html: str) -> str:
    return f"""
<section class="page">
  <header class="running-head">
    <span class="book-mark">Clearwing Onboarding</span>
    <span>{chapter}</span>
  </header>
  <div class="page-body">
    {body_html}
  </div>
  <footer class="running-foot">
    <span>Clearwing v1.0.0 · Commit 1197e63 · Dec 27, 2026</span>
    <span class="page-num">{page_num:02d} / {total:02d}</span>
  </footer>
</section>
"""


def build_pages() -> str:
    total = 12
    pages = []

    # PAGE 1: COVER & CONTENTS
    pages.append(
        f"""
<section class="page cover-page">
  <div class="cover-top">
    <span class="brand-name">Clearwing · Technical Field Guide</span>
    <span>Version 1.0.0 · Commit 1197e63</span>
  </div>

  <div class="cover-hero">
    <div>
      <h1 class="cover-title">Clearwing</h1>
      <div class="cover-subtitle">An Engineer&rsquo;s Onboarding Guide to the Codebase</div>
      <p class="cover-blurb">
        Read this handbook in twenty minutes to build an accurate mental model of all 363 Python
        modules, 22 packages, 161 tools, and both vulnerability-hunting engines. Every file path,
        class name, count, and caveat is verified directly against source at commit <code>1197e63</code>.
      </p>
    </div>
    <div class="cover-emblem">
      {SVG_COVER_EMBLEM}
    </div>
  </div>

  <div class="toc-block">
    <div class="toc-heading">Contents</div>
    <div class="toc-grid">
      <div class="toc-item"><span class="toc-num">02</span><div><div class="toc-title">1. Mental Model &amp; Topology</div><div class="toc-desc">Two engines, one substrate, and the five files to read first.</div></div></div>
      <div class="toc-item"><span class="toc-num">03</span><div><div class="toc-title">2. Boot, Core &amp; Interfaces</div><div class="toc-desc">CLI dispatcher, EventBus, Textual TUI, Web UI, and MCP.</div></div></div>
      <div class="toc-item"><span class="toc-num">04</span><div><div class="toc-title">3. ReAct Agent &amp; Adaptive LLM</div><div class="toc-desc">Prompt caching, approval interrupts, genai-pyo3, and router.</div></div></div>
      <div class="toc-item"><span class="toc-num">05</span><div><div class="toc-title">4. The 161-Tool Arsenal</div><div class="toc-desc">All eight tool categories plus scan, exploit, ASM, and crypto.</div></div></div>
      <div class="toc-item"><span class="toc-num">06</span><div><div class="toc-title">5. Legacy SourceHunt</div><div class="toc-desc">Six-stage tiered pipeline, N-day, Ghidra RevEng, and campaigns.</div></div></div>
      <div class="toc-item"><span class="toc-num">07</span><div><div class="toc-title">6. Proof-Carrying Engine</div><div class="toc-desc">Fail-closed Clang facts, DAG plans, falsification, and reuse.</div></div></div>
      <div class="toc-item"><span class="toc-num">08</span><div><div class="toc-title">7. Findings, Remediation &amp; Graph</div><div class="toc-desc">10-rung evidence ladder, kill-switched fixes, and GraphReasoner.</div></div></div>
      <div class="toc-item"><span class="toc-num">09</span><div><div class="toc-title">8. Safety, Sandboxes &amp; Evals</div><div class="toc-desc">Guardrails, default-deny seccomp, OTel tracing, and benchmarks.</div></div></div>
      <div class="toc-item"><span class="toc-num">10</span><div><div class="toc-title">9. Complete Package Atlas</div><div class="toc-desc">Every package ranked by size with primary entry modules.</div></div></div>
      <div class="toc-item"><span class="toc-num">11</span><div><div class="toc-title">10. CLI Command Reference</div><div class="toc-desc">All 25 subcommands grouped by operational workflow.</div></div></div>
      <div class="toc-item"><span class="toc-num">12</span><div><div class="toc-title">11. Day-One Runbook &amp; Caveats</div><div class="toc-desc">Local setup, test commands, and sharp edges to know upfront.</div></div></div>
    </div>
  </div>

  <div class="cover-colophon">
    <span><strong>363</strong> source files · <strong>93,334</strong> non-blank LOC · <strong>220</strong> test files (63,173 LOC)</span>
    <span>December 27, 2026</span>
  </div>
</section>
"""
    )

    # PAGE 2: CHAPTER 1 - MENTAL MODEL & TOPOLOGY
    pages.append(
        page_shell(
            2,
            total,
            "Chapter 1 · Mental Model",
            f"""
<h1 class="chapter-title">Mental Model &amp; System Topology</h1>
<p class="chapter-lead">
  Clearwing is not a single monolithic agent. It is a shared security-engineering platform hosting
  two distinct autonomous workflows &mdash; live network assessment and deep source-code auditing &mdash;
  backed by the same Rust LLM runtime, isolation boundary, and evidence model.
</p>

<div class="band-tight">
  <div class="figure">
    {SVG_TOPOLOGY}
    <div class="figure-caption">
      <strong>Figure 1.</strong> The CLI reaches every engine; the TUI, Web UI, and MCP server drive the ReAct agent
      and its tools (the Web UI also serves proof sessions read-only). SourceHunt (<code>43%</code>), Agent
      (<code>17%</code>), and UI (<code>10%</code>) hold about 70% of the Python under <code>clearwing/</code>.
    </div>
  </div>
</div>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">Why two hunt engines?</div>
    <p>Legacy SourceHunt maximizes breadth with ReAct hunters. Proof Flow sacrifices free-form chatter for auditable, falsifiable certificates.</p>
  </aside>
  <div class="col">
    <h2>How the two halves fit together</h2>
    <p>
      The <strong>network-pentest agent</strong> (<code>clearwing/agent/</code>) is an interactive or
      supervisor-driven ReAct loop over 134 offensive, recon, crypto, and operational tools. It talks
      to live hosts, browsers, MITM proxies, and an isolated Kali container while pausing for human
      approval before destructive or active actions.
    </p>
    <p>
      <strong>SourceHunt</strong> (<code>clearwing/sourcehunt/</code>) analyzes repositories and binaries
      offline inside no-network sanitizer containers. Its default <code>--flow legacy</code> runs a
      six-stage hunt-verify-exploit pipeline; its opt-in <code>--flow proof</code> replaces long-context
      agent loops with extracted facts, obligation DAGs, bounded judgments, independent falsification,
      and reusable certificates. Both write the same canonical <code>Finding</code> type.
    </p>
  </div>
</div>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">First 30 minutes</div>
    <p>Read these five files in order before touching anything else in the tree.</p>
  </aside>
  <div class="col">
    <h2>Five files that explain the whole repository</h2>
    <ol class="prose-list">
      <li><code>clearwing/ui/cli.py</code> &mdash; Sees how all 25 subcommands register and boot lazily.</li>
      <li><code>clearwing/agent/runtime.py</code> &mdash; The entire ReAct loop, prompt-cache stability, guardrails, and single-call approval interrupts.</li>
      <li><code>clearwing/llm/native.py</code> &mdash; The Rust <code>genai-pyo3</code> bridge, streaming, retries, and <code>SpendLedger</code> reservation.</li>
      <li><code>clearwing/sourcehunt/runner.py</code> &amp; <code>proof/engine.py</code> &mdash; Entry points for both SourceHunt engines.</li>
      <li><code>clearwing/findings/types.py</code> &mdash; The universal <code>Finding</code> dataclass and 10-rung evidence ladder.</li>
    </ol>
  </div>
</div>
""",
        )
    )

    # PAGE 3: CHAPTER 2 - BOOT, CORE & INTERFACES
    pages.append(
        page_shell(
            3,
            total,
            "Chapter 2 · Boot & Interfaces",
            """
<h1 class="chapter-title">Boot Sequence, Core Substrate &amp; UI Surfaces</h1>
<p class="chapter-lead">
  Whether you invoke a headless CI scan, open the Textual terminal app, browse the FastAPI web console,
  or connect an external IDE over MCP, every path passes through the same lightweight core and event bus.
</p>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">Entry files</div>
    <ul>
      <li><code>clearwing/__init__.py</code></li>
      <li><code>clearwing/ui/cli.py</code></li>
      <li><code>clearwing/ui/commands/</code></li>
      <li><code>clearwing/ui/machine.py</code></li>
    </ul>
  </aside>
  <div class="col">
    <h2>From shell command to handler</h2>
    <p>
      Installing the package wires <code>clearwing = "clearwing:main"</code> in <code>pyproject.toml</code>.
      <code>clearwing/__init__.py::main()</code> bootstraps OpenTelemetry from environment variables,
      constructs <code>clearwing.ui.cli.CLI</code>, executes <code>cli.run()</code>, and flushes telemetry
      on shutdown. (Running the root <code>clearwing.py</code> script skips OTel bootstrap.)
    </p>
    <p>
      <code>CLI</code> keeps <code>Config</code> and <code>CoreEngine</code> lazy so fast commands like
      <code>clearwing doctor</code> or <code>clearwing models</code> never spin up scan machinery. It builds
      an <code>argparse</code> tree from <code>ALL_COMMANDS</code> (25 modules in <code>ui/commands/</code>,
      plus the aliases <code>init</code> for <code>setup</code> and
      <code>preload-images</code> for <code>prestage</code>). Four commands &mdash;
      <code>sourcehunt</code>, <code>operate</code>, <code>tool catalog</code>, and <code>tool call</code>
      &mdash; also accept a hidden <code>--machine-fd</code> flag speaking v1 newline-delimited JSON over an
      inherited file descriptor (<code>ui/machine.py</code>).
    </p>
  </div>
</div>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">Core modules</div>
    <ul>
      <li><code>core/config.py</code></li>
      <li><code>core/events.py</code></li>
      <li><code>capabilities.py</code></li>
      <li><code>core/skills/loader.py</code></li>
    </ul>
  </aside>
  <div class="col">
    <h2>Configuration, EventBus, capabilities &amp; skills</h2>
    <p>
      <code>core/config.py</code> merges settings in strict order: built-in <code>DEFAULT_CONFIG</code>,
      then <code>$CLEARWING_HOME/config.yaml</code>, then <code>~/.clearwing/config.yaml</code> (preserving
      personal credentials when <code>CLEARWING_HOME</code> points elsewhere), then any explicit file.
      <code>clearwing/capabilities.py</code> probes six optional subsystems at import time
      (<code>guardrails</code>, <code>memory</code>, <code>telemetry</code>, <code>events</code>,
      <code>audit</code>, <code>knowledge</code>) so stripped installs degrade cleanly.
    </p>
    <p>
      Live UI events flow over a thread-safe singleton <code>EventBus</code> (<code>core/events.py</code>)
      carrying <strong>23 event types</strong> and 9 frozen typed payloads, isolating subscriber exceptions so
      a broken display never aborts a scan. <code>SkillLoader</code> loads 21 built-in markdown playbooks
      (14 vulnerability guides + 7 crypto guides) plus custom guides from <code>~/.clearwing/skills/custom</code>.
    </p>
  </div>
</div>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">Recent UI work</div>
    <p>Commit <code>12af781</code> added the read-only Proof Explorer to both CLI and Web UI. Commit <code>c3f7e51</code> put the Web API routes (health and metrics excepted) behind <code>X-API-Key</code>.</p>
  </aside>
  <div class="col">
    <h2>Four interfaces over the same runtime</h2>
    <div class="two-col">
      <div class="panel">
        <h3>Rich CLI &amp; Live Activity Panel</h3>
        <p>
          <code>ui/llm_activity.py</code> pins a 4 Hz Rich dashboard displaying live LLM calls, token
          breakdown, USD cost, budget bar, stage progress, and recent file/shell actions. Call stats are
          polled from the LLM client; actions and stages come from the <code>EventBus</code>.
        </p>
      </div>
      <div class="panel">
        <h3>Textual TUI</h3>
        <p>
          <code>ui/tui/app.py</code> runs <code>ClearwingApp</code> with scrollable <code>ActivityFeed</code>,
          <code>ProgressPanel</code>, live <code>StatusBar</code> (running tokens &amp; cost fixed in
          <code>5837bbc</code>), and <code>InputBar</code>. Flags are captured by <code>detect_flags()</code>
          in <code>agent/runtime.py</code>.
        </p>
      </div>
      <div class="panel">
        <h3>FastAPI Web UI &amp; Proof Explorer</h3>
        <p>
          <code>ui/web/app.py</code> serves a zero-dependency dark SPA plus REST and <code>WS /ws/agent</code>.
          Every route except health and metrics requires <code>CLEARWING_WEB_API_KEY</code>; browsers authenticate on the first
          WebSocket frame. Its Proof Explorer tab loads sandboxed HTML from <code>/api/proof/sessions</code>.
        </p>
      </div>
      <div class="panel">
        <h3>Stdio MCP Server &amp; Client</h3>
        <p>
          <code>mcp/server.py</code> exposes up to 131 tools over JSON-RPC 2.0 stdio (blocking
          <code>create_custom_tool</code>, <code>connect_mcp_server</code>, and <code>kali_cleanup</code>).
          <code>mcp/client.py</code> lets Clearwing consume external MCP servers;
          <code>agent/tools/ops/mcp_tools.py</code> confines their commands to
          <code>~/.clearwing/mcp_servers</code>.
        </p>
      </div>
    </div>
  </div>
</div>
""",
        )
    )

    # PAGE 4: CHAPTER 3 - REACT AGENT & ADAPTIVE LLM LAYER
    pages.append(
        page_shell(
            4,
            total,
            "Chapter 3 · ReAct Agent & LLM",
            f"""
<h1 class="chapter-title">The ReAct Agent, Operator &amp; Adaptive LLM Layer</h1>
<p class="chapter-lead">
  Clearwing retired LangGraph in favor of a lean native ReAct runtime (<code>NativeAgentGraph</code>)
  built directly on Rust <code>genai-pyo3</code>, adding prompt-cache stability, selective retries,
  single-call approval isolation, and an opt-in adaptive mid-run routing policy.
</p>

<div class="band-tight">
  <div class="figure">
    {SVG_AGENT_LOOP}
    <div class="figure-caption">
      <strong>Figure 2.</strong> Anatomy of a single <code>NativeAgentGraph</code> turn. Gated calls pause
      individually on <code>interrupt()</code>. By default only <code>kali_execute</code> is screened by
      <code>OutputGuardrail</code> and only the four scan tools by <code>InputGuardrail</code> (name sets in
      <code>agent/graph.py</code>); a new shell-running tool is unscreened until added there.
    </div>
  </div>
</div>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">Key runtime files</div>
    <ul>
      <li><code>agent/runtime.py</code></li>
      <li><code>agent/graph.py</code></li>
      <li><code>agent/tooling.py</code></li>
      <li><code>agent/operator.py</code></li>
      <li><code>data/memory/summarizer.py</code></li>
    </ul>
  </aside>
  <div class="col">
    <h2>NativeAgentGraph, caching &amp; OperatorAgent</h2>
    <p>
      <code>NativeAgentGraph</code> maintains a 16-field <code>AgentState</code> per <code>thread_id</code>.
      To keep provider prompt caches warm (<code>3afe3f4</code>), <code>build_system_prompt()</code> stays
      static per target while <code>build_dynamic_context()</code> appends changing scan state at the tail
      only when modified, passing <code>cache_prefix=True</code>. When history nears context limits,
      <code>ContextSummarizer</code> compacts older turns once and writes the compacted list back to state
      (preserving <code>ToolMessage.tool_call_id</code> pairs and routing to the <code>context_summary</code>
      utility role).
    </p>
    <p>
      Human-in-the-loop approvals work via a ContextVar-backed <code>interrupt()</code> call inside
      <code>agent/tooling.py</code>. Pausing saves unexecuted calls in <code>_pending</code>; resuming via
      <code>Command(resume=bool)</code> answers <em>only</em> call <code>0</code> so approving a scan never
      silently approves a queued exploit behind it (<code>d82df65</code>). For unattended missions,
      <code>OperatorAgent</code> wraps the inner graph with a supervisor model, nudges twice for a real recon
      scan before accepting <code>GOALS_COMPLETE</code>, and by default auto-approves only verified single-binary
      read-only scan interrupts inspected by structured <code>tool_name</code> and <code>tool_args</code>.
    </p>
  </div>
</div>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">LLM &amp; routing</div>
    <ul>
      <li><code>llm/native.py</code></li>
      <li><code>llm/budget.py</code></li>
      <li><code>providers/catalog.py</code></li>
      <li><code>providers/roles.py</code></li>
      <li><code>providers/router.py</code></li>
      <li><code>providers/manager.py</code></li>
    </ul>
  </aside>
  <div class="col">
    <h2>Rust genai-pyo3, SpendLedger &amp; Adaptive Routing</h2>
    <p>
      <code>AsyncLLMClient</code> (<code>llm/native.py</code>) wraps Rust <code>genai-pyo3</code> with
      semaphore concurrency, selective retries (rate limits and provably unbilled transport errors only,
      never mid-stream failures), HTTP/1.1 + SSE fallback for brittle gateways, and model-family
      <code>reasoning_effort</code> tuning. <code>SpendLedger</code> (<code>llm/budget.py</code>) reserves
      worst-case USD cost in append-only <code>spend-ledger.jsonl</code> <em>before</em> dispatch, clamping
      <code>max_output_tokens</code> or raising <code>BudgetExceeded</code> rather than overspending. Only
      SourceHunt creates a ledger today.
    </p>
    <p>
      <code>providers/</code> ships <strong>15 presets</strong> (including Anthropic and OpenAI Codex browser
      PKCE OAuth), a 5-tier config cascade (machine routing &gt; CLI &gt; env &gt; <code>config.yaml</code>
      &gt; Anthropic default), and <strong>6 vendor-neutral roles</strong> (<code>utility</code>,
      <code>coordinator</code>, <code>researcher</code>, <code>builder</code>, <code>frontier</code>, and
      independent <code>reviewer</code>) mapped across 25 tasks plus a <code>default</code> fallback. The new <strong>AdaptiveRoutingPolicy</strong>
      (<code>providers/router.py</code>, <code>3b1c309</code>, wired in by <code>f979ddb</code>, opt-in) adds a
      circuit breaker for failing providers,
      grants the <code>frontier</code> role exactly one turn (with cooldown) when an agent repeats tool calls,
      hits error streaks, or gets cut off mid-reply, and throttles effort when a ledger reports a tight budget.
    </p>
  </div>
</div>
""",
        )
    )

    # PAGE 5: CHAPTER 4 - THE 161-TOOL ARSENAL & OFFENSIVE MODULES
    pages.append(
        page_shell(
            5,
            total,
            "Chapter 4 · Tools & Domain Backends",
            """
<h1 class="chapter-title">The 161-Tool Arsenal &amp; Offensive Backends</h1>
<p class="chapter-lead">
  Agent capabilities are organized into eight subdirectories under <code>clearwing/agent/tools/</code>.
  Seven feed the pentest agent via <code>get_all_tools()</code> (134 tools, 35 approval-gated); the eighth
  (<code>hunt/</code>) is constructed exclusively for sandboxed SourceHunt workers.
</p>

<div class="band-tight">
  <table>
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
      <tr>
        <td class="mono">recon/</td><td class="num">13</td><td class="num">53</td><td class="num">9</td>
        <td>Playwright browser (11), passive discovery (6), HTTP proxy (6), MITM proxy (5), WebCrypto hooks (5), JWT testing (3), GraphQL testing (2), replayable finding checks (2), auth recorder, JS bundle miner, session tester, confidential-compute fuzzer, SSH/Chisel pivot</td>
      </tr>
      <tr>
        <td class="mono">hunt/</td><td class="num">9</td><td class="num">27</td><td class="num">0</td>
        <td><strong>SourceHunt-only</strong> <code>NativeToolSpec</code> tools (24 unique names): shell/callgraph deep agent (7), discovery/Semgrep (5), ASan/fuzz analysis (4), potentials (4), bounded verification (3), reporting, pool query</td>
      </tr>
      <tr>
        <td class="mono">crypto/</td><td class="num">7</td><td class="num">26</td><td class="num">15</td>
        <td>SRP-6a handshake/fuzz/timing (4), 2SKD credential analysis (4), KDF benchmark/oracle (4), JWE/vault key hierarchy (4), Mycelium pairing (4), recovery codes (3), statistical HTTP timing probes (3)</td>
      </tr>
      <tr>
        <td class="mono">ops/</td><td class="num">5</td><td class="num">13</td><td class="num">3</td>
        <td>Isolated Kali container lifecycle (4), OOB HTTP callback listener (3), external MCP bridge (3), Docker-sandboxed dynamic tool creator (2), markdown skill loader (1)</td>
      </tr>
      <tr>
        <td class="mono">meta/</td><td class="num">6</td><td class="num">12</td><td class="num">0</td>
        <td>Report generation &amp; history (4), remediation patch helpers (2), SourceHunt bridge (2), target/CVSS utilities (2), OT/ICS scanner (1), wargame placeholder (1, not implemented)</td>
      </tr>
      <tr>
        <td class="mono">exploit/</td><td class="num">3</td><td class="num">11</td><td class="num">5</td>
        <td>RCE, privesc, credential cracking &amp; Metasploit RPC (6), payload obfuscation/watermark/C2 beacon (3), Exploit-DB search &amp; download (2)</td>
      </tr>
      <tr>
        <td class="mono">data/</td><td class="num">4</td><td class="num">10</td><td class="num">1</td>
        <td>Static source &amp; taint analysis (3), NVD CVE search/update (3), episodic/semantic memory (3), KnowledgeGraph &amp; attack-path query (1)</td>
      </tr>
      <tr>
        <td class="mono">scan/</td><td class="num">2</td><td class="num">9</td><td class="num">2</td>
        <td>Port, service, vuln, OS scanners &amp; finding recorder (5), TLS cert/cipher/downgrade suite (4)</td>
      </tr>
    </tbody>
  </table>
</div>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">Tool-first rule</div>
    <p><code>CLAUDE.md</code> enforces reaching for Clearwing tools or <code>kali_execute</code> before raw host scripts so logging, approvals, and KnowledgeGraph hooks stay intact.</p>
  </aside>
  <div class="col">
    <h2>Five specialized packages behind the tools</h2>
    <div class="two-col">
      <div class="panel">
        <h3>Scanning (<code>scanning/</code>)</h3>
        <p>
          Pairs Rust <code>libpnet-pyo3</code> raw SYN and TTL/window OS fingerprinting with async TCP
          connect, 9 protocol banner probes, local + live NVD REST v2.0 lookup, and 6 ICS/OT ports
          (TCP only: Modbus, S7/IEC 61850, DNP3, EtherNet/IP, BACnet, Niagara Fox).
        </p>
      </div>
      <div class="panel">
        <h3>Exploitation (<code>exploitation/</code>)</h3>
        <p>
          Provides Metasploit JSON-RPC 2.0 integration, async SSH/SMB/HTTP/FTP/Telnet password cracking
          (<code>asyncssh</code>, <code>pysmb</code>, <code>aiohttp</code>), 90 built-in fuzzing payloads,
          HMAC payload watermarking, and <code>AuthorizationGate</code>-protected obfuscation and beacons.
        </p>
      </div>
      <div class="panel">
        <h3>Attack Surface Mgmt (<code>asm/</code>)</h3>
        <p>
          Passive-first discovery (crt.sh, Wayback CDX, GitHub code search, DNS, HTTP probe, Playwright
          screenshots), SQLite delta inventory (<code>~/.clearwing/asm/assets.db</code>), 4 modes,
          continuous monitoring, CISA KEV + FIRST EPSS triage, and Slack/webhook alerts.
        </p>
      </div>
      <div class="panel">
        <h3>Analysis &amp; Crypto (<code>analysis/</code>, <code>crypto/</code>)</h3>
        <p>
          <code>SourceAnalyzer</code> clones repos with <code>.gitignore</code> filtering for 8-language
          regex + Python AST scans (reused by SourceHunt). <code>crypto/</code> implements pure-Python
          RFC 2945/5054 SRP-6a, 1Password 2SKD, and Welch t-test timing statistics.
        </p>
      </div>
    </div>
  </div>
</div>
""",
        )
    )

    # PAGE 6: CHAPTER 5 - LEGACY SOURCEHUNT
    pages.append(
        page_shell(
            6,
            total,
            "Chapter 5 · Legacy SourceHunt",
            f"""
<h1 class="chapter-title">Legacy SourceHunt &amp; Specialized Pipelines</h1>
<p class="chapter-lead">
  Accounting for more than a third of the entire codebase, <code>clearwing/sourcehunt/</code> turns a git
  repository or ELF binary into verified, crash-backed vulnerability reports, exploits, patches, and
  responsible-disclosure bundles.
</p>

<div class="band-tight">
  <div class="figure">
    {SVG_LEGACY_PIPELINE}
    <div class="figure-caption">
      <strong>Figure 3.</strong> The default <code>--flow legacy</code> pipeline orchestrated by
      <code>sourcehunt/runner.py</code> (4,614 non-blank LOC). Stage-keyed checkpoints (<code>--stop-after</code>,
      <code>--resume</code>) and per-item <code>HuntWorkCache</code> make long runs crash-resumable.
    </div>
  </div>
</div>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">Core stages</div>
    <ul>
      <li><code>preprocessor.py</code></li>
      <li><code>callgraph.py</code></li>
      <li><code>ranker.py</code></li>
      <li><code>pool.py</code></li>
      <li><code>hunter.py</code></li>
      <li><code>validator.py</code></li>
      <li><code>stability.py</code></li>
      <li><code>exploiter.py</code></li>
    </ul>
  </aside>
  <div class="col">
    <h2>How a legacy hunt escalates from suspicion to proof</h2>
    <p>
      <strong>Preprocess &amp; Rank:</strong> Pure code first (zero LLM cost). <code>Preprocessor</code>
      clones the target, runs <code>SourceAnalyzer</code> regexes, builds a 6-language tree-sitter callgraph,
      runs C/Python taint (Semgrep hints with <code>--semgrep</code>), and tags files (<code>memory_unsafe</code>, <code>parser</code>,
      <code>crypto</code>, <code>auth_boundary</code>). <code>Ranker</code> scores files via
      <code>0.5*surface + 0.2*influence + 0.3*reachability</code>; under <code>--depth deep</code>,
      <code>HarnessGenerator</code> builds clang ASan/UBSan libFuzzer harnesses up front.
    </p>
    <p>
      <strong>Tiered Hunt &amp; Band Promotion:</strong> <code>HunterPool</code> allocates a
      <strong>70 / 25 / 5</strong> budget split across Tiers A/B/C with rollover. <code>NativeHunter</code>
      (20-step or 500-step deep shell) uses an open discovery prompt unless
      <code>--prompt-mode specialist</code>, deduplicates via live
      <code>FindingsPool</code>, and promotes leads across <code>fast</code> &rarr; <code>standard</code>
      &rarr; <code>deep</code> spend bands.
    </p>
    <p>
      <strong>Adversarial Verify, Stability &amp; Exploit:</strong> Default <code>Validator</code> (v2) uses a
      fresh context and sandbox per finding to score <strong>REAL</strong>, <strong>TRIGGERABLE</strong>,
      <strong>IMPACTFUL</strong>, and <strong>GENERAL</strong>. <code>dynamic_verification.py</code> clamps
      evidence to <code>static_corroboration</code> without a host-observed sanitizer/SEGV crash. Survivors
      feed <code>MechanismStore</code>, <code>VariantLoop</code>, <code>StabilityVerifier</code> (3 containers
      &times; 20/100 runs; a failed build is <code>not_replayed</code>), <code>AgenticExploiter</code>, opt-in
      <code>AutoPatcher</code> (rejects crash-swapping patches, <code>aca6e51</code>, and patches that break
      the project's tests, <code>71b5607</code>), and SHA-3-224 CVD disclosure. Fuzz crashes are saved as
      replayable reproducers (<code>reproducer.py</code>).
    </p>
  </div>
</div>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">Sibling modes</div>
    <p>Campaigns share one <code>FindingsPool</code>. N-day and RevEng are separate pipelines; RevEng runs in its own <code>RevengSandbox</code>.</p>
  </aside>
  <div class="col">
    <h2>Specialized SourceHunt modes</h2>
    <div class="two-col">
      <div class="panel">
        <h3>N-Day &amp; Retro-Hunt</h3>
        <p>
          <code>--nday</code> (<code>nday.py</code>) builds <code>&lt;sha&gt;~1</code> vs. <code>&lt;sha&gt;</code>
          and proves exploits fire only on the vulnerable build; <code>--retro-hunt</code> compiles patch diffs
          into Semgrep sibling rules.
        </p>
      </div>
      <div class="panel">
        <h3>Reverse Engineering (Ghidra)</h3>
        <p>
          <code>--reveng</code> (<code>reveng.py</code>) runs headless Ghidra in a hardened container
          (<code>4986357</code>), lifts C source with an LLM, and validates crashes against the ELF via GDB.
        </p>
      </div>
      <div class="panel">
        <h3>Multi-Repo Campaigns</h3>
        <p>
          <code>clearwing campaign</code> (<code>campaign.py</code>) runs YAML multi-repo hunts with shared
          budget, <code>HistoricalFindingsDB</code>, and diminishing-returns stopping.
        </p>
      </div>
      <div class="panel">
        <h3>Continuous &amp; Recursive</h3>
        <p>
          <code>--watch</code> / <code>--webhook</code> rescan the whole repo on new commits; <code>--github-checks</code>
          posts Check Runs.
          <code>--flow recursive</code> runs a priority-queue fixpoint loop (<code>HuntLedger</code>).
        </p>
      </div>
    </div>
  </div>
</div>
""",
        )
    )

    # PAGE 7: CHAPTER 6 - PROOF-CARRYING SOURCEHUNT ENGINE
    pages.append(
        page_shell(
            7,
            total,
            "Chapter 6 · Proof-Carrying Engine",
            f"""
<h1 class="chapter-title">The Proof-Carrying Engine (<code>--flow proof</code>)</h1>
<p class="chapter-lead">
  Instead of asking one long-context agent to remember an entire codebase, <code>clearwing/sourcehunt/proof/</code>
  externalizes investigation state into typed, append-only artifacts where every confirmed finding must
  survive explicit obligations, policy checks, and independent falsification.
</p>

<div class="band-tight">
  <div class="figure">
    {SVG_PROOF_ENGINE}
    <div class="figure-caption">
      <strong>Figure 4.</strong> The opt-in proof-carrying architecture (<code>proof/engine.py</code>).
      Every record is a frozen <code>StrictModel</code> persisted to fsynced JSONL with SHA-256-derived ids and <code>supersedes</code> revision links.
    </div>
  </div>
</div>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">Fail-closed rule</div>
    <p>C/C++ targets require <code>compile_commands.json</code> and sandboxed Clang. Proof preflight never silently falls back to lexical or legacy mode.</p>
  </aside>
  <div class="col">
    <h2>Extraction, completeness &amp; obligation DAGs</h2>
    <p>
      A run opens with <code>capture_snapshot()</code> recording the commit and a dirty-tree digest.
      <code>FactExtractor</code> runs Clang JSON AST extraction inside a no-network sandbox (rejecting
      <code>-fplugin</code>, <code>@</code> response files, and wrapper flags), 11-language lexical adapters,
      and tree-sitter callgraph/taint as raw facts, never conclusions.
      <code>FactNormalizer</code> normalizes memory accesses, allocations, casts, and guards, which attach
      only within the operation's own function (<code>34dbe25</code>&ndash;<code>3363070</code>).
      <code>FactExtractor</code> emits a <strong>20-key CompletenessManifest</strong> so rules never claim
      absence of guards or paths under partial coverage.
    </p>
    <p>
      Nine deterministic invariant generators (sentinel collisions, allocation bounds, injection, temporal UAF,
      authorization, crypto, parser, state machine, concurrency) plus a 10%-budgeted <code>ExploratoryLane</code>
      instantiate <strong>9 versioned proof plans</strong> inside a cycle-checked <code>ProofGraph</code> DAG.
      Downgrading any assumption or obligation cascades <code>STALE</code> to all transitive dependents.
    </p>
  </div>
</div>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">Key recent files</div>
    <ul>
      <li><code>proof/engine.py</code></li>
      <li><code>proof/certificates.py</code></li>
      <li><code>proof/falsifier.py</code></li>
      <li><code>proof/reuse.py</code></li>
      <li><code>proof/guards.py</code></li>
      <li><code>proof/guard_structure.py</code></li>
      <li><code>ui/proof_explorer.py</code></li>
    </ul>
  </aside>
  <div class="col">
    <h2>Local-first resolution, soundness &amp; certificate reuse</h2>
    <p>
      <code>ActionScheduler</code> selects the highest value-of-information action next: cheap mechanical rules
      run first (27 predicates, cost 1.0), then citation-checked <code>BoundedModelResolver</code> tries
      <code>proof_local</code>. If blocked on missing context, Clearwing expands the packet before escalating
      to <code>proof_frontier</code> (<code>9eabcb6</code>). Runtime evidence comes from sandboxed
      manifest commands (libFuzzer, ASan/UBSan, differential) or, with
      <code>--proof-self-witness</code>, a C heap-write test.
    </p>
    <p>
      Before certification, <code>BoundedFalsifier</code> (<code>proof_falsifier</code>) attempts to construct
      counterexamples. <code>CertificateCompiler</code> enforces <code>EvidencePolicy</code> soundness
      (<code>317fd7d</code>): runtime predicates accept only runtime evidence (never model prose),
      <code>conflicting_evidence</code> emits no supporting claim, and partial falsification cannot certify a
      finding. Only candidates satisfying every mandatory obligation, decisive evidence kind, and full
      falsification earn a <code>FINDING</code> certificate; others emit <code>REJECTION</code> or
      <code>INCOMPLETE</code> with exact unmet obligation IDs.
    </p>
    <div class="note-box">
      <div class="note-box-label">New in 771ba5b &amp; 12af781 · Certificate Reuse &amp; Visual Proof Explorer</div>
      <p>
        Pass <code>--previous-session &lt;dir&gt;</code> (<code>proof/reuse.py</code>) to carry sealed
        <code>FINDING</code> certificates &mdash; and optionally <code>REJECTION</code>s with
        <code>--reuse-rejections</code> &mdash; when tree bytes, engine code, parsers, models, and sandbox
        settings match byte for byte. <code>clearwing visualize --proof &lt;session_dir&gt;</code> shows a session
        in the browser: obligation graphs, packets, and diffs.
      </p>
    </div>
  </div>
</div>
""",
        )
    )

    # PAGE 8: CHAPTER 7 - FINDINGS, REMEDIATION & KNOWLEDGE GRAPH
    pages.append(
        page_shell(
            8,
            total,
            "Chapter 7 · Findings, Remediation & Graph",
            """
<h1 class="chapter-title">Unified Findings, Remediation &amp; Attack-Path Reasoning</h1>
<p class="chapter-lead">
  Three packages turn raw discoveries into durable engineering artifacts: one canonical <code>Finding</code>
  contract, a fail-closed remediation engine that treats model patches as untrusted, and a NetworkX
  knowledge graph that now computes ranked attack paths and blast radius.
</p>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">Evidence contract</div>
    <p>Defined in <code>clearwing/findings/types.py</code>. <code>bump_evidence()</code> upgrades monotonically &mdash; it never silently downgrades proven evidence. Live-target findings use a separate scale in <code>live_checks.py</code>: suspicion, observed, reproduced.</p>
  </aside>
  <div class="col">
    <h2>The 10-rung Evidence Ladder</h2>
    <table class="compact">
      <thead>
        <tr><th class="num">Rank</th><th>EvidenceLevel</th><th>Meaning &amp; pipeline gates</th></tr>
      </thead>
      <tbody>
        <tr><td class="num">0</td><td class="mono">suspicion</td><td>Initial uncorroborated lead or <code>VariantLoop</code> sibling match</td></tr>
        <tr><td class="num">1</td><td class="mono">static_corroboration</td><td>Default adversarial verification threshold; verifier ceiling with no host crash</td></tr>
        <tr><td class="num">2</td><td class="mono">parameter_anomaly</td><td>Cryptographic parameter weakness observed</td></tr>
        <tr><td class="num">3</td><td class="mono">timing_confirmed</td><td>Statistical timing side-channel confirmed via Welch t-test</td></tr>
        <tr><td class="num">4</td><td class="mono">crash_reproduced</td><td>Host-observed sanitizer/SEGV crash; gate for <code>AgenticExploiter</code> &amp; <code>StabilityVerifier</code></td></tr>
        <tr><td class="num">5</td><td class="mono">root_cause_explained</td><td>Gate for <code>AutoPatcher</code> (critical/high), <code>DisclosureGenerator</code>, and SHA-3 commits</td></tr>
        <tr><td class="num">6</td><td class="mono">assumption_broken</td><td>Cryptographic or protocol invariant disproven</td></tr>
        <tr><td class="num">7</td><td class="mono">exploit_demonstrated</td><td>Working exploit proven by <code>Exploiter</code> or <code>ElaborationAgent</code></td></tr>
        <tr><td class="num">8</td><td class="mono">key_material_recovered</td><td>Secret or key material extracted during crypto assessment</td></tr>
        <tr><td class="num">9</td><td class="mono">patch_validated</td><td>Patch applied, rebuilt, PoC replayed clean via <code>PocRunner</code>, and project tests still pass</td></tr>
      </tbody>
    </table>
  </div>
</div>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">Remediation files</div>
    <ul>
      <li><code>policy.py</code></li>
      <li><code>workflow.py</code></li>
      <li><code>transaction.py</code></li>
      <li><code>store.py</code></li>
      <li><code>panel.py</code></li>
    </ul>
  </aside>
  <div class="col">
    <h2>Policy-gated remediation (<code>clearwing/remediation/</code>)</h2>
    <p>
      Host-owned <code>RemediationPolicy</code> &mdash; never the LLM &mdash; decides whether a finding may be
      patched. It enforces severity, verification, evidence rank, forbidden paths (<code>.git/**</code>,
      <code>.github/workflows/**</code>), hunk-based diff parsing (<code>79057e1</code>), file/line caps, and
      a host kill switch (<code>CLEARWING_REMEDIATION_DISABLED</code> or <code>.clearwing-remediation-off</code>)
      checked before generation, after diff parsing, and immediately before mutation.
    </p>
    <p>
      In <code>report-only</code> mode, target checkouts stay untouched. In <code>apply</code> mode,
      <code>RemediationStore</code> encrypts pre-apply bytes into <code>ArtifactStore</code>
      (AES-256-GCM), <code>PatchTransaction</code> runs <code>git apply --check</code> + <code>git apply</code>,
      opt-in <code>SandboxPatchValidator</code> replays the PoC in a no-network container once it has
      crashed the unpatched source, and a concurrent
      <strong>3-persona panel</strong> (<code>security_architect</code>, <code>penetration_tester</code>,
      <code>regression_reviewer</code>) scores four weighted gates (<code>0.35 / 0.30 / 0.20 / 0.15</code>;
      pass threshold <code>0.80</code>). A failed validation rolls the patch back by default; rollback refuses
      if the file changed after the apply.
    </p>
  </div>
</div>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">Graph &amp; report files</div>
    <ul>
      <li><code>data/knowledge/graph.py</code></li>
      <li><code>data/knowledge/reasoner.py</code></li>
      <li><code>reporting/safety.py</code></li>
    </ul>
  </aside>
  <div class="col">
    <h2>KnowledgeGraph attack-path ranking &amp; boundary safety</h2>
    <p>
      <code>KnowledgeGraph</code> persists a 19-entity, 21-relationship NetworkX <code>DiGraph</code> spanning
      pentest hosts, source files, crypto keys, and ASM assets. <code>GraphReasoner</code>
      (<code>reasoner.py</code>, <code>84f4f87</code>) adds Yen&rsquo;s shortest-path ranking with integer hop
      costs weighted by CISA KEV, CVSS, and EPSS, powering <code>"attack paths from A to B"</code> and
      <code>"blast radius of A"</code> inside <code>query_knowledge_graph</code>. Pentest and SourceHunt
      reports (text, JSON, HTML, Markdown, SARIF, and D3 attack graphs) pass through <code>reporting/safety.py</code>
      for secret/PII redaction and Markdown injection neutralization; the headless <code>ci</code> SARIF writer
      (<code>runners/cicd/sarif.py</code>) does not call it.
    </p>
  </div>
</div>
""",
        )
    )

    # PAGE 9: CHAPTER 8 - SAFETY, SANDBOXES, OBSERVABILITY & EVALS
    pages.append(
        page_shell(
            9,
            total,
            "Chapter 8 · Safety, Sandboxes & Evals",
            """
<h1 class="chapter-title">Safety, Multi-Backend Sandboxes, Observability &amp; Evals</h1>
<p class="chapter-lead">
  Security tools run untrusted target inputs and untrusted build scripts by definition. Clearwing separates
  prompt/command guardrails, container isolation, cost telemetry, and empirical benchmarks into clean,
  independently testable layers.
</p>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">Safety layer</div>
    <ul>
      <li><code>safety/guardrails/</code></li>
      <li><code>safety/audit/logger.py</code></li>
      <li><code>safety/auth/config.py</code></li>
      <li><code>safety/scoring/cvss.py</code></li>
    </ul>
  </aside>
  <div class="col">
    <h2>Guardrails, audit trails &amp; CVSS scoring</h2>
    <p>
      <code>InputGuardrail</code> scans scanner outputs for 60 prompt-injection patterns after Unicode
      homograph normalization and recursive base64 decoding (depth 2). <code>OutputGuardrail</code> screens
      shell commands with 40 dangerous-command regexes plus a <code>shlex</code> parser that catches split,
      quoted, or chained recursive <code>rm</code> against <code>/</code> or <code>~</code>; critical/high
      rejections now hard-block tool execution. <code>AuditLogger</code> records append-only JSONL per session
      under <code>~/.clearwing/audit/{session}/</code> including per-call USD costs (<code>55c08d7</code>) and
      human approval decisions (<code>b44a27d</code>).
    </p>
  </div>
</div>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">sandbox/ contract</div>
    <ul>
      <li><code>backend.py</code></li>
      <li><code>container.py</code></li>
      <li><code>seccomp_profiles.py</code></li>
      <li><code>rpc_backend.py</code></li>
      <li><code>kubernetes.py</code></li>
      <li><code>offline_bundle.py</code></li>
    </ul>
  </aside>
  <div class="col">
    <h2>Three isolated sandbox backends vs. Kali attack container</h2>
    <p>
      <code>sandbox/backend.py</code> decouples logical build requirements (<code>SandboxEnvironmentSpec</code>
      profiles like <code>c-cpp</code>, <code>rust</code>, <code>go</code>, <code>python</code> + capability
      codes) from three runtime providers selected via <code>sandbox_backend_from_env()</code>:
    </p>
    <ul class="prose-list">
      <li><strong>Docker (default):</strong> <code>network_mode="none"</code>, <code>cap_drop=["ALL"]</code>,
        <code>pids_limit=512</code>, <strong>default-deny seccomp profiles</strong> (<code>aa6d24a</code>),
        fail-closed gVisor enhanced isolation (<code>669bb26</code>), read-only <code>/workspace</code> +
        writable <code>/scratch</code>, base-image digest pinning (<code>prestage</code>), and verified
        air-gapped offline bundles (<code>3246cea</code>, <code>a01ef9f</code>).</li>
      <li><strong>External JSON-RPC (<code>CLEARWING_SANDBOX_ENDPOINT</code>):</strong> Newline-delimited
        JSON-RPC 2.0 over <code>unix://</code> or inherited <code>fd://N</code> socketpair (16 MiB frame cap).</li>
      <li><strong>Kubernetes (<code>CLEARWING_SANDBOX_BACKEND=kubernetes</code>):</strong> Short-lived pods
        with no host mounts, no service-account token, and <code>allow_privilege_escalation=False</code>.</li>
    </ul>
    <p>
      By design, <code>clearwing-kali</code> (<code>agent/tools/ops/kali_docker_tool.py</code>) sits outside
      <code>clearwing/sandbox/</code> because offensive pentesting needs network access; it still drops
      privilege escalation (<code>c0cdfdc</code>) and gates execution behind <code>interrupt()</code>.
    </p>
  </div>
</div>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">Telemetry &amp; proofs</div>
    <ul>
      <li><code>observability/otel.py</code></li>
      <li><code>runners/cicd/</code></li>
      <li><code>bench/ossfuzz.py</code></li>
      <li><code>eval/sourcehunt.py</code></li>
      <li><code>evaluations/</code></li>
    </ul>
  </aside>
  <div class="col">
    <h2>Observability, runners, benchmarks &amp; the 220-file test suite</h2>
    <div class="two-col">
      <div class="panel">
        <h3>Observability &amp; Runners</h3>
        <p>
          <code>observability/otel.py</code> exports privacy-safe OpenTelemetry + OpenInference LLM spans
          (inputs/outputs hidden unless opted in) with Arize Phoenix aliases; <code>observability/metrics.py</code> formats Prometheus metrics.
          <code>runners/</code> provides headless <code>CICDRunner</code> + SARIF v2.1.0, tiered
          <code>ParallelExecutor</code>, and checkpointed DAG <code>WorkflowEngine</code>.
        </p>
      </div>
      <div class="panel">
        <h3>Benchmarks, Evals &amp; Tests</h3>
        <p>
          <code>bench/ossfuzz.py</code> grades crashes on a 5-tier sandboxed severity ladder
          (<code>b1ba7d7</code>). <code>eval/</code> runs A/B preprocessing comparisons, Phase-0 paired
          ablations, and counterfactual proof cutover gates (<code>clearwing eval sourcehunt-cutover</code>,
          <code>6fce853</code>). <code>tests/</code> holds <strong>220 test files</strong> (63,173 LOC).
        </p>
      </div>
    </div>
  </div>
</div>
""",
        )
    )

    # PAGE 10: CHAPTER 9 - COMPLETE PACKAGE ATLAS
    pkg_rows = [
        ("sourcehunt", 95, 39947, "runner.py, proof/engine.py", "6-stage hunter, N-day, RevEng, campaigns, proof engine"),
        ("agent", 75, 16081, "runtime.py, operator.py", "NativeAgentGraph ReAct, OperatorAgent, 161 tools"),
        ("ui", 47, 9532, "cli.py, tui/, web/app.py", "25 CLI commands, Rich panel, TUI, Web + Proof UI"),
        ("providers", 10, 4018, "manager.py, router.py", "15 presets, 5-tier cascade, 6 roles, adaptive router"),
        ("sandbox", 13, 3635, "backend.py, container.py", "Docker (seccomp/gVisor), RPC, K8s, offline bundles"),
        ("llm", 6, 3037, "native.py, budget.py", "Rust genai-pyo3 async client, SpendLedger, JSON"),
        ("eval", 5, 2288, "sourcehunt.py, proof_flow.py", "A/B preprocessing, Phase-0 ablations, cutover CLI"),
        ("data", 12, 1705, "knowledge/graph.py, reasoner.py", "SQLite DB, NetworkX KnowledgeGraph + GraphReasoner"),
        ("remediation", 8, 1405, "policy.py, workflow.py", "Host-gated fixes, kill switch, git apply + 3-LLM panel"),
        ("safety", 13, 1336, "guardrails/, audit/logger.py", "Input/output guardrails, JSONL audit, auth, CVSS 3.1"),
        ("exploitation", 14, 1227, "exploiters/, payloads/", "Metasploit RPC, async crackers, 90 payloads, C2"),
        ("runners", 8, 1121, "cicd/runner.py, parallel/", "Headless CI/CD + SARIF v2.1.0, Parallel, DAG flows"),
        ("bench", 5, 1103, "ossfuzz.py, crash_classifier.py", "OSS-Fuzz 5-tier sandboxed crash ladder & compare"),
        ("core", 11, 1053, "config.py, events.py", "Config precedence, CoreEngine, 23-event bus, skills"),
        ("asm", 10, 1002, "discovery.py, monitor.py", "Passive external discovery, SQLite deltas, KEV/EPSS"),
        ("analysis", 3, 970, "source_analyzer.py, taint", "8-language regex + Python AST scanner & taint"),
        ("observability", 6, 827, "otel.py, telemetry.py", "OpenTelemetry + OpenInference spans, CostTracker"),
        ("findings", 3, 821, "types.py, live_checks.py", "Canonical Finding, 10-rung ladder, live HTTP checks"),
        ("reporting", 5, 755, "report_generator.py, safety.py", "Text/JSON/HTML/MD reports, D3 graph, PII redaction"),
        ("scanning", 6, 649, "port_scanner.py, ot_scanner.py", "libpnet-pyo3 SYN/OS scan, banners, NVD, 6 ICS/OT"),
        ("crypto", 3, 436, "srp.py, stats.py", "Pure-Python SRP-6a, 1Password 2SKD, Welch t-test"),
        ("mcp", 3, 301, "server.py, client.py", "JSON-RPC 2.0 stdio MCP server (131 tools) & client"),
    ]
    max_loc = 39947
    atlas_rows_html = []
    for pkg, files, loc, entry, desc in pkg_rows:
        pct = max(3, round(100 * loc / max_loc))
        atlas_rows_html.append(
            f'<tr>'
            f'<td class="mono">{pkg}/</td>'
            f'<td class="num">{files}</td>'
            f'<td class="num">{loc:,}</td>'
            f'<td><span class="bar-track"><span class="bar-fill" style="width:{pct}%"></span></span></td>'
            f'<td class="mono" style="color:#C6BCDF;font-size:6.55pt">{entry}</td>'
            f'<td class="muted">{desc}</td>'
            f'</tr>'
        )
    atlas_tbody = "\n".join(atlas_rows_html)

    pages.append(
        page_shell(
            10,
            total,
            "Chapter 9 · Package Atlas",
            f"""
<h1 class="chapter-title">Complete Package Atlas (All 22 Packages)</h1>
<p class="chapter-lead">
  Every package under <code>clearwing/</code> ordered by non-blank line count at commit <code>1197e63</code>.
  Two root modules (<code>__init__.py</code> and <code>capabilities.py</code>, 85 LOC) bring the total to
  <strong>363 Python files</strong> and <strong>93,334 lines</strong>.
</p>

<div class="band-tight">
  <table class="atlas">
    <thead>
      <tr>
        <th>Package</th>
        <th class="num">Files</th>
        <th class="num">LOC</th>
        <th>Scale</th>
        <th>Start here</th>
        <th>Responsibility</th>
      </tr>
    </thead>
    <tbody>
      {atlas_tbody}
    </tbody>
  </table>
</div>

<div class="note-box" style="margin-top:6pt">
  <div class="note-box-label">Beyond clearwing/</div>
  <p>
    <code>tests/</code> contains 220 Python files (63,173 LOC) led by 55+ SourceHunt and proof suites.
    <code>evaluations/</code> holds 19 CVE benchmark scripts, FFmpeg counterfactual manifests, a blind-checkout
    helper, and an 18-CVE scoreboard. <code>projects/1password/</code> archives the CTF runbook, engagement
    log, and reference white-paper chapters that drove the <code>crypto/</code> and <code>recon/</code> tool suites.
  </p>
</div>
""",
        )
    )

    # PAGE 11: CHAPTER 10 - CLI REFERENCE
    pages.append(
        page_shell(
            11,
            total,
            "Chapter 10 · CLI Reference",
            """
<h1 class="chapter-title">Complete CLI Reference (All 25 Subcommands)</h1>
<p class="chapter-lead">
  Every subcommand registered in <code>clearwing/ui/commands/__init__.py</code>, grouped by operational
  workflow so you can reach for the right command immediately.
</p>

<div class="cli-group-head">Setup, Configuration &amp; Inspection</div>
<table class="cli-table">
  <thead><tr><th style="width:0.95in">Command</th><th style="width:1.68in">Aliases &amp; Key Flags</th><th>What it does</th></tr></thead>
  <tbody>
    <tr><td class="mono">setup</td><td class="mono">init, --provider</td><td>Interactive wizard for API keys, PKCE OAuth, local LLMs, and roles (<code>~/.clearwing/config.yaml</code>)</td></tr>
    <tr><td class="mono">doctor</td><td class="mono">--json, --skip-llm-invoke</td><td>Checks Python, credentials + live <code>PONG</code>, Docker daemon, CLI tools, optional extras, network</td></tr>
    <tr><td class="mono">config</td><td class="mono">--set, --show-provider</td><td>Inspects or updates dot-path YAML settings and prints the resolved LLM endpoint</td></tr>
    <tr><td class="mono">models</td><td class="mono">--list-providers, --task</td><td>Previews vendor-neutral model role resolution, failover chains, and inference validation</td></tr>
    <tr><td class="mono">prestage</td><td class="mono">preload-images, --export</td><td>Digest-pins sandbox base images and exports/imports checksummed air-gapped bundles</td></tr>
  </tbody>
</table>

<div class="cli-group-head">Interactive, Autonomous &amp; External Pentesting</div>
<table class="cli-table">
  <thead><tr><th style="width:0.95in">Command</th><th style="width:1.68in">Aliases &amp; Key Flags</th><th>What it does</th></tr></thead>
  <tbody>
    <tr><td class="mono">interactive</td><td class="mono">TUI (default), --no-tui</td><td>Interactive ReAct pentest chat in Textual TUI or Rich REPL with resume and cost cap</td></tr>
    <tr><td class="mono">operate</td><td class="mono">--mission, --machine-fd</td><td>Autonomous supervisor loop (<code>OperatorAgent</code>) with read-only scan auto-approval</td></tr>
    <tr><td class="mono">scan</td><td class="mono">-p, -s, -e, -f</td><td>Classic <code>CoreEngine</code> port, service, OS, vulnerability scan, and optional exploitation</td></tr>
    <tr><td class="mono">asm</td><td class="mono">scan, monitor, sweep, list</td><td>Passive-first external asset discovery, SQLite delta monitoring, sweeps, KEV/EPSS triage</td></tr>
    <tr><td class="mono">webui</td><td class="mono">--host, --port 8899</td><td>Starts FastAPI + WebSocket SPA console (with Proof Explorer tab and API-key protection)</td></tr>
  </tbody>
</table>

<div class="cli-group-head">SourceHunt, Campaigns, Remediation &amp; Disclosure</div>
<table class="cli-table">
  <thead><tr><th style="width:0.95in">Command</th><th style="width:1.68in">Aliases &amp; Key Flags</th><th>What it does</th></tr></thead>
  <tbody>
    <tr><td class="mono">sourcehunt</td><td class="mono">--flow legacy|proof|recursive</td><td>Dual-engine hunter: <code>--nday</code>, <code>--reveng</code>, <code>--retro-hunt</code>, <code>--previous-session</code>, <code>--watch</code></td></tr>
    <tr><td class="mono">campaign</td><td class="mono">run, status, pause, resume</td><td>Multi-repo SourceHunt orchestration from YAML with shared findings pool and global budget</td></tr>
    <tr><td class="mono">remediate</td><td class="mono">run, validate, policy-init</td><td>Policy-gated fix DTOs, report-only or transactional <code>git apply</code>, rollback, 3-LLM panel</td></tr>
    <tr><td class="mono">disclose</td><td class="mono">queue, review, send, verify</td><td>Human-in-the-loop 90-day CVD workflow, MITRE/HackerOne templates, SHA-3 commitments</td></tr>
  </tbody>
</table>

<div class="cli-group-head">CI/CD, Automation, Benchmarks &amp; Visualization</div>
<table class="cli-table">
  <thead><tr><th style="width:0.95in">Command</th><th style="width:1.68in">Aliases &amp; Key Flags</th><th>What it does</th></tr></thead>
  <tbody>
    <tr><td class="mono">ci</td><td class="mono">--output json|sarif</td><td>Headless non-interactive pentest scan with cost/time limits and severity exit codes (0/1/2)</td></tr>
    <tr><td class="mono">parallel</td><td class="mono">--targets, --max-parallel</td><td>Concurrent multi-target scans via <code>ParallelExecutor</code></td></tr>
    <tr><td class="mono">mcp</td><td class="mono">stdio</td><td>Runs JSON-RPC 2.0 MCP server exposing Clearwing tools to external agents and IDEs</td></tr>
    <tr><td class="mono">tool</td><td class="mono">catalog, call NAME</td><td>Prints tool JSON schemas or invokes any registered agent tool directly</td></tr>
    <tr><td class="mono">bench</td><td class="mono">ossfuzz, compare</td><td>Runs OSS-Fuzz 5-tier sandboxed crash benchmark and diffs result JSON files</td></tr>
    <tr><td class="mono">eval</td><td class="mono">preprocessing, sourcehunt-*</td><td>A/B preprocessing eval, Phase-0 ablations, calibration, counterfactuals, <code>sourcehunt-cutover</code></td></tr>
    <tr><td class="mono">visualize</td><td class="mono">--proof, vis-network</td><td>Renders dark-mode callgraphs OR self-contained Proof Explorer HTML from a proof session</td></tr>
    <tr><td class="mono">graph</td><td class="mono">D3.js v7</td><td>Renders interactive HTML attack graph from <code>~/.clearwing/knowledge_graph.json</code></td></tr>
    <tr><td class="mono">sessions</td><td class="mono">--target</td><td>Lists past interactive sessions, costs, and captured flags from <code>SessionStore</code></td></tr>
    <tr><td class="mono">history</td><td class="mono">target filter</td><td>Queries SQLite scan history from <code>clearwing.db</code></td></tr>
    <tr><td class="mono">report</td><td class="mono">-f, -o</td><td>Renders a target&rsquo;s stored scan results from SQLite as text, JSON, HTML, or Markdown</td></tr>
  </tbody>
</table>
""",
        )
    )

    # PAGE 12: CHAPTER 11 - DAY-ONE RUNBOOK & HONEST SHARP EDGES
    pages.append(
        page_shell(
            12,
            total,
            "Chapter 11 · Day-One Runbook & Caveats",
            """
<h1 class="chapter-title">Day-One Runbook &amp; Honest Sharp Edges</h1>
<p class="chapter-lead">
  Everything you need to install Clearwing, run the verification gates, explore a live session, and avoid
  the handful of known rough edges in the repository today.
</p>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">Install &amp; check</div>
    <p><code>uv sync</code> is strongly recommended because <code>uv.lock</code> pins the pre-release <code>genai-pyo3</code> build that <code>pyproject.toml</code> requires.</p>
  </aside>
  <div class="col">
    <h2>Getting running in five minutes</h2>
<pre><code><span class="cmd-comment"># 1. Install locked env (Windows native: add --no-install-package libpnet-pyo3)</span>
<span class="cmd-accent">uv</span> sync --all-extras

<span class="cmd-comment"># 2. Configure an LLM provider and verify your environment</span>
<span class="cmd-accent">clearwing</span> setup
<span class="cmd-accent">clearwing</span> doctor --skip-llm-invoke

<span class="cmd-comment"># 3. Run the repo quality gates (lint, scoped typed-core mypy, and pytest)</span>
<span class="cmd-accent">ruff</span> check clearwing/
<span class="cmd-accent">make</span> type   <span class="cmd-comment"># scoped mypy gate (MYPY_SCOPE in Makefile)</span>
<span class="cmd-accent">python</span> -m pytest tests/ -q

<span class="cmd-comment"># 4. Inspect a proof session in the bundled Proof Explorer fixture</span>
<span class="cmd-accent">clearwing</span> visualize --proof tests/fixtures/proof_explorer/session --no-open</code></pre>
  </div>
</div>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">Platform notes</div>
    <p><code>libpnet-pyo3</code> ships Linux and macOS wheels; on Windows, run <code>pytest</code> and Docker-backed sandboxes inside WSL Ubuntu.</p>
  </aside>
  <div class="col">
    <h2>Sharp edges a teammate would tell you on Day 1</h2>
    <table class="compact">
      <thead>
        <tr><th style="width:1.45in">Area</th><th>What to watch out for</th></tr>
      </thead>
      <tbody>
        <tr>
          <td class="mono">Older docs drift</td>
          <td>The code registers 134 built-in + 27 hunt tools (161); check any other tool count against <code>get_all_tools()</code>. <code>mkdocs.yml</code> still says &ldquo;built on LangGraph&rdquo;, and <code>docs/index.md</code> links to <code>1password_ctf.md</code> instead of <code>projects/1password/1password_ctf.md</code>.</td>
        </tr>
        <tr>
          <td class="mono">Specialists</td>
          <td><code>agent/specialists/planner_agent.py</code> and <code>blue_agent.py</code> still call <code>self.llm.invoke(...)</code>, while <code>_create_llm()</code> returns <code>AsyncLLMClient</code> (<code>chat</code>/<code>achat</code>/<code>aask_text</code>).</td>
        </tr>
        <tr>
          <td class="mono">Packaging</td>
          <td><code>pyproject.toml</code> declares <code>reportlab&gt;=4.0.0</code> with no PDF generator inside <code>clearwing/reporting/</code>, and omits <code>core/skills/crypto/*.md</code> from <code>package-data</code>.</td>
        </tr>
        <tr>
          <td class="mono">Stubbed modules</td>
          <td><code>PrivilegeEscalator._execute_command</code> and two CVEs in <code>rce_exploits.py</code> (SMB/RDP) remain stubs; Shodan/Censys enrichment is named in <code>discovery_tools.py</code> but not implemented. The <code>start_wargame_simulation</code> tool only reports <code>not_implemented</code>. <code>PayloadCorpus</code> and <code>PayloadEncoder</code> have no internal callers, and <code>OTScanner</code> is omitted from <code>scanning/__init__.py</code>.</td>
        </tr>
        <tr>
          <td class="mono">Web UI auth</td>
          <td><code>clearwing webui</code> refuses the operator, session, disclosure, and ASM routes and <code>/ws/agent</code> unless <code>CLEARWING_WEB_API_KEY</code> is set (health and metrics stay open); browsers authenticate via the initial WebSocket message frame (<code>c3f7e51</code>).</td>
        </tr>
      </tbody>
    </table>
  </div>
</div>

<div class="editorial">
  <aside class="rail">
    <div class="rail-title">Repo rules</div>
    <p>See <code>AGENTS.md</code> and <code>CLAUDE.md</code> at the repo root before opening any PR.</p>
  </aside>
  <div class="col">
    <h2>Repository working conventions</h2>
    <p>
      <code>AGENTS.md</code> and <code>CLAUDE.md</code> set the rules: <strong>never add AI attribution</strong>
      to commits, pull requests, comments, docs, or release notes, and run the conflict and architecture check
      (<code>$check-pr-conflicts</code>) before opening a pull request. <code>make type</code> checks six paths
      (<code>findings</code>, <code>sourcehunt</code>, <code>remediation</code>, <code>capabilities.py</code>,
      <code>agent/tools</code>, <code>core</code>); the CI mypy step leaves out <code>remediation</code>. For
      deeper per-file details, open
      <code>docs/research/clearwing-codebase-guide.md</code> right beside this PDF.
    </p>
  </div>
</div>
""",
        )
    )

    return "\n".join(pages)


def main() -> None:
    font_css = build_font_css()
    body = build_pages()
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Clearwing Onboarding Guide</title>
<style>
{font_css}
{CSS}
</style>
</head>
<body>
{body}
</body>
</html>
"""
    PDF_OUT.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        html_path = pathlib.Path(tmp) / "clearwing-onboarding-guide.html"
        html_path.write_text(html, encoding="utf-8")
        cmd = [
            find_chrome(),
            "--headless=new",
            "--disable-gpu",
            "--no-pdf-header-footer",
            f"--print-to-pdf={PDF_OUT}",
            html_path.as_uri(),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(res.stdout, res.stderr, file=sys.stderr)
        sys.exit(res.returncode)
    print(f"Rendered PDF: {PDF_OUT} ({PDF_OUT.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
