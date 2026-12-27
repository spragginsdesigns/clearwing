# Guide generators

Two of the documents under `docs/research/` are built by the scripts here, so
that a correction is a text edit and a rebuild, not a hand edit of the output.

| Script | Writes | Needs |
| --- | --- | --- |
| `build_onboarding_pdf.py` | `docs/research/clearwing-onboarding-guide.pdf` | Python 3.10+, Chrome or Chromium |
| `build_architecture_html.py` | `docs/research/clearwing-architecture-2026-12-24.report.html` | Python 3.10+ |

Run either from any folder:

```
python scripts/docs/build_onboarding_pdf.py
python scripts/docs/build_architecture_html.py
```

The PDF is printed with headless Chrome. Set `CHROME_BIN` when Chrome is not
in a standard location. Neither script installs anything or uses the network.

## Architecture guide snapshots

The HTML builder resolves `origin/main` once and reads that commit's Git blobs.
Fetch the fork first for a current manual build. To reproduce a specific
revision without touching the published file, run
`python scripts/docs/build_architecture_html.py --ref <sha> --output preview.html`.
The snapshot link is pinned to the measured commit. The separate latest link
follows the fork's main branch.

- Modules and test files count all tracked Python files under `clearwing/`
  and `tests/`, including empty files and test helpers. Lines include comments,
  blanks and a final line without a newline.
- Packages group Python files by top-level source directory. Root modules
  contribute to the total only.
- Tools count static declarations, including repeated names. CLI commands
  count entries in `ALL_COMMANDS`, excluding aliases. The builder parses
  source without importing the application.
- The cards, related tab counts, package sizes and CLI filters use the same
  snapshot. Descriptions, approval counts and examples still need editorial
  review. New entries without descriptions are marked for review.

The PDF remains manually maintained and counts only non-blank lines.

## Fonts

`fonts.css` holds the three typefaces both documents embed, as base64
`@font-face` rules, so the outputs render the same on any machine with no
download: Newsreader, Inter and JetBrains Mono. All three are published under
the SIL Open Font License 1.1, which permits embedding and redistribution.

The HTML builder embeds `guide-icons.svg` with its asset sources and licenses.
