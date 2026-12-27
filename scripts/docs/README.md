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

## The text is typed by hand

Every sentence and every number in both documents is written in the script as
a string. Nothing is counted from the code at build time. After changing the
code that a document describes, check the affected claims against the commit
named in the document's footer, and move that commit forward when you do.

The two documents count lines differently: the PDF counts non-blank lines
(`git grep -c -E '\S' <commit> -- 'clearwing/*.py'`) and the HTML report counts
all lines (`git grep -c '' <commit> -- 'clearwing/*.py'`).

## Fonts

`fonts.css` holds the three typefaces both documents embed, as base64
`@font-face` rules, so the outputs render the same on any machine with no
download: Newsreader, Inter and JetBrains Mono. All three are published under
the SIL Open Font License 1.1, which permits embedding and redistribution.
