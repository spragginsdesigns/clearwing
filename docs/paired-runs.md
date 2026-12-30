# Compare saved toy benchmark runs

Run `python -m clearwing.eval.paired_runs BEFORE AFTER` from an installed checkout.
Each argument is an extracted package directory. The default compares the fork in
both packages. Add `--arm original` to compare the original instead.

The command reads the frozen trial format used by the 48-case comparison.
It expects `labels.json`, `records/setup.json` and one
`records/<arm>-<case>.json` per ordered case. It reads no raw model answers.
It makes no provider requests and runs no programs from the packages.

The JSON output counts **session status** separately from the **first response**.
A completed session can have an invalid response. A filtered list contains
proposals that did not survive review. An explicit empty list is a decision.
Missing proposals, an empty response, no call and an unrecorded outcome remain
distinct. None of these counts establishes that an input was safe.

Exit 0 means the saved settings match except for revision IDs and the selected
receipts passed the consistency checks. Exit 2 means the input is unreadable,
incomplete or incomparable. The command checks the manifest hash, order, per-case
source hashes, grades, call counts and budget limits. It cannot authenticate a
package or guarantee identical prompt bytes or deterministic replies.
