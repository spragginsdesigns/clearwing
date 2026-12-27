"""A saved, replayable crash.

A finding's ``poc`` text is piped into a binary built from the finding's file
alone. That only works when the file is a whole program that reads stdin. A
crash found by fuzzing a library function has neither: it needs the harness
that called the function and the exact bytes that crashed it.

A reproducer keeps those three things together, as plain JSON on the finding:

    harness_source  the libFuzzer harness that reached the crash
    target_file     the repo-relative source file linked with the harness
    input_b64       the crashing input, base64 because it is arbitrary bytes
    sha256          checksum of the three, so an altered copy is not replayed

PocRunner rebuilds the harness against the (possibly patched) target file and
runs it on the input, so the stability check and every patch gate replay the
crash that was really observed.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import re
from collections.abc import Mapping, MutableMapping
from typing import Any

from .paths import safe_repo_relative_path

logger = logging.getLogger(__name__)

REPRODUCER_KEY = "reproducer"


def make_reproducer(harness_source: str, target_file: str, crash_input: bytes) -> dict | None:
    """Return a reproducer, or None when a part of it is missing.

    An empty input is treated as missing: it is also what a failed read of the
    saved input looks like, and replaying the wrong input proves nothing.
    """
    target = safe_repo_relative_path(target_file)
    if not harness_source.strip() or target is None or not crash_input:
        return None
    return {
        "harness_source": harness_source,
        "target_file": target,
        "input_b64": base64.b64encode(crash_input).decode("ascii"),
        "sha256": _checksum(harness_source, target, crash_input),
    }


def _checksum(harness_source: str, target_file: str, crash_input: bytes) -> str:
    parts = (harness_source.encode("utf-8"), target_file.encode("utf-8"), crash_input)
    return hashlib.sha256(b"\0".join(parts)).hexdigest()


def reproducer_for(finding: Mapping[str, Any] | Any) -> dict | None:
    """Return the finding's reproducer if it can be replayed for this finding.

    A reproducer for a different file is ignored: it is a crash, but not
    evidence for this finding.
    """
    candidate = finding.get(REPRODUCER_KEY)
    if candidate is None:
        # findings.json writes a Finding's fields as they are stored, so in a
        # finding loaded back from disk the reproducer is under "extra".
        extra = finding.get("extra")
        if isinstance(extra, Mapping):
            candidate = extra.get(REPRODUCER_KEY)
    if not isinstance(candidate, dict):
        return None
    harness = candidate.get("harness_source")
    target = candidate.get("target_file")
    if not isinstance(harness, str) or not harness.strip() or not isinstance(target, str):
        return None
    if target != safe_repo_relative_path(finding.get("file") or ""):
        return None
    crash_input = crash_input_of(candidate)
    if not crash_input:
        return None
    # A written report has secret-looking text replaced. If that touched the
    # harness, what is on disk is no longer the program that crashed.
    if candidate.get("sha256") != _checksum(harness, target, crash_input):
        logger.warning("Reproducer for %s was changed after it was saved", target)
        return None
    return candidate


def replace_poc(finding: MutableMapping[str, Any] | Any, poc: str) -> None:
    """Give the finding a new PoC input, in its reproducer too if it has one.

    PocRunner replays the reproducer and ignores ``poc`` when both are there, so
    changing ``poc`` alone would keep replaying the old input. The harness is
    kept: it is what lets a library function be reached at all.
    """
    reproducer = reproducer_for(finding)
    finding["poc"] = poc
    if reproducer is not None:
        finding[REPRODUCER_KEY] = make_reproducer(
            reproducer["harness_source"],
            reproducer["target_file"],
            poc.encode("utf-8", "replace"),
        )


def crash_input_of(reproducer: Mapping[str, Any]) -> bytes:
    """Decode the saved input; empty when it is missing or not valid base64."""
    try:
        return base64.b64decode(reproducer.get("input_b64") or "", validate=True)
    except (binascii.Error, ValueError, TypeError):
        return b""


def read_crash_input(sandbox: Any, fuzzer_output: str, artifact_prefix: str) -> bytes:
    """Read back the crashing input that libFuzzer says it saved."""
    # Imported here because clearwing.bench.replay imports this package.
    from clearwing.bench.replay import read_input_file

    # libFuzzer names the file after the kind of failure and the input's SHA-1.
    saved = re.findall(
        re.escape(artifact_prefix) + r"(?:crash|leak|oom|timeout)-[0-9a-f]{40}", fuzzer_output
    )
    if not saved:
        logger.warning("libFuzzer reported a crash but saved no input")
        return b""
    try:
        return read_input_file(sandbox, saved[-1])
    except Exception as e:
        # The report is still worth keeping without the input.
        logger.warning("Could not read crash input %s: %s", saved[-1], e)
        return b""
