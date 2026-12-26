"""Reproducible repository snapshot capture."""

from __future__ import annotations

import hashlib
import os
import platform
import subprocess
from pathlib import Path
from typing import Any

from clearwing import __version__

from .models import RepositorySnapshot


class SnapshotError(RuntimeError):
    """Raised when a proof run cannot establish repository identity."""


def capture_snapshot(
    repo_path: str | Path,
    *,
    repo_url: str = "",
    build_configuration: str = "default",
    compiler: str = "",
    feature_flags: dict[str, Any] | None = None,
    tool_versions: dict[str, str] | None = None,
) -> RepositorySnapshot:
    """Capture commit, dirty tree, build scope, and toolchain identity."""

    root = Path(repo_path).expanduser().resolve()
    if not root.is_dir():
        raise SnapshotError(f"Repository path does not exist: {root}")

    commit_result = _git(root, "rev-parse", "HEAD", required=False)
    assert isinstance(commit_result, str)
    commit = commit_result.strip()
    if not repo_url:
        repo_result = _git(
            root,
            "remote",
            "get-url",
            "origin",
            required=False,
        )
        assert isinstance(repo_result, str)
        repo_url = repo_result.strip()

    versions = {
        "clearwing": __version__,
        "python": platform.python_version(),
        "platform": platform.platform(),
    }
    versions.update(tool_versions or {})

    return RepositorySnapshot(
        repo_path=str(root),
        repo_url=repo_url,
        commit=commit,
        dirty_tree_digest=_dirty_tree_digest(root),
        build_configuration=build_configuration,
        compiler=compiler,
        feature_flags=feature_flags or {},
        tool_versions=versions,
    )


def _dirty_tree_digest(root: Path) -> str | None:
    status = _git(
        root,
        "status",
        "--porcelain=v1",
        "-z",
        "--untracked-files=all",
        required=False,
        text=False,
    )
    assert isinstance(status, bytes)
    if not status:
        return None
    digest = hashlib.sha256()
    digest.update(status)
    entries = status.split(b"\0")
    for entry in entries:
        if not entry:
            continue
        decoded = entry.decode("utf-8", errors="surrogateescape")
        path_text = decoded[3:] if len(decoded) > 3 else ""
        if " -> " in path_text:
            path_text = path_text.rsplit(" -> ", 1)[-1]
        candidate = (root / path_text).resolve()
        try:
            candidate.relative_to(root)
        except ValueError:
            continue
        if candidate.is_file():
            digest.update(path_text.encode("utf-8", errors="surrogateescape"))
            try:
                with candidate.open("rb") as stream:
                    for block in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(block)
            except OSError:
                digest.update(b"<unreadable>")
    return digest.hexdigest()


def disk_digest(root: Path) -> str:
    """Hash the files on disk, whatever Git reports about them.

    Git calls a file unchanged when it only looks unchanged after line ending
    conversion or a filter, and it can be told to ignore submodules. A command that
    runs in the repository sees the bytes on disk. So this covers every file, link,
    and folder with its permissions, also inside submodules, except `.git` and the
    paths that Git ignores. If anything cannot be read there is no digest, only an
    error.
    """

    ignored = _ignored_paths(root)
    digest = hashlib.sha256()
    folders = [b""]
    try:
        while folders:
            folder = folders.pop()
            location = os.path.join(os.fsencode(root), folder)
            digest.update(folder + b"\0folder %o\0" % (os.stat(location).st_mode & 0o7777))
            for entry in sorted(os.scandir(location), key=lambda entry: entry.name):
                path = folder + entry.name
                if entry.name == b".git" or path in ignored:
                    continue
                if entry.is_dir(follow_symlinks=False):
                    folders.append(path + b"/")
                else:
                    digest.update(path + b"\0" + _file_record(entry))
    except OSError as exc:
        raise SnapshotError(str(exc)) from exc
    return digest.hexdigest()


def _ignored_paths(root: Path) -> set[bytes]:
    listed = _git(
        root,
        *("ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory"),
        required=True,
        text=False,
    )
    assert isinstance(listed, bytes)
    paths = set(listed.split(b"\0"))
    # Git also lists a folder that is not ignored itself, if every file in it is.
    # It may hold a named pipe, which Git never mentions, so ask about each folder.
    folders = {path for path in paths if path.endswith(b"/")}
    confirmed = _git(
        root,
        *("check-ignore", "-z", "--stdin"),
        required=True,
        text=False,
        # Without "./", a name that starts with a colon has a special meaning.
        stdin=b"".join(b"./" + path + b"\0" for path in folders),
        # Git exits with 1 if none of them is ignored.
        success=(0, 1),
    )
    assert isinstance(confirmed, bytes)
    ignored_folders = {path[2:].rstrip(b"/") for path in confirmed.split(b"\0")}
    return (paths - folders) | ignored_folders


def _file_record(entry: os.DirEntry[bytes]) -> bytes:
    if entry.is_symlink():
        return b"link\0" + hashlib.sha256(os.readlink(entry.path)).digest()
    if not entry.is_file():
        # Reading a named pipe would wait forever.
        # `!r` escapes the bytes of a name that is not UTF-8. Reports cannot hold them.
        raise SnapshotError(f"{os.fsdecode(entry.path)!r} is not a regular file")
    content = hashlib.sha256()
    with open(entry.path, "rb") as stream:
        permissions = os.fstat(stream.fileno()).st_mode & 0o7777
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            content.update(block)
    return b"file %o\0" % permissions + content.digest()


def _git(
    root: Path,
    *arguments: str,
    required: bool,
    text: bool = True,
    stdin: bytes | None = None,
    success: tuple[int, ...] = (0,),
) -> str | bytes:
    try:
        result = subprocess.run(
            ["git", "-C", os.fspath(root), *arguments],
            check=False,
            capture_output=True,
            input=stdin,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        if required:
            raise SnapshotError(f"Unable to run git: {exc}") from exc
        return "" if text else b""
    if result.returncode not in success:
        if required:
            error = result.stderr.decode("utf-8", errors="replace").strip()
            raise SnapshotError(error or "git command failed")
        return "" if text else b""
    if text:
        return result.stdout.decode("utf-8", errors="replace")
    return result.stdout
