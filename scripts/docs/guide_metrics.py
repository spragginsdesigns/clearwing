"""Count tracked Python sources at one Git commit without importing the project."""

import ast
import io
import subprocess
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Counts:
    files: int = 0
    lines: int = 0

    def add(self, content: bytes) -> None:
        self.files += 1
        self.lines += content.count(b"\n") + int(bool(content) and not content.endswith(b"\n"))


@dataclass
class Category:
    modules: int = 0
    tools: int = 0


@dataclass
class Snapshot:
    commit: str
    date: str
    source: Counts = field(default_factory=Counts)
    tests: Counts = field(default_factory=Counts)
    packages: dict[str, Counts] = field(default_factory=dict)
    categories: dict[str, Category] = field(default_factory=dict)
    commands: list[str] = field(default_factory=list)

    @property
    def tools(self) -> int:
        return sum(row.tools for row in self.categories.values())

    @property
    def hunt(self) -> int:
        return self.categories["hunt"].tools

    def share(self, *packages: str) -> int:
        return round(100 * sum(self.packages[p].lines for p in packages) / self.source.lines)


def command_names(content: bytes) -> list[str]:
    for node in ast.parse(content).body:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if not any(isinstance(t, ast.Name) and t.id == "ALL_COMMANDS" for t in targets):
            continue
        if isinstance(node.value, (ast.List, ast.Tuple)):
            names = [item.id for item in node.value.elts if isinstance(item, ast.Name)]
            if names and len(names) == len(node.value.elts) == len(set(names)):
                return names
    raise ValueError("Cannot count ALL_COMMANDS. Review the registry format before publishing.")


def count_tools(content: bytes, hunt: bool) -> int:
    """Count declarations, including repeated names, rather than runtime availability."""
    total = 0
    for node in ast.walk(ast.parse(content)):
        if hunt and isinstance(node, ast.Call):
            total += isinstance(node.func, ast.Name) and node.func.id == "NativeToolSpec"
        elif not hunt and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in node.decorator_list:
                name = decorator.func if isinstance(decorator, ast.Call) else decorator
                if isinstance(name, ast.Name) and name.id == "tool":
                    total += 1
                    break
    return total


def measure(repo: Path, ref: str) -> Snapshot:
    def git(*args: str, data: bytes = b"") -> bytes:
        return subprocess.run(
            ["git", "--no-replace-objects", *args],
            cwd=repo,
            input=data,
            capture_output=True,
            check=True,
            timeout=60,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ).stdout

    commit = git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()
    result = Snapshot(commit, git("show", "-s", "--format=%cs", commit).decode().strip())
    entries = git("ls-tree", "-rz", commit, "--", "clearwing", "tests").split(b"\0")
    files = {}
    for entry in entries:
        if entry.startswith(b"100") and entry.endswith(b".py"):
            meta, raw_path = entry.split(b"\t", 1)
            files[raw_path.decode()] = meta.split()[2]

    # One Git process for all blobs. Include empty modules and unterminated last lines.
    stream = io.BytesIO(git("cat-file", "--batch", data=b"\n".join(files.values()) + b"\n"))
    for path, oid in files.items():
        actual, kind, size = stream.readline().split()
        content = stream.read(int(size))
        if actual != oid or kind != b"blob" or stream.read(1) != b"\n":
            raise ValueError(f"Incomplete Git blob for {path}")
        if path.startswith("tests/"):
            result.tests.add(content)
            continue
        result.source.add(content)
        parts = path.split("/")
        if len(parts) > 2:
            result.packages.setdefault(parts[1], Counts()).add(content)
        if path == "clearwing/ui/commands/__init__.py":
            result.commands = command_names(content)
        if path.startswith("clearwing/agent/tools/") and len(parts) >= 5:
            category = parts[3]
            row = result.categories.setdefault(category, Category())
            row.modules += parts[-1] != "__init__.py"
            row.tools += count_tools(content, category == "hunt")
    if (
        not result.commands
        or not result.tests.files
        or not result.tools
        or "hunt" not in result.categories
    ):
        raise ValueError("Missing guide inputs. Keeping the previous snapshot.")
    return result
