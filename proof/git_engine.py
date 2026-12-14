"""Git integration: diff retrieval and parsing.

Everything downstream in Proof operates on *added lines from a diff*, not
the whole repository. This keeps scans fast and focused on what actually
changed — which is also exactly the surface area an AI coding agent just
touched.
"""

from __future__ import annotations

import ast
import re
import subprocess
from dataclasses import dataclass, field
from typing import Dict, List, Optional


class GitError(RuntimeError):
    pass


def _run(*args: str) -> str:
    try:
        result = subprocess.run(
            ["git", *args],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except FileNotFoundError as exc:
        raise GitError("git is not installed or not on PATH") from exc

    if result.returncode != 0:
        raise GitError(result.stderr.strip() or f"git {' '.join(args)} failed")
    return result.stdout


def is_git_repo() -> bool:
    try:
        return _run("rev-parse", "--is-inside-work-tree").strip() == "true"
    except GitError:
        return False


def get_diff(mode: str = "working", base_ref: Optional[str] = None) -> str:
    """Return unified diff text for the requested mode.

    mode:
      "working" - unstaged changes (default, what `git diff` shows)
      "staged"  - index vs HEAD (what `git diff --cached` shows)
      "all"     - HEAD vs working tree (staged + unstaged combined)
      "branch"  - merge base vs HEAD (for PR-style CI checks)
    """
    flags = [
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--no-relative",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--unified=3",
        "--no-renames",
    ]
    if mode == "staged":
        flags.append("--cached")
    elif mode == "all":
        flags.append("HEAD")
    elif mode == "branch":
        ref = base_ref or "origin/main"
        sha = _run("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").strip()
        flags.append(f"{sha}...HEAD")
    elif mode != "working":
        raise GitError("Unknown diff mode")
    return _run("-c", "core.quotePath=false", *flags, "--")


def get_changed_files(mode: str = "working") -> List[str]:
    diff = get_diff(mode)
    files = set()
    for line in diff.splitlines():
        if line.startswith("+++ b/") or line.startswith("--- a/"):
            path = line[6:]
            if path != "/dev/null":
                files.add(path)
    return sorted(files)


@dataclass
class DiffLine:
    line_no: int
    content: str


@dataclass
class FileDiff:
    path: str
    added_lines: List[DiffLine] = field(default_factory=list)
    hunk_context: List[str] = field(default_factory=list)


_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def parse_unified_diff(diff_text: str) -> Dict[str, FileDiff]:
    """Parse a unified diff into per-file added lines with new-file line numbers."""
    files: Dict[str, FileDiff] = {}
    current: Optional[FileDiff] = None
    new_lineno = 0

    in_hunk = False
    for raw_line in diff_text.split("\n"):
        if raw_line.startswith("diff --git "):
            current = None
            in_hunk = False
        elif not in_hunk and raw_line.startswith("+++ "):
            path = raw_line[4:].rstrip("\t")
            if path.startswith('"'):
                path = ast.literal_eval(path)
            if path.startswith("b/"):
                current = files.setdefault(path[2:], FileDiff(path=path[2:]))
        elif current is not None:
            match = _HUNK_RE.match(raw_line)
            if match:
                in_hunk = True
                new_lineno = int(match.group(1))
                current.hunk_context.append(raw_line)
            elif in_hunk and raw_line.startswith(("+", " ")):
                if raw_line.startswith("+"):
                    current.added_lines.append(DiffLine(line_no=new_lineno, content=raw_line[1:]))
                new_lineno += 1

    return files


def show_file_at_head(path: str) -> str:
    try:
        return _run("show", f"HEAD:{path}")
    except GitError:
        return ""
