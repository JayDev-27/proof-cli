"""Git integration: diff retrieval and parsing.

Everything downstream in Proof operates on *added lines from a diff*, not
the whole repository. This keeps scans fast and focused on what actually
changed — which is also exactly the surface area an AI coding agent just
touched.
"""
from __future__ import annotations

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
            text=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise GitError("git is not installed or not on PATH") from exc

    if result.returncode != 0:
        raise GitError(result.stderr.strip() or f"git {' '.join(args)} failed")
    return result.stdout


def is_git_repo() -> bool:
    try:
        _run("rev-parse", "--is-inside-work-tree")
        return True
    except GitError:
        return False


def get_diff(mode: str = "working", base_ref: Optional[str] = None) -> str:
    """Return unified diff text for the requested mode.

    mode:
      "working" - unstaged changes (default, what `git diff` shows)
      "staged"  - index vs HEAD (what `git diff --cached` shows)
      "all"     - HEAD vs working tree (staged + unstaged combined)
      "branch"  - base_ref vs working tree (for PR-style CI checks)
    """
    if mode == "staged":
        return _run("diff", "--cached", "--unified=3")
    if mode == "all":
        return _run("diff", "HEAD", "--unified=3")
    if mode == "branch":
        ref = base_ref or "main"
        return _run("diff", f"{ref}...HEAD", "--unified=3")
    return _run("diff", "--unified=3")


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

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ b/"):
            path = raw_line[6:]
            current = files.setdefault(path, FileDiff(path=path))
            continue

        if raw_line.startswith("--- ") or raw_line.startswith("diff --git") or raw_line.startswith("index "):
            continue

        hunk_match = _HUNK_RE.match(raw_line)
        if hunk_match:
            new_lineno = int(hunk_match.group(1))
            if current:
                current.hunk_context.append(raw_line)
            continue

        if current is None:
            continue

        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            current.added_lines.append(DiffLine(line_no=new_lineno, content=raw_line[1:]))
            new_lineno += 1
        elif raw_line.startswith("-") and not raw_line.startswith("---"):
            continue  # removed line - doesn't consume a new-file line number
        else:
            new_lineno += 1

    return files


def show_file_at_head(path: str) -> str:
    try:
        return _run("show", f"HEAD:{path}")
    except GitError:
        return ""
