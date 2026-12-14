"""Installs Proof as a git pre-commit hook so verification runs automatically."""

from __future__ import annotations

from pathlib import Path

HOOK_MARKER = "# installed-by: proof install-hook"

HOOK_TEMPLATE = f"""#!/bin/sh
{HOOK_MARKER}
# Runs `proof scan` against staged changes before every commit.
# Remove with: proof uninstall-hook

if ! command -v proof >/dev/null 2>&1; then
    echo "proof: command not found, cannot verify staged changes" >&2
    exit 2
fi

proof scan --mode staged {{ai_flag}} --fail-on {{fail_on}}
exit $?
"""


def hooks_dir(repo_root: str = ".") -> Path:
    return Path(repo_root) / ".git" / "hooks"


def install_hook(repo_root: str = ".", use_ai: bool = False, fail_on: str = "critical") -> "tuple[bool, str]":
    target_dir = hooks_dir(repo_root)
    if fail_on not in ("none", "critical", "high", "medium", "low"):
        return False, "Unknown threshold"
    if not target_dir.is_dir() or target_dir.is_symlink() or target_dir.parent.is_symlink():
        return False, "No .git/hooks directory found -- is this a git repository?"

    hook_path = target_dir / "pre-commit"
    if hook_path.is_symlink():
        return False, "Refusing to modify a symlink."
    if hook_path.exists() and HOOK_MARKER not in hook_path.read_text(errors="ignore"):
        return False, (
            f"{hook_path} already exists and wasn't installed by Proof. "
            "Remove or back it up first, then re-run `proof install-hook`."
        )

    content = HOOK_TEMPLATE.format(ai_flag="--ai" if use_ai else "--no-ai", fail_on=fail_on)
    hook_path.write_text(content)
    hook_path.chmod(0o755)
    return True, f"Installed pre-commit hook at {hook_path}"


def uninstall_hook(repo_root: str = ".") -> "tuple[bool, str]":
    hook_path = hooks_dir(repo_root) / "pre-commit"
    if hook_path.is_symlink():
        return False, "Refusing to modify a symlink."
    if not hook_path.exists():
        return False, "No pre-commit hook found."
    if HOOK_MARKER not in hook_path.read_text(errors="ignore"):
        return False, "The existing pre-commit hook wasn't installed by Proof -- not touching it."
    hook_path.unlink()
    return True, f"Removed {hook_path}"
