import subprocess
from typing import List, Tuple


def get_diff(mode: str, base: str) -> List[Tuple[str, str]]:
    cmd = ["git", "diff"]
    if mode == "staged":
        cmd.append("--cached")
    elif mode == "all":
        cmd = ["git", "diff", base]
    elif mode == "branch":
        cmd = ["git", "diff", base]

    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        return []

    return parse_unified_diff(result.stdout)


def parse_unified_diff(diff_text: str) -> List[Tuple[str, str]]:
    files = []
    current_file = None
    current_patch = []

    for line in diff_text.splitlines():
        if line.startswith("diff --git"):
            if current_file and current_patch:
                files.append((current_file, "\n".join(current_patch)))
            current_file = line.split(" ")[2][2:]
            current_patch = []
        elif current_file is not None:
            current_patch.append(line)

    if current_file and current_patch:
        files.append((current_file, "\n".join(current_patch)))

    return files
