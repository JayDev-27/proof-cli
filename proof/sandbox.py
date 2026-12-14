"""Experimental helper for trusted snippets only. No filesystem or network isolation.

Never run generated snippets on a host with sensitive data. The CLI never calls this helper.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

DEFAULT_TIMEOUT_SECONDS = 10


@dataclass
class ReproductionResult:
    status: str  # PASSED | FAILED | ERROR | TIMEOUT
    output: str


def _limit_resources() -> None:
    """Best-effort resource caps for the child process. POSIX only; no-op elsewhere."""
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CPU, (DEFAULT_TIMEOUT_SECONDS, DEFAULT_TIMEOUT_SECONDS))
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))  # 512MB
        resource.setrlimit(resource.RLIMIT_NPROC, (32, 32))
        resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    except Exception:
        pass  # Windows, or a restricted environment that already blocks setrlimit


def run_reproduction_test(
    test_code: str,
    repo_root: str = ".",
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> ReproductionResult:
    """Executes a self-contained Python test snippet as a subprocess.

    Convention: the snippet should exit 0 (e.g. via plain asserts, or a
    pytest-style function called at the bottom) if the code under test is
    SAFE, and raise/exit non-zero if the vulnerability is exploitable. This
    is asked of the AI generating `suggested_test`; see ai_engine.py.
    """
    if not test_code or not test_code.strip():
        return ReproductionResult(status="ERROR", output="No test code was provided.")

    repo_root_abs = str(Path(repo_root).resolve())

    with tempfile.TemporaryDirectory(prefix="proof-repro-") as tmpdir:
        test_path = Path(tmpdir) / "reproduction_test.py"
        test_path.write_text(test_code)

        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PYTHONPATH": repo_root_abs,
            "PYTHONDONTWRITEBYTECODE": "1",
        }

        popen_kwargs = dict(
            cwd=repo_root_abs,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if sys.platform != "win32":
            popen_kwargs["preexec_fn"] = _limit_resources

        try:
            result = subprocess.run([sys.executable, str(test_path)], **popen_kwargs)
        except subprocess.TimeoutExpired:
            return ReproductionResult(status="TIMEOUT", output=f"Test did not complete within {timeout}s.")
        except Exception as exc:  # noqa: BLE001 - surface any sandbox failure as ERROR, not a crash
            return ReproductionResult(status="ERROR", output=str(exc))

        output = (result.stdout or "") + (result.stderr or "")
        if result.returncode == 0:
            return ReproductionResult(status="PASSED", output=output[-2000:])
        return ReproductionResult(status="FAILED", output=output[-2000:])
