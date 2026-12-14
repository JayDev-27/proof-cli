import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

from proof import cli, dependency_engine
from proof.git_engine import parse_unified_diff
from proof.models import Severity


def git(*args):
    subprocess.run(["git", *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    git("init", "-q")
    Path("sample file.py").write_text("print(1)\n")
    git("add", ".")
    runner = CliRunner()
    return lambda *args: runner.invoke(cli.main, list(args))


def test_local_default(repo, monkeypatch):
    remote = Mock()
    monkeypatch.setenv("ANTHROPIC_API_KEY", "dummy")
    monkeypatch.setattr(cli, "verify_with_ai", remote)
    monkeypatch.setattr(cli, "scan_dependencies", remote)
    Path(".proof.yml").write_text("ai: {enabled: true}\ndependency_scan: {enabled: true}")
    assert repo("scan", "--mode", "staged").exit_code == 0
    remote.assert_not_called()


def test_no_raw_values(repo):
    value = "example-value"
    Path("sample file.py").write_text(f'password = "{value}"  # DEBUG = True\n')
    result = repo("scan", "--json", "data.json", "--fail-on", "high")
    assert result.exit_code == 1
    report = Path("data.json").read_text()
    assert value not in report + result.output
    assert json.loads(report)["findings"][0]["file"] == "sample file.py"
    assert repo("scan", "--json", "data.json").exit_code == 2


def test_init_and_hook(repo):
    assert repo("init").exit_code == 0
    assert not Path(".env").exists()
    assert repo("install-hook").exit_code == 0
    assert repo("uninstall-hook").exit_code == 0


@pytest.mark.parametrize("content", ["fail_on: bogus", "ai: []", "bad: [", "[]"])
def test_invalid_policy(repo, content):
    Path(".proof.yml").write_text(content)
    assert repo("scan").exit_code == 2


def test_incomplete(repo):
    assert repo("scan", "--deps", "--fail-on", "none").exit_code == 2
    assert repo("verify", "--claim", "hello", "--mode", "staged").exit_code == 2
    assert repo("scan", "--mode", "branch", "--base", "missing").exit_code == 2


@pytest.mark.parametrize("verdict,code", [(True, 0), (False, 1), (None, 2), ("yes", 2)])
def test_claim(repo, monkeypatch, verdict, code):
    anthropic = pytest.importorskip("anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "dummy")
    api = Mock()
    monkeypatch.setattr(anthropic, "Anthropic", api)
    block = SimpleNamespace(
        type="tool_use", name="report_findings", input={"findings": [], "claim_verified": verdict}
    )
    api.return_value.messages.create.return_value = SimpleNamespace(content=[block], stop_reason="tool_use")
    res = repo("verify", "--claim", "print one", "--mode", "staged")
    assert res.exit_code == code, res.output
    api.return_value.messages.create.assert_called_once()


def test_private_input(repo, monkeypatch):
    anthropic = pytest.importorskip("anthropic")
    api = Mock()
    monkeypatch.setattr(anthropic, "Anthropic", api)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "dummy")
    Path("sample file.py").write_text('password = "dummy-value"\n')
    assert repo("scan", "--ai").exit_code == 2
    api.assert_not_called()


def test_diff_positions():
    diff = "+++ b/x.py\n@@ -1 +1,2 @@\n-a\n\\ No newline at end of file\n+++ b/value\n+b"
    assert [line.line_no for line in parse_unified_diff(diff)["x.py"].added_lines] == [1, 2]


def test_osv(repo, monkeypatch):
    Path("requirements.txt").write_text("demo==1.0\n")
    monkeypatch.setattr(dependency_engine, "_query_osv", lambda _: {"results": [{"vulns": [{"id": "TEST"}]}]})
    monkeypatch.setattr(
        dependency_engine,
        "_fetch_vuln_summary",
        lambda _: {"severity": [{"score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]},
    )
    assert dependency_engine.scan_dependencies()[0].severity == Severity.CRITICAL
    assert repo("scan", "--deps").exit_code == 1


def test_branch(repo):
    def commit():
        git("-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "-qm", "sample")

    commit()
    Path("sample file.py").write_text("print(2)\n")
    git("add", ".")
    commit()
    result = repo("scan", "--mode", "branch", "--base", "HEAD~1", "--json", "r.json")
    assert result.exit_code == 0
    assert json.loads(Path("r.json").read_text())["files_analyzed"] == 1
