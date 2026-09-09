import subprocess

from proof.hooks import HOOK_MARKER, install_hook, uninstall_hook


def _init_repo(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)


def test_install_hook_writes_executable_script(tmp_path):
    _init_repo(tmp_path)
    success, message = install_hook(str(tmp_path), use_ai=False, fail_on="high")
    assert success
    hook_path = tmp_path / ".git" / "hooks" / "pre-commit"
    assert hook_path.exists()
    content = hook_path.read_text()
    assert HOOK_MARKER in content
    assert "--no-ai" in content
    assert "--fail-on high" in content
    assert hook_path.stat().st_mode & 0o111  # executable bits set


def test_install_hook_refuses_to_overwrite_foreign_hook(tmp_path):
    _init_repo(tmp_path)
    hook_path = tmp_path / ".git" / "hooks" / "pre-commit"
    hook_path.write_text("#!/bin/sh\necho not-proof\n")
    success, message = install_hook(str(tmp_path))
    assert not success
    assert "wasn't installed by Proof" in message
    assert hook_path.read_text() == "#!/bin/sh\necho not-proof\n"


def test_uninstall_hook_only_removes_own_hook(tmp_path):
    _init_repo(tmp_path)
    install_hook(str(tmp_path))
    success, _ = uninstall_hook(str(tmp_path))
    assert success
    assert not (tmp_path / ".git" / "hooks" / "pre-commit").exists()


def test_uninstall_hook_when_none_installed(tmp_path):
    _init_repo(tmp_path)
    success, message = uninstall_hook(str(tmp_path))
    assert not success
    assert "No pre-commit hook found" in message
