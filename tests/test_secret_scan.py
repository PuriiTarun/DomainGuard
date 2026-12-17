import hashlib
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from scripts import check_security


@pytest.fixture
def fixture_repo(tmp_path, monkeypatch):
    if(not shutil.which("gitleaks")):
        pytest.skip("Gitleaks is required for the synthetic secret-scan integration tests")
    config = Path(check_security.ROOT, ".gitleaks.toml").read_bytes()
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    monkeypatch.setattr(check_security, "ROOT", tmp_path)
    (tmp_path / ".gitleaks.toml").write_bytes(config)
    (tmp_path / ".gitignore").write_text(".env*\nnode_modules/\n", encoding="utf-8")
    return tmp_path


def git(repository, *args):
    subprocess.run(["git", "-c", "user.name=DomainGuard fixture",
                    "-c", "user.email=fixture@example.invalid",
                    "-c", "commit.gpgsign=false", *args], cwd=repository, check=True)


def synthetic_token():
    return "ghp_" + hashlib.sha256(b"DomainGuard synthetic scanner fixture").hexdigest()[:36]


def test_worktree_verification_excludes_ignored_dotenv_and_detects_source(fixture_repo, capfd):
    token = synthetic_token()
    (fixture_repo / ".env.local").write_text(f"TOKEN={token}\n", encoding="utf-8")
    assert check_security.gitleaks("dir", ".") == 1
    assert check_security.worktree_secret_scan() == 0
    (fixture_repo / "source.txt").write_text(f"TOKEN={token}\n", encoding="utf-8")
    assert check_security.worktree_secret_scan() == 1
    captured = capfd.readouterr()
    assert token not in captured.out + captured.err


def test_staged_and_historical_dotenv_findings_are_redacted(fixture_repo, capfd):
    token = synthetic_token()
    git(fixture_repo, "add", ".gitignore", ".gitleaks.toml")
    git(fixture_repo, "commit", "-qm", "Initialize synthetic scanner repository")
    (fixture_repo / ".env.local").write_text(f"TOKEN={token}\n", encoding="utf-8")
    git(fixture_repo, "add", "-f", ".env.local")
    assert check_security.gitleaks("git", "--staged", ".") == 1
    assert check_security.tracked_local_secrets() == 1
    git(fixture_repo, "commit", "-qm", "Add synthetic dotenv fixture")
    git(fixture_repo, "rm", "-q", ".env.local")
    git(fixture_repo, "commit", "-qm", "Remove synthetic dotenv fixture")
    assert check_security.gitleaks("git", "--log-opts=--all", ".") == 1
    captured = capfd.readouterr()
    assert token not in captured.out + captured.err
