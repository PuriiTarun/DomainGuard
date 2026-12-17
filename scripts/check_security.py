import argparse
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]

def run(name, command):
    print(f"{name}: {' '.join(command)}", flush=True)
    return subprocess.run(command, cwd=ROOT, check=False).returncode

def module(name, args):
    if(importlib.util.find_spec(name) is None):
        print(f"{name}: required tool unavailable", flush=True)
        return 1
    return run(name, [sys.executable, "-m", name, *args])

def executable(name, args):
    if(not shutil.which(name)):
        print(f"{name}: required tool unavailable", flush=True)
        return 1
    return run(name, [name, *args])

def git_paths(*args):
    result = subprocess.run(["git", "ls-files", "-z", *args], cwd=ROOT, capture_output=True, check=False)
    if(result.returncode):
        print("Secret scanning: Git inventory unavailable", flush=True)
        return None
    return sorted({os.fsdecode(name) for name in result.stdout.split(b"\0") if name})

def local_artifact(path):
    parts = (part.casefold() for part in path.parts)
    return any(part.startswith(".env") or part in (".vercel", ".venv", "node_modules") for part in parts)

def tracked_local_secrets():
    names = git_paths("--cached")
    if(names is None):
        return 1
    exposed = [name for name in names if local_artifact(Path(name))]
    if(exposed):
        print("Tracked local secrets or installed dependencies: " + ", ".join(exposed), flush=True)
        return 1
    print("Tracked local secrets: none", flush=True)
    return 0

def gitleaks(mode, *args):
    return executable("gitleaks", [mode, "--redact=100", "--no-banner", "--config", str(ROOT / ".gitleaks.toml"), *args])

def worktree_secret_scan():
    # Scan tracked and non-ignored files without giving the scanner the full workspace.
    names = git_paths("--cached", "--others", "--exclude-standard")
    if(names is None):
        return 1
    with TemporaryDirectory(prefix="domainguard-source-") as directory:
        snapshot = Path(directory)
        for name in names:
            relative = Path(name)
            if(relative.is_absolute() or ".." in relative.parts or local_artifact(relative)):
                continue
            source = ROOT / relative
            if(source.resolve() != source or not source.is_file()):
                continue
            destination = snapshot / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
        return gitleaks("dir", str(snapshot))

def main():
    parser = argparse.ArgumentParser(description="Run DomainGuard verification")
    parser.add_argument("--offline-only", action="store_true", help="Run tests and coverage without security scanners")
    parser.add_argument("--dependency-audit", action="store_true", help="Run the separate network-dependent advisory audit")
    args = parser.parse_args()
    if(args.dependency_audit):
        status = module("pip_audit", ["--local"])
        status |= module("pip_audit", ["-r", "requirements-dev.txt"])
        status |= module("pip", ["check"])
        raise SystemExit(1 if status else 0)
    status = run("Python syntax", [sys.executable, "-m", "compileall", "-q", "main.py", "domain_guard", "tests", "scripts"])
    status |= module("coverage", ["run", "--branch", "--source=domain_guard,main", "-m", "pytest", "-q"])
    if(not status):
        status |= module("coverage", ["report", "-m"])
    javascript = [ROOT / "api/hosted-pilot.js"]
    for directory in ("domain_guard/static", "domain_guard/static/api", "domain_guard/static/hosted-backend", "scripts"):
        javascript.extend((ROOT / directory).glob("*.mjs"))
        javascript.extend((ROOT / directory).glob("*.js"))
    for path in sorted(javascript):
        status |= executable("node", ["--check", str(path)])
    status |= executable("node", ["scripts/check-hosted-packaging.mjs"])
    node_tests = sorted((ROOT / "tests").glob("test_*.mjs")) + sorted((ROOT / "domain_guard/hosted-sdk").glob("*.test.mjs"))
    status |= executable("node", ["--test", *[str(path) for path in node_tests]])
    if(not args.offline_only):
        status |= run("Runtime dependencies", [sys.executable, "-c", "from domain_guard.runtime import require_runtime; require_runtime()"])
        status |= module("bandit", ["-q", "-r", "domain_guard", "main.py", "scripts", "-ll"])
        status |= tracked_local_secrets()
        status |= gitleaks("git", ".")
        status |= gitleaks("git", "--staged", ".")
        status |= worktree_secret_scan()
        status |= executable("git", ["-c", "core.whitespace=cr-at-eol", "diff", "--check"])
        status |= executable("git", ["-c", "core.whitespace=cr-at-eol", "diff", "--cached", "--check"])
    raise SystemExit(1 if status else 0)

if(__name__ == "__main__"):
    main()
