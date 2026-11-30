"""Shared fixtures for the agent-catchup test suite.

Everything here builds *disposable* repositories in temp directories and
disposable fake git executables. Nothing touches the user's real repos,
accounts, or the network.
"""

import os
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, "scripts", "catchup.py")

# Deterministic identity so tests never depend on the machine's git config.
GIT_ENV = {
    "GIT_AUTHOR_NAME": "Test Author",
    "GIT_AUTHOR_EMAIL": "author@example.test",
    "GIT_COMMITTER_NAME": "Test Author",
    "GIT_COMMITTER_EMAIL": "author@example.test",
}


def run_cli(args, env=None, cwd=None, timeout=120):
    """Run catchup.py as a subprocess the way a real caller would."""
    full_env = dict(os.environ)
    full_env.update(GIT_ENV)
    if env:
        full_env.update(env)
    return subprocess.run(
        [sys.executable, SCRIPT] + list(args),
        capture_output=True, text=True, env=full_env, cwd=cwd,
        timeout=timeout, shell=False,
    )


class RepoBuilder:
    """Small fluent helper for building git fixture repositories."""

    def __init__(self, prefix="catchup-test-"):
        self.dir = tempfile.mkdtemp(prefix=prefix)
        self.run("init", "-q", "-b", "main", ".")

    def run(self, *args, check=True):
        env = dict(os.environ)
        env.update(GIT_ENV)
        return subprocess.run(
            ["git", *args], cwd=self.dir, capture_output=True, text=True,
            env=env, check=check, shell=False, timeout=60,
        )

    def write(self, rel_path, content="x"):
        path = os.path.join(self.dir, rel_path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        return rel_path

    def commit(self, message="wip", files=None, allow_empty=False,
               author_name=None, extra_args=None):
        for rel in files or []:
            self.run("add", "--", rel)
        argv = ["git"]
        if author_name:
            argv += ["-c", "user.name=%s" % author_name,
                     "-c", "user.email=%s@example.test" % author_name]
        argv += ["commit", "-q", "--no-verify", "-m", message]
        if allow_empty:
            argv.append("--allow-empty")
        argv += list(extra_args or [])
        env = dict(os.environ)
        env.update(GIT_ENV)
        if author_name:
            # env beats -c config, so override both ways to be sure
            env.update({
                "GIT_AUTHOR_NAME": author_name,
                "GIT_COMMITTER_NAME": author_name,
                "GIT_AUTHOR_EMAIL": "%s@example.test" % author_name,
                "GIT_COMMITTER_EMAIL": "%s@example.test" % author_name,
            })
        return subprocess.run(
            argv, cwd=self.dir, capture_output=True, text=True,
            env=env, check=True, shell=False, timeout=60,
        )

    def head(self):
        return self.run("rev-parse", "HEAD").stdout.strip()

    def state_path(self):
        return os.path.join(self.dir, ".git", "agent-catchup.json")


FAKE_GIT = r'''#!/usr/bin/env python3
"""Fake git for adversarial tests. Behavior selected via CATCHUP_FAKE_MODE.

Modes:
  fail     - exit 1 with a fatal message on stderr
  hang     - sleep well past any test timeout
  spew     - stream ~45 MB then exit 0 (output-cap test)
  garbage  - emit binary junk, exit 0
  count    - claim an implausible commit count for rev-list --count,
             pass everything else through to the real git
  record   - append argv to $CATCHUP_ARGV_LOG then exec the real git
"""
import os
import sys
import time

mode = os.environ.get("CATCHUP_FAKE_MODE", "fail")
argv = sys.argv[1:]

if mode == "fail":
    sys.stderr.write("fatal: simulated git failure\n")
    sys.exit(1)
if mode == "hang":
    time.sleep(60)
    sys.exit(0)
if mode == "spew":
    chunk = b"A" * 65536
    for _ in range(700):  # ~45 MB, far above the 8 MB cap
        sys.stdout.buffer.write(chunk)
    sys.exit(0)
if mode == "garbage":
    sys.stdout.buffer.write(bytes(range(256)) * 100)
    sys.stdout.write("\nnot a valid record\n")
    sys.stdout.buffer.write(b"\xff\xfe\xfd binary \x00 tail")
    sys.exit(0)
if mode == "count":
    if "rev-list" in argv:
        sys.stdout.write("999999999\n")
        sys.exit(0)
    os.execvp("git", ["git"] + argv)
if mode == "record":
    log = os.environ.get("CATCHUP_ARGV_LOG")
    if log:
        with open(log, "a", encoding="utf-8") as fh:
            fh.write("\x1f".join(argv) + "\n")
    os.execvp("git", ["git"] + argv)
sys.stderr.write("fatal: unknown fake mode\n")
sys.exit(1)
'''


def make_fake_git(directory, mode):
    """Write an executable fake git; return (path, env) for CATCHUP_GIT."""
    path = os.path.join(directory, "fake-git.py")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(FAKE_GIT)
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
    env = {"CATCHUP_GIT": path, "CATCHUP_FAKE_MODE": mode}
    return path, env
