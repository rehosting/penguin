"""The ways to run a command in a running guest: ``penguin guest`` (and
``guest_cmd``) through the host wrapper, both in the container, and
``penguin utils guest-cmd`` for a compose device.

guesthopper's client and the container engine are stand-ins that record their
exact arguments; everything between the command line and them is real.
"""
import io
import json
import logging
import os
import pty
import re
import shlex
import shutil
import signal
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WRAPPER = REPO_ROOT / "penguin"

needs_wrapper = pytest.mark.skipif(not WRAPPER.is_file() or shutil.which("bash") is None,
                                   reason="needs the penguin wrapper and bash")

# Words that a shell, click or a path rewrite would change or act on.
WORDS = ["sh", "-c", 'echo "$1" | wc', "--", "/etc/passwd", "/tmp", "two words", "", "--help", "-v",
         "--socket", "x", "--output", "new-dir", "--dir", "*", "$HOME"]


# --- in the container -------------------------------------------------------------

FAKE_CLIENT = """
import json, os, sys
print(json.dumps({"argv": sys.argv[1:], "tty": os.isatty(0)}))
print("to stderr", file=sys.stderr)
sys.exit(int(os.environ.get("GUEST_STATUS", "0")))
"""


def _entry_point(name):
    """The object the console script ``name`` runs, from the pyproject files."""
    for pyproject in ("src/pyproject.toml", "pengutils/pyproject.toml"):
        m = re.search(rf'^{name} = "([\w.]+):(\w+)"$', (REPO_ROOT / pyproject).read_text(), re.M)
        if m:
            return m.groups()
    raise AssertionError(f"no console script {name}")


class Container:
    def __init__(self, tmp_path):
        self.tmp = tmp_path / "tmp"
        self.client = tmp_path / "guest_cmd.py"
        self.client.write_text(FAKE_CLIENT)
        self.compose = tmp_path / "compose"

    def guest(self, name):
        """A running guest: its socket, and a listener beside it as every
        default run has."""
        d = self.tmp / name
        d.mkdir(parents=True)
        (d / "vsocket").touch()
        (d / "vsocket_49617").touch()
        return str(d / "vsocket")

    def device(self, name, socket_path):
        run = self.compose / "results" / "0"
        meta = run / ".compose" / name
        meta.mkdir(parents=True)
        (run / "compose.yaml").touch()
        (meta / "instance.yaml").write_text(yaml.safe_dump({"name": name, "output": str(run / name)}))
        (meta / "runtime.yaml").write_text(yaml.safe_dump({"guest_cmd": True, "vsock_uds_path": socket_path}))

    def __call__(self, script, *args, **env):
        module, attr = _entry_point(script)
        self.tmp.mkdir(exist_ok=True)
        code = (f"import sys, penguin.guest_client as g; g.GUEST_CMD_PY = {str(self.client)!r}\n"
                f"from {module} import {attr} as main; sys.argv[0] = {script!r}; main()")
        return subprocess.run([sys.executable, "-c", code, *args], capture_output=True, text=True, timeout=60,
                              stdin=subprocess.DEVNULL, env=dict(os.environ, TMPDIR=str(self.tmp), **env))


@pytest.fixture
def container(tmp_path):
    return Container(tmp_path)


ENTRY_POINTS = [("penguin", "guest"), ("penguin", "guest_cmd"), ("penguin", "guest-cmd"), ("guest_cmd",)]


@pytest.mark.parametrize("entry", ENTRY_POINTS, ids=" ".join)
def test_container_command_reaches_the_client_unchanged(container, entry):
    sock = container.guest("run")
    r = container(*entry, *WORDS, GUEST_STATUS="7")
    assert json.loads(r.stdout)["argv"] == ["--socket", sock, *WORDS], r.stderr
    # Nothing but the guest's own output, and its status.
    assert (r.stderr, r.returncode) == ("to stderr\n", 7)


@pytest.mark.parametrize("entry", ENTRY_POINTS, ids=" ".join)
def test_container_client_options(container, entry):
    container.guest("a")
    b = container.guest("b")
    r = container(*entry, "--socket", b, "--timeout", "5", "--shell")
    assert json.loads(r.stdout)["argv"] == ["--socket", b, "--shell", "--timeout", "5.0"], r.stderr


def test_container_refuses_to_guess(container):
    r = container("penguin", "guest", "ls")
    assert r.returncode == 1 and "No running guest" in r.stderr
    a, b = container.guest("a"), container.guest("b")
    r = container("penguin", "guest", "ls")
    assert r.returncode == 1 and "penguin utils guest-cmd" in r.stderr
    assert a in r.stderr and b in r.stderr and "_49617" not in r.stderr


def test_container_needs_a_command(container):
    container.guest("a")
    assert container("penguin", "guest").returncode == 2


@pytest.mark.parametrize("separator", [[], ["--"]])
def test_utils_guest_cmd(container, separator):
    container.device("one", container.guest("1"))
    two = container.guest("2")
    container.device("two", two)
    r = container("penguin", "utils", "guest-cmd", "--dir", str(container.compose), "two", *separator, *WORDS,
                  GUEST_STATUS="7")
    assert json.loads(r.stdout)["argv"] == ["--socket", two, *WORDS], r.stderr
    assert (r.stderr, r.returncode) == ("to stderr\n", 7)


def test_utils_guest_cmd_when_the_session_is_elsewhere(container):
    container.device("one", "/nonexistent/vsocket")
    r = container("penguin", "utils", "guest-cmd", "--dir", str(container.compose), "one", "ls")
    assert r.returncode == 1 and "not running in this container" in r.stderr


# --- the wrapper on the host --------------------------------------------------------

FAKE_ENGINE = """#!/bin/sh
{{ printf '%s\\0' "$#"; for a; do printf '%s\\0' "$a"; done; }} >> "{calls}"
case "$1" in
  ps)
    for a; do case "$a" in
      label=penguin.root=*) dir=${{a#label=penguin.root=}} ;;
      label=penguin.root) dir=all ;;
      name=*) name=${{a#name=^}}; name=${{name%?}} ;;
      *"|"*) row=1 ;;
    esac; done
    while IFS=: read -r n d; do
      [ "$d" = "$dir" ] || [ "$dir" = all ] || [ "$n" = "$name" ] || continue
      [ -z "$row" ] || n="0123456789ab|$n|2026-01-01"
      echo "$n"
    done < "{running}" ;;
  inspect) for a; do n=$a; done; grep -q "^$n:" "{running}" ;;
  exec) exit "${{EXEC_STATUS:-0}}" ;;
esac
"""


class Host:
    def __init__(self, tmp_path):
        self.cwd = tmp_path / "work"
        self.calls, self.running = tmp_path / "calls", tmp_path / "running"
        self.running.write_text("")
        self.engine = tmp_path / "bin" / "docker"
        self.engine.parent.mkdir()
        self.engine.write_text(FAKE_ENGINE.format(calls=self.calls, running=self.running))
        self.engine.chmod(0o755)
        self.proj = self.project("fw")

    def project(self, name, config="config.yaml"):
        d = self.cwd / name
        d.mkdir(parents=True)
        (d / config).write_text("{}\n")
        return d

    def start(self, name, root):
        with open(self.running, "a") as f:
            f.write(f"{name}:{root}\n")

    def command(self, args):
        return ["bash", str(WRAPPER), *map(str, args)]

    def env(self, env):
        base = {k: v for k, v in os.environ.items() if not k.startswith("PENGUIN_")}
        return dict(base, PATH=f"{self.engine.parent}:{base['PATH']}", PENGUIN_CONTAINER_ENGINE="docker", **env)

    def __call__(self, *args, cwd=None, **env):
        self.calls.write_text("")
        return subprocess.run(self.command(args), cwd=cwd or self.cwd, env=self.env(env), capture_output=True,
                              text=True, timeout=60, stdin=subprocess.DEVNULL)

    def engine_calls(self, verb):
        words, calls = self.calls.read_text().split("\0")[:-1], []
        while words:
            n = int(words.pop(0))
            calls.append(words[:n])
            del words[:n]
        return [c for c in calls if c[0] == verb]


@pytest.fixture
def host(tmp_path):
    return Host(tmp_path)


@needs_wrapper
@pytest.mark.parametrize("command", ["guest", "guest_cmd", "guest-cmd"])
@pytest.mark.parametrize("how", ["--name", "project", "config", "cwd"])
def test_wrapper_passes_everything_but_the_project(host, command, how):
    host.start("fw", host.proj)
    host.start("other", "/elsewhere")
    args = {"--name": ["--name", "fw", command], "project": [command, "fw"], "config": [command, "fw/config.yaml"],
            "cwd": [command]}[how]
    r = host(*args, *WORDS, cwd=host.proj if how == "cwd" else None, EXEC_STATUS="7")
    assert host.engine_calls("exec") == [["exec", "-i", "fw", "penguin", "guest", *WORDS]], r.stderr
    assert r.returncode == 7
    assert not host.engine_calls("run")
    assert not (host.cwd / "new-dir").exists() and not (host.proj / "new-dir").exists()


@needs_wrapper
def test_wrapper_guest_keeps_a_later_project_argument(host):
    host.start("fw", host.proj)
    host("guest", "fw", "ls", "fw", str(host.proj))
    assert host.engine_calls("exec") == [["exec", "-i", "fw", "penguin", "guest", "ls", "fw", str(host.proj)]]


@needs_wrapper
@pytest.mark.parametrize("roots, message", [((), "no running penguin container"),
                                            (("a", "b"), "several penguin containers")])
def test_wrapper_guest_refuses_to_guess(host, roots, message):
    host.start("other", "/elsewhere")
    for name in roots:
        host.start(name, host.proj)
    r = host("guest", "fw", "ls")
    assert r.returncode == 1 and message in r.stderr
    assert "Running: " + (" ".join(roots) or "other") in r.stderr
    assert not host.engine_calls("exec") and not host.engine_calls("run")


@needs_wrapper
@pytest.mark.parametrize("name", ["fw", "fw-pod7"])
def test_wrapper_guest_with_the_ci_name_suffix(host, name):
    host.start("fw-pod7", host.proj)
    host("--name", name, "guest", "ls", PENGUIN_NAME_SUFFIX="pod7")
    assert host.engine_calls("exec") == [["exec", "-i", "fw-pod7", "penguin", "guest", "ls"]]


@needs_wrapper
@pytest.mark.parametrize("args, tail", [
    (["guest", "fw", "--shell"], ["fw", "penguin", "guest", "--shell"]),
    (["--name", "fw", "utils", "guest-cmd", "dev", "--shell"],
     ["-w", "/workspace", "fw", "penguin", "utils", "guest-cmd", "dev", "--shell"])], ids=["guest", "utils"])
@pytest.mark.parametrize("piped", [False, True])
def test_wrapper_asks_for_a_terminal_only_on_one(host, args, tail, piped):
    host.start("fw", host.proj)
    host.calls.write_text("")
    parent, child = pty.openpty()
    try:
        subprocess.run(host.command(args), cwd=host.cwd, env=host.env({}), stdin=child,
                       stdout=subprocess.DEVNULL if piped else child, stderr=subprocess.DEVNULL, timeout=60)
    finally:
        os.close(child)
        os.close(parent)
    (call,) = host.engine_calls("exec")
    assert ("-it" in call) is not piped
    assert call[-len(tail):] == tail


@needs_wrapper
@pytest.mark.parametrize("by_name", [False, True])
def test_wrapper_utils_guest_cmd(host, by_name):
    compose = host.project("lab", "compose.yaml")
    (compose / "results").mkdir()
    (compose / "file").touch()
    host.start("lab", compose)
    host.start("other", compose if by_name else "/elsewhere")
    words = [*WORDS, "file", "--dir", "results"]
    r = host(*(["--name", "lab"] if by_name else []), "utils", "guest-cmd", "--dir", "results", "dev", "--", *words,
             cwd=compose, EXEC_STATUS="7")
    assert host.engine_calls("exec") == [["exec", "-w", "/workspace", "lab", "penguin", "utils", "guest-cmd", "--dir",
                                          "/workspace/results", "dev", "--", *words]], r.stdout
    assert r.returncode == 7
    assert not (compose / "new-dir").exists()


@needs_wrapper
@pytest.mark.parametrize("target", ["", "/compose.yaml"])
def test_wrapper_names_and_labels_a_scaffolded_compose_session(host, target):
    # What `utils` and `guest` find the session by.
    lab = host.project("compose_projects/lab", "compose.yaml")
    host("compose", "run", f"compose_projects/lab{target}")
    (run,) = host.engine_calls("run")
    assert run[run.index("-l") + 1] == f"penguin.root={lab}"
    assert run[run.index("--name") + 1] == "lab"
    assert f"{lab}:/workspace" in run and "PENGUIN_PROJECT_DIR=/workspace" in run
    assert run[-3:] == ["compose", "run", f"/host_work/compose_projects/lab{target}"]


# --- the hint in the run's log --------------------------------------------------------

class _Conf(dict):
    """The run config as core sees it: subscriptable, plus ``.args``."""
    args = property(dict)


@pytest.fixture
def run_log(tmp_path, monkeypatch):
    """run_log(**env): what the core plugin logs when a run with a root shell starts."""
    from penguin.testing import load_pyplugin
    log = io.StringIO()
    handler = logging.StreamHandler(log)
    logger = logging.getLogger("plugins.core")
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    saved = {s: signal.getsignal(s) for s in (signal.SIGUSR1, signal.SIGTERM)}

    def start(**env):
        for k in ("CONTAINER_NAME", "PENGUIN_RUNTIME_METADATA"):
            monkeypatch.delenv(k, raising=False)
        for k, v in env.items():
            monkeypatch.setenv(k, v)
        lp = load_pyplugin(str(REPO_ROOT / "pyplugins" / "core" / "core.py"), outdir=tmp_path,
                           args={"plugins": {"core": {}}, "conf": _Conf(core={"root_shell": True}, env={}),
                                 "fs": "fs.tar.gz", "fw": "fw", "uds_path": "/tmp/x/vsocket"})
        lp.plugin._stop_signal_watcher()
        return log.getvalue()
    yield start
    logger.removeHandler(handler)
    for s, h in saved.items():
        signal.signal(s, h)


@needs_wrapper
@pytest.mark.parametrize("env, args", [
    ({"CONTAINER_NAME": "fw"}, ["fw", "penguin", "guest", "--shell"]),
    ({"CONTAINER_NAME": "lab", "PENGUIN_RUNTIME_METADATA": "/r"},
     ["lab", "penguin", "guest", "--socket", "/tmp/x/vsocket", "--shell"]),
    ({}, [os.uname().nodename, "penguin", "guest", "--shell"])], ids=["run", "compose", "unnamed"])
def test_the_logged_hint_works_as_printed(host, run_log, env, args):
    (hint,) = re.findall(r"results directory, or: (penguin .*)", run_log(**env))
    r = host(*shlex.split(hint)[1:])   # from a directory that is not the project
    assert host.engine_calls("exec") == [["exec", "-i", *args]], r.stderr
