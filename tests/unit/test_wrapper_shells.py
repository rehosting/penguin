"""The host wrapper (``penguin``) and the install scripts, on the shells and
tools users have.

- The wrapper runs under bash 3.2 (macOS), 4.2, 4.4 and 5.
- It is called from bash, zsh, fish, dash and busybox sh, and gets the exact
  arguments that were typed.
- The tools it calls are GNU, busybox or BSD-like ones (``BSD_SHIMS``).
- docker and podman, rootful and rootless, are the fake engine of
  test_run_teardown.py. No test can reach a real one: the wrapper's PATH holds
  only the tools it needs.

CI (checks.unit-tests in flake.nix) provides every shell through
PENGUIN_TEST_SHELLS, see nix/test-shells.nix. Locally:

    nix build .#test-shells -o /tmp/shells
    PENGUIN_TEST_SHELLS=/tmp/shells pytest tests/unit/test_wrapper_shells.py

Without it, a shell that is not installed is skipped.
"""
import os
import pty
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from test_run_teardown import FAKE_ENGINE

REPO_ROOT = Path(__file__).resolve().parents[2]
WRAPPER = REPO_ROOT / "penguin"
RESOURCES = REPO_ROOT / "src" / "resources"

pytestmark = pytest.mark.skipif(not WRAPPER.is_file(), reason="needs the penguin wrapper")

BASHES = ["bash-3.2", "bash-4.2", "bash-4.4", "bash-5"]
CALLERS = ["bash-3.2", "bash-5", "zsh", "fish", "dash", "busybox"]


def xfail(reason):
    """A known bug on main. Strict: fixing it means removing the mark."""
    return pytest.mark.xfail(strict=True, reason=reason)


# --- shells and tools ----------------------------------------------------------

def shell_path(name):
    """The shell called ``name``; skips the test if this machine has none. In
    CI every shell is there, so a missing one fails instead."""
    provided = os.environ.get("PENGUIN_TEST_SHELLS")
    if provided:
        path = Path(provided) / name
        assert path.exists(), f"PENGUIN_TEST_SHELLS has no {name}"
        return str(path.resolve())
    program, _, version = name.partition("-")
    path = shutil.which(program)
    if path and version:
        have = subprocess.run([path, "-c", "echo $BASH_VERSION"], capture_output=True, text=True).stdout
        path = path if have.startswith(version + ".") else None
    if not path:
        pytest.skip(f"no {name} on this machine (see PENGUIN_TEST_SHELLS)")
    return path


def shell_argv(name):
    return [shell_path(name)] + (["sh"] if name == "busybox" else [])


def quote(name, arg):
    """``arg`` as one word of a command line typed into shell ``name``."""
    if name == "fish":
        return "'" + arg.replace("\\", "\\\\").replace("'", "\\'") + "'"
    return shlex.quote(arg)


# Every program the wrapper and the install scripts run on the host. One that
# is missing here shows up as "command not found" in a test.
TOOLS = ("awk basename cat chmod cut date dirname env find grep head id mkdir mktemp mv realpath rm "
         "sed sha256sum sleep sort stat tee timeout touch tr uname wc").split()

# What differs on macOS and the BSDs: no timeout, sha256sum or (before macOS 13)
# realpath, no GNU long options, other options for stat, padded wc output.
BSD_MISSING = {"timeout", "sha256sum", "realpath"}
BSD_REJECTS = {
    "date": "-d*|-I*", "grep": "-P*|-*P", "mktemp": "-p*", "readlink": "-f|-e|-m",
    "sed": "-i|-r|-z", "stat": "-c*", "head": "-n-*|-c-*", "sort": "-V|-h", "find": "-printf|-regextype",
}
BSD_SHIM = """#!/bin/sh
for a; do
  case "$a" in
    --) break ;;
    --*|{rejects}) echo "{name}: illegal option $a" >&2; exit 1 ;;
  esac
done
{run}
"""
BSD_RUN = {
    "stat": '[ "$1" = -f ] || exit 1; shift; exec {real} -c "$@"',
    "wc": '{real} "$@" | while read -r n; do printf "%8s\\n" "$n"; done',
    "shasum": '[ "$1 $2" = "-a 256" ] || exit 1; shift 2; exec {real} "$@"',
}


def _executable(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)
    return path


@pytest.fixture(scope="session")
def tools(tmp_path_factory):
    """tools(flavour) -> a directory with only the host programs in TOOLS."""
    made = {}

    def make(flavour):
        if flavour in made:
            return made[flavour]
        d = tmp_path_factory.mktemp(flavour)
        if flavour == "gnu":
            for t in TOOLS:
                (d / t).symlink_to(shutil.which(t))
        elif flavour == "busybox":
            busybox = shell_path("busybox")
            applets = subprocess.run([busybox, "--list"], capture_output=True, text=True, check=True).stdout.split()
            for t in TOOLS:
                assert t in applets, f"busybox has no {t}"
                (d / t).symlink_to(busybox)
        elif flavour == "bsd":
            (d / "python3").symlink_to(sys.executable)
            real = {t: shutil.which(t) for t in TOOLS if t not in BSD_MISSING}
            real.update(shasum=shutil.which("sha256sum"), readlink=shutil.which("readlink"))
            for t, path in real.items():
                if t == "rm":   # used without options that differ
                    (d / t).symlink_to(path)
                    continue
                _executable(d / t, BSD_SHIM.format(
                    name=t, rejects=BSD_REJECTS.get(t, "--*"),
                    run=BSD_RUN.get(t, 'exec {real} "$@"').format(real=path)))
        made[flavour] = d
        return d
    return make


# --- running the wrapper ---------------------------------------------------------

class Host:
    """A stand-in host: a HOME, a penguin checkout with the wrapper, a working
    directory with projects, and the engines installed on it."""

    def __init__(self, tmp_path, tools):
        self.root, self.tools = tmp_path, tools
        self.bin, self.cwd = tmp_path / "bin", tmp_path / "work"
        self.home, self.repo = tmp_path / "home", tmp_path / "checkout"
        self.log, self.argv = tmp_path / "engine.log", tmp_path / "engine.argv"
        self.kvm = tmp_path / "dev-kvm"   # absent: whether this host has KVM must not matter
        for d in (self.bin, self.cwd, self.home):
            d.mkdir()
        for d in ("src/penguin", "pengutils", "pyplugins"):
            (self.repo / d).mkdir(parents=True)
        for p in ("proj", "proj2"):
            self.project(self.cwd / "projects" / p)
        (self.cwd / "fw.bin").write_text("")

    @staticmethod
    def project(path):
        path.mkdir(parents=True)
        (path / "config.yaml").write_text("core: {}\n")
        return path

    def engine(self, name):
        return _executable(self.bin / name, FAKE_ENGINE.format(log=self.log))

    def wrapper(self, bash):
        """The wrapper, run by this bash: /usr/bin/env, which its first line
        names, is absent in the nix build sandbox."""
        text = WRAPPER.read_text().replace("/dev/kvm", str(self.kvm))
        first, rest = text.split("\n", 1)
        assert first == "#!/usr/bin/env bash"
        return _executable(self.repo / "penguin", f"#!{bash}\n{rest}")

    def env(self, flavour="gnu", **env):
        base = dict(HOME=str(self.home), PATH=f"{self.bin}:{self.tools(flavour)}", TERM="dumb",
                    LC_ALL="C.UTF-8", TMPDIR=str(self.root),
                    FAKE_ENGINE_ARGV=str(self.argv), FAKE_ENGINE_NO_CONTAINER="1", FAKE_ENGINE_PS="")
        base.update(env)
        return {k: v for k, v in base.items() if v is not None}

    def calls(self):
        """Each engine call as its list of arguments."""
        if not self.argv.exists():
            return []
        words = self.argv.read_text().split("\0")[:-1]
        calls = []
        while words:
            n = int(words.pop(0))
            calls.append(words[:n])
            del words[:n]
        return calls

    def __call__(self, *args, bash="bash-5", engine="docker", flavour="gnu", cwd=None, argv=None, **env):
        """Run the wrapper; ``argv`` replaces the command line (its first
        word is then the caller's). Returns status, output and engine calls."""
        for e in filter(None, engine.split()):
            self.engine(e)
        for f in (self.log, self.argv):
            f.unlink(missing_ok=True)
        wrapper = self.wrapper(shell_path(bash))
        proc = subprocess.run(argv or [str(wrapper), *map(str, args)], cwd=cwd or self.cwd,
                              env=self.env(flavour, **env), capture_output=True, text=True,
                              timeout=60, stdin=subprocess.DEVNULL, start_new_session=True)
        calls = self.calls()
        return SimpleNamespace(status=proc.returncode, out=proc.stdout, err=proc.stderr, calls=calls,
                               run=next((Run(c) for c in calls if c[0] == "run"), None))


class Run(list):
    """The arguments of the engine's `run`."""

    IMAGE = "test:image"

    def values(self, option):
        return [self[i + 1] for i, a in enumerate(self[:-1]) if a == option]

    def command(self, image=IMAGE):
        return self[self.index(image) + 1:]

    def host_path(self, path):
        """The host path a path in the container is, through the -v mounts."""
        for v in self.values("-v"):
            host, _, guest = v.partition(":")
            if path == guest or path.startswith(guest + "/"):
                return host + path[len(guest):]
        return None


@pytest.fixture
def host(tmp_path, tools):
    return Host(tmp_path, tools)


IMAGE = ("--image", Run.IMAGE)

# Messages that mean a shell or tool did not understand the wrapper.
BROKEN = re.compile(r"unbound variable|command not found|not found$|illegal option|invalid option|"
                    r"unrecognized option|syntax error|bad substitution|ambiguous redirect", re.M)


# --- every option and subcommand --------------------------------------------------

def case(id, args, *, status=0, run=None, call=None, has=(), lacks=(), out="", err="", env=None, marks=()):
    """One command line. ``run``: the command in the container. ``call``: an
    engine call. ``has`` / ``lacks``: consecutive arguments of `run`."""
    return pytest.param(SimpleNamespace(args=args.split() if isinstance(args, str) else args, status=status, run=run, call=call, has=has, lacks=lacks,
                                        out=out, err=err, env=env or {}), id=id, marks=marks)


PROJ = "/host_projects/proj"
NAMED = ("--name", "proj")

CASES = [
    # Subcommands
    case("no-command", "", run="penguin"),
    case("help", "--help", run="penguin --help"),
    case("run", "run projects/proj", run=f"penguin run {PROJ}", has=[NAMED, ("-l", "penguin.root={cwd}/projects/proj")]),
    case("run-config", "run projects/proj/config.yaml", run=f"penguin run {PROJ.replace('projects/', '')}/config.yaml",
         has=[NAMED]),
    case("run-options", "run projects/proj --timeout 30 --output out/r1",
         run=f"penguin run {PROJ} --timeout 30 --output /host_out/r1"),
    case("run-missing", "run nowhere", run="penguin run nowhere", lacks=["--name"]),
    case("init", "init fw.bin", run="penguin init /host_work/fw.bin --output_base /host_projects"),
    case("init-output", "init fw.bin --output new/dir", run="penguin init /host_work/fw.bin --output /host_work/new/dir"),
    case("init-help", "init --help", run="penguin init --help"),
    case("other", "patch projects/proj --x", run=f"penguin patch {PROJ} --x", lacks=["--name"]),
    case("compose-init", "compose init projects/proj projects/proj2",
         run="penguin compose init /host_work/projects/proj /host_work/projects/proj2"),
    case("compose-short", "compose projects/proj projects/proj2",
         run="penguin compose /host_work/projects/proj /host_work/projects/proj2"),
    case("compose-run", "compose run compose_projects/c1", run="penguin compose run /host_work/compose_projects/c1"),
    case("compose-run-short", "compose compose_projects/c1", run="penguin compose /host_work/compose_projects/c1"),
    case("reproduce", "reproduce some:image", has=[("some:image",)], lacks=["penguin", Run.IMAGE]),
    case("repro", "repro some:image", has=[("some:image",)], lacks=["penguin", Run.IMAGE]),
    case("reproduce-dev", "--dev --dev-root {repo} reproduce some:image", status=1, out="does not support the --dev flag"),
    case("guest_cmd", "guest_cmd projects/proj uname -a",
         call="exec -it proj python3 /igloo_static/guesthopper/guest_cmd.py uname -a"),
    case("guest-cmd", "--name n1 guest-cmd uname", call="exec -it n1 python3 /igloo_static/guesthopper/guest_cmd.py uname"),
    case("utils-none", "utils ps", run="penguin utils ps", has=[("-w", "/workspace")]),
    case("utils-one", "utils ps projects", env=dict(FAKE_ENGINE_PS="c1"),
         call="exec -w /workspace c1 penguin utils ps /workspace/projects"),
    case("utils-two", "utils ps", env=dict(FAKE_ENGINE_PS="c1 c2"), status=1, out="penguin --name <NAME> utils ps"),
    case("shell-none", "shell", run="bash", has=[("-w", "/workspace")], lacks=["--network", "--stop-timeout"]),
    case("shell-one", "shell", env=dict(FAKE_ENGINE_PS="c1"), call="exec -it -w /workspace c1 bash"),
    case("shell-two", "shell", env=dict(FAKE_ENGINE_PS="c1 c2"), status=1, out="penguin --name <NAME> shell"),
    case("shell-standalone", "--standalone shell", env=dict(FAKE_ENGINE_PS="c1"), run="bash"),
    case("down", "--name c1 down", env=dict(FAKE_ENGINE_NO_CONTAINER=""), call="stop -t 60 c1", out="Removed container: c1"),
    case("clean", "clean", env=dict(FAKE_ENGINE_NO_CONTAINER="", FAKE_ENGINE_PS="c1"), call="rm -f c1"),
    case("teardown-none", "teardown", out="No penguin container found"),
    # Options, which come before the subcommand
    case("wrapper-help", "--wrapper-help", out="Usage: penguin"),
    case("--name", "--name n1 run projects/proj", has=[("--name", "n1"), ("-e", "CONTAINER_NAME=n1")]),
    case("name-suffix", "run projects/proj", env=dict(PENGUIN_NAME_SUFFIX="pod7"), has=[("--name", "proj-pod7")]),
    case("name-in-use", "run projects/proj", env=dict(FAKE_ENGINE_NO_CONTAINER=""), status=1, out="is already in use"),
    case("--subnet", "--subnet 10.9.8.0/24 run projects/proj", has=[("--ip", "10.9.8.2"), ("-e", "CONTAINER_IP=10.9.8.2")]),
    case("--subnet-none", "--subnet none run projects/proj", lacks=["--network", "--ip"]),
    case("subnet-env", "run projects/proj", env=dict(PENGUIN_SUBNET="10.9.7.0/24"), has=[("--ip", "10.9.7.2")]),
    case("subnet-in-use", "--subnet 10.9.8.0/24 run projects/proj", env=dict(FAKE_ENGINE_CREATE="exit 1"), status=1,
         err="could not create a network for requested subnet"),
    case("subnet-none-free", "run projects/proj", env=dict(FAKE_ENGINE_CREATE="exit 1"), status=1, err="no available"),
    case("--extra_docker_args", ["--extra_docker_args", "-p 8000:80 --privileged", "run", "projects/proj"],
         has=[("-p", "8000:80", "--privileged")]),
    case("--replace", "--replace run projects/proj", has=[NAMED]),
    case("--force-name", "--force-name run projects/proj", has=[NAMED]),
    case("--podman", "--podman run projects/proj", status=1, err="'podman' not found"),
    case("--verbose", "--verbose run projects/proj", out="Mappings from host paths"),
    case("--docker", "--docker run projects/proj", run=f"penguin run {PROJ}"),
    case("--engine", "--engine docker run projects/proj", run=f"penguin run {PROJ}"),
    case("engine-missing", "--engine nerdctl run projects/proj", status=1, err="'nerdctl' not found"),
    case("--dev", "--dev --dev-root {repo} run projects/proj",
         has=[("-v", "{repo}/src:/pkg"), ("-e", "PYTHONPATH=/pkg:/pengutils:/pyplugins")]),
    case("--pydev", "--pydev --pydev-root {repo} run projects/proj", has=[("-v", "{repo}/pyplugins:/pyplugins")]),
    case("dev-env", "--dev run projects/proj", env=dict(PENGUIN_DEV_ROOT="{repo}"), has=[("-v", "{repo}/src:/pkg")]),
    case("dev-not-a-checkout", "--dev run projects/proj", status=1, err="is not a penguin worktree"),
    case("--dev-static", "--dev-static frag run projects/proj",
         has=[("-v", "{cwd}/frag/armel/tool:/igloo_static/armel/tool:ro")]),
    case("dev-static-missing", "--dev-static nope run projects/proj", status=1, err="is not a directory"),
    case("stop-timeout", "run projects/proj", env=dict(PENGUIN_STOP_TIMEOUT="5"), has=[("--stop-timeout", "5")]),
    case("stop-timeout-bad", "run projects/proj", env=dict(PENGUIN_STOP_TIMEOUT="5s"), status=2, err="whole number"),
    case("host-mounts", "run projects/proj", env=dict(PENGUIN_HOST_MOUNT_FROM="{cwd}", PENGUIN_HOST_MOUNT_TO="/node"),
         has=[("-v", "/node/projects:/host_projects")]),
    case("run-fails", "run projects/proj", env=dict(FAKE_ENGINE_RUN="exit 3"), status=3),
]


def _check(host, c, **how):
    (host.cwd / "compose_projects" / "c1").mkdir(parents=True, exist_ok=True)
    (host.cwd / "compose_projects" / "c1" / "compose.yaml").write_text("")
    (host.cwd / "frag" / "armel").mkdir(parents=True, exist_ok=True)
    (host.cwd / "frag" / "armel" / "tool").write_text("")

    def fill(s):
        return s.replace("{cwd}", str(host.cwd)).replace("{repo}", str(host.repo))
    r = host(*IMAGE, *map(fill, c.args), **how, **{k: fill(v) for k, v in c.env.items()})
    assert r.status == c.status, r.err
    assert not BROKEN.search(r.err) or c.err in r.err, r.err
    assert c.out in r.out and c.err in r.err
    if c.run is not None:
        assert " ".join(r.run.command()) == c.run
    if c.call is not None:
        assert c.call in [" ".join(x) for x in r.calls]
        assert r.run is None
    for words in c.has:
        words = [fill(w) for w in words]
        assert any(r.run[i:i + len(words)] == words for i in range(len(r.run))), (words, r.run)
    for word in c.lacks:
        assert word not in r.run
    if c.status and c.status != 3:
        assert r.run is None   # refused before a container started
    return r


@pytest.mark.parametrize("bash", BASHES)
@pytest.mark.parametrize("c", CASES)
def test_command_line(host, bash, c):
    _check(host, c, bash=bash)


@pytest.mark.parametrize("flavour", ["busybox", "bsd"])
@pytest.mark.parametrize("c", CASES)
def test_command_line_with_other_tools(host, flavour, c):
    _check(host, c, flavour=flavour, bash="bash-3.2" if flavour == "bsd" else "bash-5")


# --- arguments and paths ------------------------------------------------------------

ARGS = ["", "two words", " lead and trail ", "*", "*.bin", "[a-z]*", "it's", 'say "hi"', "$HOME", "$(id)", "`id`",
        "back\\slash\\", "a\nb", "\ttab", "~", "a;b|c&d", "#no", "!x", "{a,b}", "-", "--", "--flag=a b", "ünï", "%s\\n"]


@pytest.mark.parametrize("caller", CALLERS)
def test_arguments_arrive_as_typed(host, caller):
    wrapper = host.repo / "penguin"
    line = " ".join(quote(caller, str(a)) for a in [wrapper, *IMAGE, "patch", *ARGS])
    r = host(argv=[*shell_argv(caller), "-c", line])
    assert r.status == 0, r.err
    assert r.run.command() == ["penguin", "patch", *ARGS]


@pytest.mark.parametrize("bash", BASHES)
def test_arguments_survive_each_bash(host, bash):
    r = host(*IMAGE, "patch", *ARGS, bash=bash)
    assert r.status == 0 and r.run.command() == ["penguin", "patch", *ARGS]


ODD_DIRS = ["two words", "it's", 'a"b', "$HOME", "a[1]", "a*", "a?", "back\\slash", "R&D", "ünï", "#1", "-dash", "a;b",
            "a\nb"]
PATTERN = "the host path is replaced as a glob pattern, and & in the new one means the match in bash 5.2+"
ODD_DIR_BUGS = {("a[1]", None): PATTERN, ("a*", None): PATTERN, ("back\\slash", None): PATTERN, ("R&D", "bash-5"): PATTERN,
                ("a\nb", None): "the list of mounts is sorted as lines"}


@pytest.mark.parametrize("name, bash", [
    pytest.param(name, bash, marks=[xfail(why) for (n, b), why in ODD_DIR_BUGS.items() if n == name and b in (None, bash)])
    for name in ODD_DIRS for bash in BASHES])
def test_project_in_an_odd_directory(host, bash, name):
    """The project is mounted, and named by its path in the container."""
    proj = host.project(host.cwd / name / "proj")
    r = host(*IMAGE, "run", os.path.join(name, "proj") if name[0] != "-" else proj, bash=bash)
    assert r.status == 0, r.err
    command = r.run.command()
    assert len(command) == 3
    assert r.run.host_path(command[2]) == str(proj)
    env = dict(e.split("=", 1) for e in r.run.values("-e"))
    assert r.run.host_path(env["PENGUIN_PROJECT_DIR"]) == str(proj)
    assert f"{proj}:/workspace" in r.run.values("-v")


@pytest.mark.parametrize("how", ["link", "link/proj", "projects/../projects/proj/", "./projects/proj", "{abs}"])
def test_project_by_another_name(host, how):
    (host.cwd / "link").symlink_to(host.cwd / "projects" / "proj" if how == "link" else host.cwd / "projects")
    r = host(*IMAGE, "run", how.replace("{abs}", str(host.cwd / "projects" / "proj")))
    assert r.run.command() == ["penguin", "run", PROJ]
    assert ["-l", f"penguin.root={host.cwd}/projects/proj"] in [r.run[i:i + 2] for i in range(len(r.run))]


@xfail("both are mounted on /host_<name>, which the engine refuses: Duplicate mount point")
def test_two_paths_whose_parents_share_a_name(host):
    a, b = host.project(host.cwd / "a" / "same" / "p1"), host.project(host.cwd / "b" / "same" / "p2")
    r = host(*IMAGE, "diff", a, b)
    guests = [v.rsplit(":", 1)[1] for v in r.run.values("-v")]
    assert len(set(guests)) == len(guests)   # the engine refuses a mount point given twice
    assert [r.run.host_path(p) for p in r.run.command()[2:]] == [str(a), str(b)]


@xfail("arguments that exist as paths on the host are dropped")
def test_guest_cmd_passes_paths_that_also_exist_on_the_host(host):
    r = host(*IMAGE, "guest_cmd", "projects/proj", "ls", "/tmp")
    assert r.calls[-1][-2:] == ["ls", "/tmp"]


@pytest.mark.parametrize("bash", BASHES)
@pytest.mark.parametrize("args", [
    ["--help"],
    pytest.param(["down"], marks=xfail("asks the engine for the label penguin.root=, which podman matches with every run")),
    pytest.param(["shell"], marks=xfail("the same")),
    pytest.param(["utils", "ps"], marks=xfail("the same")),
])
def test_working_directory_deleted(host, bash, args):
    """What needs no directory works; what looks for this directory's run must
    not find another one."""
    (host.cwd / "gone").mkdir()
    r = host(bash=bash, argv=["/bin/sh", "-c", f'cd gone && {shutil.which("rmdir")} ../gone && exec "$@"', "sh",
                              str(host.repo / "penguin"), *IMAGE, *args])
    assert (r.status == 0) == (args == ["--help"])
    assert not any("label=penguin.root=" in c for c in r.calls)


# --- engines ----------------------------------------------------------------------

@pytest.mark.parametrize("bash", ["bash-3.2", "bash-5"])
@pytest.mark.parametrize("engine, rootless", [("docker", "false"), ("podman", "false"), ("podman", "true")])
@pytest.mark.parametrize("kvm", ["none", "usable", "no-access"])
def test_engine_specific_arguments(host, bash, engine, rootless, kvm):
    if kvm != "none":
        host.kvm.write_text("")
        host.kvm.chmod(0o600 if kvm == "usable" else 0)
        if kvm == "no-access" and os.access(host.kvm, os.R_OK):
            pytest.skip("root can open anything")
    r = host(*IMAGE, "run", "projects/proj", engine=engine, bash=bash, FAKE_ENGINE_ROOTLESS=rootless)
    assert r.status == 0, r.err
    rootless = rootless == "true"
    assert r.run.values("--security-opt") == (["label=disable"] if engine == "podman" else [])
    assert r.run.values("-u") == ([] if rootless else [f"{os.getuid()}:{os.getgid()}"])
    device = kvm == "usable" or (kvm == "no-access" and engine == "docker")   # docker's daemon is root
    assert (f"--device={host.kvm}" in r.run) == device
    assert r.run.values("--group-add") == ([] if not device else ["keep-groups"] if rootless else [str(os.getgid())])
    assert ("running without KVM" in r.err) == (kvm == "no-access" and engine == "podman")


@pytest.mark.parametrize("flavour", ["gnu", "busybox", "bsd"])
@pytest.mark.parametrize("installed, args, env, used", [
    ("docker", [], {}, "docker"),
    ("podman", [], {}, "podman"),
    ("docker podman", [], {}, "docker"),
    ("docker podman", [], {"FAKE_ENGINE_INFO": "exit 1"}, "podman"),   # daemon down, or no permission
    ("docker podman", ["--podman"], {}, "podman"),
    ("docker podman", [], {"PENGUIN_CONTAINER_ENGINE": "podman"}, "podman"),
    ("docker podman", ["--engine", "docker"], {"PENGUIN_CONTAINER_ENGINE": "podman"}, "docker"),
    ("docker podman", ["--docker"], {"FAKE_ENGINE_INFO": "exit 1"}, "docker"),   # an explicit choice is kept
])
def test_engine_choice(host, flavour, installed, args, env, used):
    r = host(*IMAGE, *args, "run", "projects/proj", engine=installed, flavour=flavour, **env)
    assert r.status == 0, r.err
    assert ("label=disable" in r.run) == (used == "podman")


def test_a_hung_docker_daemon_does_not_hang_the_wrapper(host):
    start = time.monotonic()
    r = host(*IMAGE, "run", "projects/proj", engine="docker podman", FAKE_ENGINE_INFO="exec sleep 30")
    assert r.status == 0 and "label=disable" in r.run
    assert time.monotonic() - start < 20


@pytest.mark.parametrize("bash", BASHES)
def test_no_engine_installed(host, bash):
    r = host("run", "projects/proj", engine="", bash=bash)
    assert r.status == 1 and "no container engine found" in r.err


# --- terminals and signals ----------------------------------------------------------

@pytest.mark.parametrize("bash", BASHES)
@pytest.mark.parametrize("term", ["dumb", "xterm", None], ids=str)
def test_on_a_terminal(host, bash, term):
    host.engine("docker")
    wrapper = host.wrapper(shell_path(bash))
    main, tty = pty.openpty()
    try:
        proc = subprocess.run([str(wrapper), *IMAGE, "run", "projects/proj"], cwd=host.cwd, env=host.env(TERM=term),
                              stdin=tty, stdout=tty, stderr=subprocess.PIPE, text=True, timeout=60,
                              start_new_session=True)
    finally:
        os.close(tty)
        os.close(main)
    assert proc.returncode == 0, proc.stderr
    assert "-it" in next(c for c in host.calls() if c[0] == "run")


def test_not_on_a_terminal(host):
    assert "-it" not in host(*IMAGE, "run", "projects/proj").run


# A container that stops when signalled, as `docker run` passes the signal on.
WAITING_RUN = """trap "exit 143" TERM; trap "exit 130" INT; : > "$HOME/up"; while :; do sleep 0.05; done"""


@pytest.mark.parametrize("bash", BASHES)
@pytest.mark.parametrize("sig, status", [(signal.SIGINT, 130), (signal.SIGTERM, 143)])
def test_a_signal_ends_the_run_and_removes_its_network(host, bash, sig, status):
    """To the process group, as from a terminal or `timeout`."""
    host.engine("docker")
    proc = subprocess.Popen([str(host.wrapper(shell_path(bash))), *IMAGE, "run", "projects/proj"], cwd=host.cwd,
                            env=host.env(FAKE_ENGINE_RUN=WAITING_RUN), stdin=subprocess.DEVNULL,
                            start_new_session=True)
    try:
        deadline = time.monotonic() + 20
        while not (host.home / "up").exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        os.killpg(proc.pid, sig)
        assert proc.wait(timeout=20) in (status, -sig)   # what a shell reports as `status`
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
    calls = host.calls()
    network = Run(next(c for c in calls if c[0] == "run")).values("--network")[0]
    assert ["network", "rm", network] in calls


@xfail("--dev's temporary directory is only removed after a run that exits 0")
def test_a_failed_run_leaves_no_network_or_temporary_files(host):
    before = set(host.root.iterdir())
    r = host(*IMAGE, "--dev", "--dev-root", host.repo, "run", "projects/proj", FAKE_ENGINE_RUN="exit 3")
    assert r.status == 3
    assert ["network", "rm", r.run.values("--network")[0]] in r.calls
    assert {p.name for p in set(host.root.iterdir()) - before} <= {"engine.log", "engine.argv"}


# --- local builds -------------------------------------------------------------------

@pytest.mark.parametrize("args, image, loaded", [
    (["--build"], "localhost/penguin:dev", True),
    (["--image", "my:tag", "--build"], "my:tag", True),
])
@pytest.mark.parametrize("bash", BASHES)
def test_build(host, bash, args, image, loaded):
    _executable(host.bin / "nix", """#!/bin/sh
echo "$*" > "$HOME/nix"; echo image > result
""")
    r = host(*args, bash=bash)
    assert r.status == 1 and "flake.nix not found" in r.err
    (host.repo / "flake.nix").write_text("")
    r = host(*args, "--help", bash=bash)
    assert r.status == 0, r.err
    assert (host.home / "nix").read_text().split() == ["build", "--accept-flake-config", ".#dockerImage"]
    assert ["load"] in r.calls and ["tag", "rehosting/penguin:latest", image] in r.calls
    assert r.run.command(image) == ["penguin", "--help"]
    r = host(*args, bash=bash)
    assert r.status == 0 and r.run is None and "Exiting as no command" in r.out


def test_build_without_nix(host):
    r = host("--build")
    assert r.status == 1 and "'nix' was not found" in r.err


def test_failed_build(host):
    (host.repo / "flake.nix").write_text("")
    _executable(host.bin / "nix", "#!/bin/sh\nexit 7\n")
    r = host("--build", "--help")
    assert r.status == 7 and r.run is None and ["load"] not in r.calls


@pytest.mark.parametrize("checkout", ["checkout", pytest.param("check out", marks=xfail("unquoted $(pwd)"))])
def test_build_singularity(host, checkout):
    host.repo = host.repo.rename(host.root / checkout)
    (host.repo / "flake.nix").write_text("")
    _executable(host.bin / "nix", "#!/bin/sh\necho image > result\n")
    r = host("--build-singularity", FAKE_ENGINE_RUN="touch .singularity/x.sif")
    assert r.status == 0, r.err
    assert r.run.values("-v")[1] == f"{host.repo}/.singularity:/output"
    assert (host.repo / "penguin.sif").exists()
    r = host("--podman", "--build-singularity", engine="podman")
    assert r.status == 1 and "isn't supported under podman" in r.err


# --- completeness -------------------------------------------------------------------

def test_every_option_and_subcommand_is_tested():
    """A new wrapper option or subcommand needs a line in CASES (or a test)."""
    wrapper = WRAPPER.read_text()
    loop = wrapper[wrapper.index("while [[ $# -gt 0 ]]; do"):wrapper.index("# If command is empty")]
    options = {o for alt in re.findall(r"^ {12}(--[^)]*)\)$", loop, re.M) for o in alt.split("|")}
    subcommands = set(re.findall(r"""\$\{cmd\[0\]\}" == "([^"]+)\"""", wrapper))
    assert len(options) > 15 and len(subcommands) > 8
    tested = {a for c in CASES for a in c.values[0].args}
    tested |= {"--image", "--build", "--build-singularity"}   # IMAGE, and the tests of local builds
    assert options | subcommands <= tested, (options | subcommands) - tested


@pytest.mark.parametrize("option", ["--name", "--image", "--subnet", "--engine", "--dev-root", "--dev-static",
                                    "--extra_docker_args"])
@pytest.mark.parametrize("bash", BASHES)
def test_an_option_without_its_value_runs_nothing(host, bash, option):
    r = host(option, bash=bash)
    assert r.status != 0 and r.run is None and r.err


# --- installers ---------------------------------------------------------------------

class Installer:
    """Runs an install script as the README says: its output, made in the
    image, is piped to `sh` on the host."""

    def __init__(self, host):
        self.host = host
        self.prefix = host.root / "prefix"   # stands in for /usr/local
        self.src = host.root / "image"
        (self.prefix / "bin").mkdir(parents=True)

    def script(self, name):
        """What `docker run rehosting/penguin <name>` prints."""
        for tool in ("penguin", "fw2tar"):
            _executable(self.src / "src" / f"{tool}_wrapper", WRAPPER.read_text())
        # fw2tar's installers are the same scripts as ours, for its own
        # wrapper: see src/resources in rehosting/fw2tar.
        for n in ("penguin_install", "penguin_install.local"):
            text = (RESOURCES / n).read_text().replace("/usr/local/", f"{shlex.quote(str(self.src))}/")
            # but the destination is on the host
            text = text.replace(f"{shlex.quote(str(self.src))}/bin/penguin", "/usr/local/bin/penguin")
            _executable(self.src / "bin" / n, text)
            _executable(self.src / "bin" / n.replace("penguin", "fw2tar"), FW2TAR_INSTALL[n])
        proc = subprocess.run([shutil.which("bash"), str(self.src / "bin" / name)], capture_output=True, text=True,
                              env=self.host.env(), timeout=60)
        assert proc.returncode == 0 and not proc.stderr, proc.stderr
        return proc.stdout

    def __call__(self, name, sh="dash", flavour="gnu", **env):
        self.host.engine("docker")
        # `sudo` only here: runs its command on the stand-in for /usr/local
        _executable(self.host.bin / "sudo", f"""#!/bin/sh
for a; do shift; case "$a" in /usr/local/*) a="{self.prefix}${{a#/usr/local}}" ;; esac; set -- "$@" "$a"; done
exec "$@"
""")
        env = {**self.host.env(flavour, **env)}
        return subprocess.run(shell_argv(sh), input=self.script(name), capture_output=True, text=True,
                              env=env, cwd=self.host.cwd, timeout=60)


FW2TAR_INSTALL = {
    "penguin_install": "#!/bin/sh\necho 'echo fw2tar installed'\n",
    # The PATH line, as fw2tar's own installer writes it.
    "penguin_install.local": """#!/bin/sh
echo "echo 'export PATH="\\$HOME/.local/bin:\\$PATH"' >> \\$HOME/.bashrc"
""",
}


@pytest.fixture
def install(host):
    return Installer(host)


@pytest.mark.parametrize("sh", ["bash-3.2", "bash-5", "zsh", "dash", "busybox"])
@pytest.mark.parametrize("name", ["penguin_install", "penguin_install.local"])
def test_installed_wrapper_is_the_wrapper(install, sh, name):
    r = install(name, sh=sh)
    assert r.returncode == 0 and not BROKEN.search(re.sub(".*tput.*", "", r.stderr)), r.stderr
    where = (install.prefix if name == "penguin_install" else install.host.home / ".local") / "bin" / "penguin"
    assert where.read_text() == WRAPPER.read_text()
    assert os.access(where, os.X_OK)


# How a new terminal starts each shell, and how to ask it for a program.
TERMINALS = {
    "bash": ("bash-5", ["-i", "-c"]),
    "bash-login": ("bash-3.2", ["-l", "-i", "-c"]),   # macOS's Terminal
    "zsh": ("zsh", ["-i", "-c"]),
    "fish": ("fish", ["-i", "-c"]),
    "dash": ("dash", ["-l", "-c"]),
    "busybox": ("busybox", ["-l", "-c"]),
}


def _found(host, terminal):
    shell, options = TERMINALS[terminal]
    env = host.env(SHELL=f"/bin/{shell.split('-')[0]}")
    proc = subprocess.run([*shell_argv(shell), *options, "command -v penguin"], env=env, cwd=host.cwd,
                          capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, start_new_session=True)
    return proc.stdout.strip().splitlines()[-1:]


BASHRC_ONLY = xfail("the installer only writes ~/.bashrc")


@pytest.mark.parametrize("terminal", [
    pytest.param(t, marks=[] if t == "bash" else [BASHRC_ONLY]) for t in TERMINALS])
def test_a_new_terminal_finds_penguin(install, terminal):
    shell = TERMINALS[terminal][0].split("-")[0]
    if terminal == "bash-login":
        _executable(install.host.bin / "uname", "#!/bin/sh\necho Darwin\n")
    assert install("penguin_install.local", SHELL=f"/bin/{shell}").returncode == 0
    assert _found(install.host, terminal) == [str(install.host.home / ".local/bin/penguin")]


@xfail("a PATH line is appended by every install, twice (fw2tar's installer adds its own)")
def test_reinstalling_changes_the_shell_config_once(install):
    install("penguin_install.local", SHELL="/bin/bash")
    install("penguin_install.local", SHELL="/bin/bash")
    text = (install.host.home / ".bashrc").read_text()
    assert text.count(".local/bin") == 1


@pytest.mark.parametrize("name", [pytest.param("home dir", marks=xfail("unquoted $HOME")), "it's"])
def test_install_into_an_odd_home(install, name):
    install.host.home = install.host.root / name
    install.host.home.mkdir()
    r = install("penguin_install.local", SHELL="/bin/bash")
    assert r.returncode == 0, r.stderr
    assert (install.host.home / ".local/bin/penguin").read_text() == WRAPPER.read_text()
    assert (install.host.home / ".bashrc").exists()
