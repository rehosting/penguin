"""The container's guest command names all run guesthopper's own client.

``guest_cmd`` and ``penguin utils guest-cmd`` once had their own copies of its
protocol, which stopped working when the agent's protocol changed. The client
is a stand-in here that reports how it was started.
"""
import json
import os
import pty
import subprocess
import sys

import pytest
import yaml

CLIENT = "/igloo_static/guesthopper/guest_cmd.py"
FAKE_CLIENT = """
import json, os, sys
print(json.dumps({"argv": sys.argv[1:], "tty": os.isatty(1)}), flush=True)
os.write(1, b"\\xff\\n")
print("to stderr", file=sys.stderr)
sys.exit(7)
"""
# Words that a shell or click would change or act on.
WORDS = ["sh", "-c", 'echo "$1" | wc', "--", "two words", "", "--help", "-v", "--dir", "*", "$HOME"]

PENGUIN = "from penguin.__main__ import cli as main"
GUEST_CMD = "from pengutils.utils.cli_guest_cmd import guest_cmd as main"


@pytest.fixture
def run(tmp_path):
    client = tmp_path / "guest_cmd.py"
    client.write_text(FAKE_CLIENT)

    def start(entry, *args, **kw):
        # Only the client's path is replaced, where the process is started.
        code = f"""
import os, subprocess, sys
fix = lambda argv: [{str(client)!r} if a == {CLIENT!r} else a for a in argv]
execv, popen = os.execv, subprocess.run
os.execv = lambda path, argv: execv(path, fix(argv))
subprocess.run = lambda argv, **kw: popen(fix(argv), **kw)
{entry}
main()
"""
        kw = {"capture_output": True, "stdin": subprocess.DEVNULL, **kw}
        return subprocess.run([sys.executable, "-c", code, *args], timeout=60, **kw)
    return start


def check(r, argv):
    first, rest = r.stdout.split(b"\n", 1)
    assert json.loads(first)["argv"] == argv, r.stderr
    assert (rest, r.returncode) == (b"\xff\n", 7)
    assert r.stderr.endswith(b"to stderr\n")


def test_guest_cmd(run):
    check(run(GUEST_CMD, "--socket", "/s", *WORDS), ["--socket", "/s", "--port", "12341234", *WORDS])


def test_penguin_guest(run):
    check(run(PENGUIN, "guest", "--socket", "/s", *WORDS), ["--socket", "/s", *WORDS])


@pytest.mark.parametrize("separator", [[], ["--"]])
def test_utils_guest_cmd(run, tmp_path, separator):
    session = tmp_path / "compose"
    device = session / ".compose" / "one"
    device.mkdir(parents=True)
    (session / "compose.yaml").write_text("{}\n")
    (device / "instance.yaml").write_text(yaml.dump({"name": "one"}))
    (device / "runtime.yaml").write_text(yaml.dump({"guest_cmd": True, "vsock_uds_path": "/s1"}))
    check(run(PENGUIN, "utils", "guest-cmd", "--dir", str(session), "one", *separator, *WORDS),
          ["--socket", "/s1", *WORDS])


def test_penguin_guest_gives_the_client_the_terminal(run):
    # --shell needs it: with the output captured, nothing showed until the end.
    parent, child = pty.openpty()
    try:
        run(PENGUIN, "guest", "--socket", "/s", "--shell", capture_output=False, stdin=child, stdout=child,
            stderr=subprocess.DEVNULL)
        os.set_blocking(parent, False)   # no output fails the test, it does not hang it
        assert json.loads(os.read(parent, 4096).split(b"\r\n")[0]) == {"argv": ["--socket", "/s", "--shell"],
                                                                      "tty": True}  # noqa: E128
    finally:
        os.close(child)
        os.close(parent)
