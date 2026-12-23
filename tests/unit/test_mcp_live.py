"""penguin.mcp.live against a fake remotectrl socket and a fake guest agent."""
import json
import socket
import threading

import pytest
import yaml

from penguin.mcp import live as live_module

# The parts of guesthopper's guest_cmd.py that live.py uses.
AGENT = '''
import struct
FRAME_REQUEST, FRAME_PING, FRAME_STDOUT, FRAME_STDERR, FRAME_EXIT, FRAME_ERROR = 1, 4, 16, 17, 18, 19
PING_INTERVAL_S, FRAME_READ_TIMEOUT_S = 0.05, 5
class GuestCommandError(RuntimeError): pass
def prepare_command(c): return c
def write_frame(s, t, p=b""):
    p = p.encode() if isinstance(p, str) else p
    s.sendall(bytes([t]) + struct.pack(">I", len(p)) + p)
def _exact(s, n):
    b = b""
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d: raise GuestCommandError("closed")
        b += d
    return b
def read_frame(s):
    h = _exact(s, 5)
    return h[0], _exact(s, struct.unpack(">I", h[1:])[0])
def _recv_line(s):
    b = b""
    while not b.endswith(b"\\n"): b += _exact(s, 1)
    return b
'''


@pytest.fixture
def live(tmp_path, monkeypatch):
    (tmp_path / "agent.py").write_text(AGENT)
    monkeypatch.setattr(live_module, "GUEST_CMD_PY", str(tmp_path / "agent.py"))
    live_module._agent.cache_clear()
    yield live_module
    live_module._agent.cache_clear()


class Run:
    """A results directory with both sockets served from threads."""

    def __init__(self, path):
        self.path = path
        self.hooks, self.commands, self.next_id = {}, [], 1
        self.place = lambda cmd: {"state": "placed", "offsets": [64]}
        self.agent = lambda sock, request, mod: None
        (path / "runtime.yaml").write_text(yaml.dump({"vsock_uds_path": str(path / "v"), "project": str(path)}))
        self._serve("remotectrl.sock", self._control)
        self._serve("v", self._guest)

    def __str__(self):
        return str(self.path)

    def _serve(self, name, handler):
        server = socket.socket(socket.AF_UNIX)
        server.bind(str(self.path / name))
        server.listen()

        def loop():
            while True:
                conn, _ = server.accept()
                threading.Thread(target=self._one, args=(conn, handler), daemon=True).start()
        threading.Thread(target=loop, daemon=True).start()

    @staticmethod
    def _one(conn, handler):
        with conn:
            try:
                handler(conn)
            except (OSError, RuntimeError):
                pass

    def _control(self, conn):
        cmd = json.loads(b"".join(iter(lambda: conn.recv(4096), b"")))
        self.commands.append(cmd)
        reply = {"status": "success"}
        if cmd["type"] in ("uprobe", "syscall"):
            self.hooks[self.next_id] = {"id": self.next_id, "logfile": cmd["logfile"], "action": cmd["action"],
                                        "target": cmd.get("path") or cmd["name"], **self.place(cmd)}
            reply["id"] = self.next_id
            self.next_id += 1
        elif cmd["type"] == "list":
            reply["hooks"] = list(self.hooks.values())
        elif cmd["type"] == "disable":
            del self.hooks[cmd["id"]]
        conn.sendall(json.dumps(reply).encode())

    def _guest(self, conn):
        mod = {}
        exec(AGENT, mod)
        assert mod["_recv_line"](conn) == b"CONNECT 12341234\n"
        conn.sendall(b"OK 12341234\n")
        self.agent(conn, json.loads(mod["read_frame"](conn)[1]), mod)


@pytest.fixture
def run(tmp_path):
    # Unix socket paths are short; pytest's directories may not be.
    try:
        yield Run(tmp_path)
    except OSError as e:
        pytest.skip(f"temporary path too long for a socket: {e}")


def answer(out=b"", err=b"", code=0):
    def agent(conn, request, mod):
        mod["write_frame"](conn, mod["FRAME_STDOUT"], out)
        mod["write_frame"](conn, mod["FRAME_STDERR"], err)
        mod["write_frame"](conn, mod["FRAME_EXIT"], json.dumps({"code": code, "reason": "exited"}))
    return agent


def test_exec_labels_cleans_and_caps(live, run):
    run.agent = answer(b"\x1b[31mred\x1b[0m\x07\n" + b"x" * 5000, b"oops", 3)
    out = live.guest_exec("ls", max_chars=300, run=str(run))
    assert out["exit_code"] == 3 and not out["timed_out"]
    assert out["stdout_dropped_bytes"] == 5014 - 300 and "stderr_dropped_bytes" not in out
    assert out["untrusted_guest_data"]["stdout"].startswith("red\nxxx")
    assert out["untrusted_guest_data"]["stderr"] == "oops"


def test_exec_ends_a_silent_command_by_wall_clock(live, run):
    pings = []

    def agent(conn, request, mod):
        mod["write_frame"](conn, mod["FRAME_STDOUT"], b"partial")
        while True:
            pings.append(mod["read_frame"](conn)[0])
    run.agent = agent
    out = live.guest_exec("sleep 60", timeout_s=1, run=str(run))
    assert out["timed_out"] and out["exit_code"] is None
    assert out["untrusted_guest_data"]["stdout"] == "partial"
    assert set(pings) == {4}


def test_exec_as_firmware_quotes_the_command(live, run):
    seen = []
    run.agent = lambda conn, request, mod: (seen.append(request["cmd"]), answer()(conn, request, mod))
    live.guest_exec("echo 'a b'", as_firmware=True, run=str(run))
    assert seen[0].endswith("nsenter -t 1 -u /igloo/utils/sh -c 'echo '\"'\"'a b'\"'\"''")


def test_trace_and_hits(live, run):
    trace = live.trace_function("/bin/x", "check", ["%s", "%d"], "%d", process="x", run=str(run))["trace"]
    sent = next(c for c in run.commands if c["type"] == "uprobe")
    assert (sent["action"], sent["process_filter"]) == ("print %s, %d = %d", "x")
    assert "hint" in live.trace_hits(trace, run=str(run))

    # A string with a newline is still one hit, and paging never splits it.
    (run.path / sent["logfile"]).write_text('x:check("a\nb", 1) = 0\nx:check("c", 2) = 1\nx:check("unfin')
    first = live.trace_hits(trace, max_lines=1, run=str(run))
    assert first["untrusted_guest_data"]["hits"] == ['x:check("a\nb", 1) = 0'] and first["more"]
    second = live.trace_hits(trace, first["next_cursor"], run=str(run))
    assert second["untrusted_guest_data"]["hits"] == ['x:check("c", 2) = 1']

    assert live.trace_remove(run=str(run)) == {"removed": [trace]}
    assert live.trace_list(run=str(run)) == {"traces": []}
    assert live.trace_hits(trace, run=str(run))["untrusted_guest_data"]["hits"]


@pytest.mark.parametrize("placed, says", [
    ({"state": "failed"}, "could not place"),
    ({"state": "placed", "offsets": [0]}, "no symbol"),
])
def test_a_probe_that_cannot_fire_is_an_error(live, run, placed, says):
    run.place = lambda cmd: placed
    with pytest.raises(live.ToolError, match=says):
        live.trace_function("/bin/x", "check", run=str(run))
    assert run.hooks == {}


def test_only_plain_formats_reach_hooklogger(live, run):
    for bad in ("bp", "break", "RemoteCtrl.uninit", "%d = %d", "%n", ""):
        with pytest.raises(live.ToolError, match="not an argument format"):
            live.trace_function("/bin/x", "f", [bad], run=str(run))
    with pytest.raises(live.ToolError, match="not a system call"):
        live.trace_syscall("on_all_sys_enter; x", run=str(run))
    with pytest.raises(live.ToolError, match="not a trace"):
        live.trace_hits("../../etc/passwd", run=str(run))
    assert run.commands == []


def test_console_tail_and_wait(live, run):
    log = run.path / "console.log"
    log.write_text("".join(f"line {i}\n" for i in range(1000)))
    out = live.console(-20, run=str(run))
    assert out["untrusted_guest_data"]["lines"] == ["line 998", "line 999"]
    threading.Timer(0.3, lambda: log.open("a").write("SERVICE UP\n")).start()
    out = live.console(out["next_cursor"], wait_for="SERVICE", wait_s=5, run=str(run))
    assert out["found"] and out["untrusted_guest_data"]["lines"] == ["SERVICE UP"]
    # Found on a later page too, and "not found" ends.
    assert live.console(0, wait_for="line 900", max_lines=10, run=str(run))["found"]
    assert not live.console(0, wait_for="nothing", run=str(run))["found"]


def test_console_can_be_waited_for_from_the_start(live, tmp_path):
    threading.Timer(0.3, lambda: (tmp_path / "console.log").write_text("booted\n")).start()
    assert live.console(wait_for="booted", wait_s=5, run=str(tmp_path))["found"]


def test_rollback_needs_a_checkpoint_of_this_run(live, run, monkeypatch):
    monkeypatch.setattr(live, "_tags", lambda _: ["agent_old", "none"])
    monkeypatch.setattr(live.time, "sleep", lambda _: None)
    for name in ("old", "none"):
        with pytest.raises(live.ToolError, match="no checkpoint"):
            live.rollback(name, run=str(run))
    assert run.commands == []

    # Traces newer than the checkpoint are removed; the marker proves the load.
    old = live.trace_syscall("open", run=str(run))["trace"]
    (run.path / "checkpoint_old.json").write_text(json.dumps([old]))
    new = live.trace_syscall("read", run=str(run))["trace"]
    run.agent = lambda conn, request, mod: answer(code=int("test -e" in request["cmd"]))(conn, request, mod)
    assert live.rollback("old", run=str(run)) == {"checkpoint": "old", "removed_traces": [new]}
    run.agent = answer(code=0)
    with pytest.raises(live.ToolError, match="did not go back"):
        live.rollback("old", run=str(run))


def test_checkpoint_does_not_replace_a_persons_snapshot(live, run, monkeypatch):
    """A save replaces the project's snapshot that has the same tag."""
    monkeypatch.setattr(live, "_tags", lambda _: ["boot"])
    monkeypatch.setattr(live.time, "sleep", lambda _: None)
    run.agent = answer(code=0)
    assert live.checkpoint("boot", run=str(run))["checkpoint"] == "boot"
    saves = [c for c in run.commands if c["type"] == "snapshot"]
    assert [(c["action"], c["tag"], c["when"]) for c in saves] == [("save", "agent_boot", "now")]
    monkeypatch.setattr(live, "_tags", lambda _: ["agent_boot"])
    with pytest.raises(live.ToolError, match="already a checkpoint"):
        live.checkpoint("boot", run=str(run))


def test_errors_say_what_is_missing(live, tmp_path):
    with pytest.raises(live.ToolError, match="not started"):
        live.trace_list(run=str(tmp_path))
    (tmp_path / "runtime.yaml").write_text("{}")
    with pytest.raises(live.ToolError, match="remotectrl: {}"):
        live.trace_list(run=str(tmp_path))
    with pytest.raises(live.ToolError, match="core.guest_cmd"):
        live.guest_exec("ls", run=str(tmp_path))
