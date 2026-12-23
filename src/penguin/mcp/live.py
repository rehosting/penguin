"""
Look at and change a guest while it runs, without a reboot.

Plain functions that return JSON-safe dicts and raise ToolError with advice, for
a CLI or any other caller. ``register`` offers them as MCP tools, which
``penguin mcp`` does only with ``--allow-live``.

They use what a run already has, over Unix sockets in the run's container:

- the ``remotectrl`` plugin (``remotectrl: {}`` in ``plugins``), for traces and
  checkpoints
- the guest command agent (``core.guest_cmd: true``), through guesthopper's own
  ``guest_cmd.py``

``run`` is a run's results directory; None means the one run in this container.

Whatever the guest wrote or named is under ``untrusted_guest_data``.
"""
import base64
import contextlib
import glob
import importlib.util
import inspect
import json
import os
import re
import secrets
import shlex
import socket
import subprocess
import threading
import time
from functools import lru_cache, wraps
from typing import Annotated, Any

from penguin.common import CoreLoader, yaml

from .project import ToolError, clean

GUEST_CMD_PY = "/igloo_static/guesthopper/guest_cmd.py"
AGENT_PORT = 12341234

DEFAULT_CHARS = 8000
MAX_CHARS = 32000
MAX_LINE = 400

BUSYBOX = "/igloo/utils/busybox"
MARKER = "/igloo/.rollback"

# One argument format of HookLogger (docs/hooklogger.md) that only reads.
# Its action strings can also start a debugger, which would hang the emulator,
# or call a method of any plugin, so nothing else is passed on.
FORMAT = re.compile(r"%(?:proc|fd|[diuxXpscb]|[uix](?:8|16|32|64))(?::out)?")

# The command channel can break for good if it is in use during a checkpoint.
_channel = threading.Lock()


# --- finding and reaching the run -------------------------------------------

def _run_dir(run: str | None, started: bool = True) -> str:
    if run is None:
        from penguin.utils_cli import _scan_qemu_processes
        found = sorted({p["out_dir"] for p in _scan_qemu_processes() if p["out_dir"]})
        if len(found) != 1:
            raise ToolError("No guest is running in this container." if not found else
                            "Several guests are running here; name one: " + ", ".join(found))
        run = found[0]
    if started and not os.path.isfile(os.path.join(run, "runtime.yaml")):
        raise ToolError("The guest has not started yet, or this is not a results directory. "
                        "Try again once the run is up.")
    return os.path.realpath(run)


def _control(run: str, timeout: float = 30, **command) -> dict[str, Any]:
    """Send one command to the run's remotectrl plugin."""
    path = os.path.join(run, "remotectrl.sock")
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(timeout)
            s.connect(path)
            s.sendall(json.dumps(command).encode())
            s.shutdown(socket.SHUT_WR)
            answer = b"".join(iter(lambda: s.recv(65536), b""))
        reply = json.loads(answer)
    except FileNotFoundError:
        raise ToolError("Traces and checkpoints need the remotectrl plugin, which this run does not "
                        "have (or the run is over). Add `remotectrl: {}` to `plugins`, for the next run.") from None
    except ConnectionRefusedError:
        raise ToolError("The run is over.") from None
    except (OSError, ValueError) as e:
        raise ToolError(f"No usable answer from the run's remotectrl plugin: {e}") from None
    if reply.get("status") != "success":
        raise ToolError(f"remotectrl: {reply.get('message', 'failed')}")
    return reply


@lru_cache(maxsize=1)
def _agent():
    """guesthopper's client module, which always matches the agent in the guest."""
    spec = importlib.util.spec_from_file_location("penguin_guest_cmd", GUEST_CMD_PY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- text from the guest ------------------------------------------------------

def _limit(max_chars: int) -> int:
    return max(200, min(int(max_chars), MAX_CHARS))


def _read_lines(path: str, cursor: int, max_lines: int, records: bool = False) -> tuple:
    """Whole lines from byte ``cursor`` of a growing file, the next cursor, and
    whether there is more. A negative cursor counts from the end.

    With ``records``, a line that doesn't start like the first one belongs to
    the line before it: HookLogger writes a string that has newlines as it is.
    """
    try:
        with open(path, "rb") as f:
            size = f.seek(0, os.SEEK_END)
            start = max(0, size + cursor) if cursor < 0 else min(cursor, size)
            f.seek(start)
            if cursor < 0 and start:
                f.readline()  # the rest of a line
                start = f.tell()
            data = f.read(MAX_CHARS * 2)
    except FileNotFoundError:
        return [], max(0, cursor), False
    end = data.rfind(b"\n") + 1
    if not end and len(data) == MAX_CHARS * 2:
        end = len(data)  # one huge line
    raw = re.findall(rb"[^\n]*\n|[^\n]+", data[:end])
    if records and raw:
        first, joined = raw[0].split(b"(")[0] + b"(", []
        for line in raw:
            if joined and not line.startswith(first):
                joined[-1] += line
            else:
                joined.append(line)
        raw = joined
    out, used, taken = [], 0, 0
    for item in raw:
        line = clean(item.decode("utf-8", "replace").rstrip("\r\n"), MAX_LINE)
        if out and (len(out) >= max_lines or used + len(line) > DEFAULT_CHARS):
            break
        out.append(line)
        used += len(line)
        taken += len(item)
    return out, start + taken, start + taken < size


# --- guest commands -------------------------------------------------------------

def _exec(run: str, command: str, timeout_s: float, max_bytes: int) -> dict[str, Any]:
    with open(os.path.join(run, "runtime.yaml")) as f:
        path = (yaml.load(f, Loader=CoreLoader) or {}).get("vsock_uds_path")
    if not path or not os.path.exists(path):
        raise ToolError("This run takes no guest commands: core.guest_cmd is off, the run is over, or it "
                        "is in another container.")
    agent = _agent()
    streams = {agent.FRAME_STDOUT: bytearray(), agent.FRAME_STDERR: bytearray()}
    sizes = dict.fromkeys(streams, 0)
    # The guest has its own limit, but its clock can run at half speed when the
    # host is busy. When we hang up, the agent kills the command.
    give_up, end = time.monotonic() + timeout_s, {"code": None, "reason": "timeout"}
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(10)
            s.connect(path)
            s.sendall(f"CONNECT {AGENT_PORT}\n".encode())
            if agent._recv_line(s).strip() != f"OK {AGENT_PORT}".encode():
                raise ToolError("The guest's command agent did not accept the connection. It may not be up "
                                "yet; core.guest_cmd must be on.")
            agent.write_frame(s, agent.FRAME_REQUEST, json.dumps(
                {"verb": "exec", "cmd": agent.prepare_command(command), "deadline": timeout_s}))
            while (left := give_up - time.monotonic()) > 0:
                s.settimeout(min(left, agent.PING_INTERVAL_S))
                try:
                    # Wait without taking anything, so a timeout cannot split a frame.
                    if not s.recv(1, socket.MSG_PEEK):
                        raise ToolError("The guest's command agent closed the connection.")
                except TimeoutError:
                    agent.write_frame(s, agent.FRAME_PING)
                    continue
                s.settimeout(agent.FRAME_READ_TIMEOUT_S)
                kind, payload = agent.read_frame(s)
                if kind in streams:
                    sizes[kind] += len(payload)
                    streams[kind] += payload[:max_bytes - len(streams[kind])]
                elif kind == agent.FRAME_EXIT:
                    end = json.loads(payload)
                    break
                elif kind == agent.FRAME_ERROR:
                    raise ToolError(f"guest agent: {clean(payload.decode('utf-8', 'replace'), MAX_LINE)}")
    except TimeoutError:
        raise ToolError("The guest does not answer. If a checkpoint was just made or restored, the command "
                        "channel may be broken for the rest of this run; traces still work.") from None
    except (OSError, ValueError, agent.GuestCommandError) as e:
        raise ToolError(f"The guest command failed: {e}") from None
    return {"exit_code": end.get("code"), "reason": end.get("reason"),
            "stdout": bytes(streams[agent.FRAME_STDOUT]), "stdout_bytes": sizes[agent.FRAME_STDOUT],
            "stderr": bytes(streams[agent.FRAME_STDERR]), "stderr_bytes": sizes[agent.FRAME_STDERR]}


def guest_exec(command: str, timeout_s: float = 30, max_chars: int = DEFAULT_CHARS,
               as_base64: bool = False, as_firmware: bool = False,
               run: str | None = None) -> dict[str, Any]:
    """Run a shell command line in the guest, as root.

    Syscall hooks skip Penguin's own processes, and so these commands, unless
    ``as_firmware`` is set.
    """
    if not command.strip():
        raise ToolError("Give a command.")
    if as_firmware:
        # Penguin knows firmware processes by their UTS namespace, init's.
        command = f"exec {BUSYBOX} nsenter -t 1 -u /igloo/utils/sh -c {shlex.quote(command)}"
    timeout_s, limit = max(1, min(float(timeout_s), 600)), _limit(max_chars)
    if as_base64:
        limit = limit * 3 // 4
    with _channel:
        out = _exec(_run_dir(run), command, timeout_s, limit)
    show = (lambda b: base64.b64encode(b).decode()) if as_base64 else (lambda b: clean(b.decode("utf-8", "replace"), limit))
    result = {"exit_code": out["exit_code"], "timed_out": out["reason"] == "timeout"}
    for name in ("stdout", "stderr"):
        if (dropped := out[f"{name}_bytes"] - len(out[name])):
            result[f"{name}_dropped_bytes"] = dropped
    return {**result, "untrusted_guest_data": {"stdout": show(out["stdout"]), "stderr": show(out["stderr"])}}


# --- traces -----------------------------------------------------------------------
#
# A trace is a HookLogger hook that writes to a file of its own. The file is
# named after the trace, so nothing has to be remembered between calls.

def _log(run: str, trace: str) -> str:
    if not re.fullmatch(r"t[0-9a-f]{6}", trace):
        raise ToolError(f"{trace!r} is not a trace. See trace_list.")
    return os.path.join(run, f"trace_{trace}.log")


def _hooks(run: str) -> dict[str, dict[str, Any]]:
    """The run's hooks that are traces of ours, by trace name."""
    out = {}
    for hook in _control(run, type="list")["hooks"]:
        if (m := re.fullmatch(r"trace_(t[0-9a-f]{6})\.log", hook.get("logfile") or "")):
            out[m.group(1)] = hook
    return out


def _formats(formats: list[str]) -> str:
    for f in formats:
        if not FORMAT.fullmatch(f):
            raise ToolError(f"{f!r} is not an argument format. Use %d, %u, %x, %p, %c, %s (string), %fd (file "
                            "descriptor with its path), %proc (program name), or %x32 (32 bits at the pointer).")
    return ", ".join(formats)


def _add(run: str, wait_s: float = 5, **command) -> dict[str, Any]:
    trace = "t" + secrets.token_hex(3)
    logfile = os.path.basename(_log(run, trace))
    hook_id = _control(run, logfile=logfile, **command)["id"]
    until = time.monotonic() + wait_s
    while (hook := _hooks(run).get(trace, {})).get("state") == "pending" and time.monotonic() < until:
        time.sleep(0.05)
    symbol = command.get("symbol", "")
    problem = None
    if hook.get("state") == "failed":
        problem = f"The guest could not place a probe in {command['path']}. Does the file exist there?"
    elif symbol and not symbol[0].isdigit() and hook.get("offsets") == [0]:
        # Penguin falls back to the start of the file, which never runs.
        problem = (f"{command['path']} has no symbol {symbol!r}. If it is stripped, give a file offset "
                   "such as 0x1234.")
    if problem:
        _control(run, type="disable", id=hook_id)
        raise ToolError(problem)
    return {"trace": trace, "state": hook.get("state", "unknown: this Penguin does not say")}


def trace_function(path: str, symbol: str, args: list[str] = (), returns: str = "",
                   process: str | None = None, run: str | None = None) -> dict[str, Any]:
    """Log every call of a function in a program or library of the guest."""
    if not path.startswith("/") or not symbol:
        raise ToolError("Give the file's absolute path in the guest, and a symbol or file offset (0x1234).")
    action = _formats(list(args)) + (f" = {_formats([returns])}" if returns else "")
    return _add(_run_dir(run), type="uprobe", path=path, symbol=symbol,
                action=f"print {action}", process_filter=process or None)


def trace_syscall(name: str, args: list[str] = (), process: str | None = None,
                  run: str | None = None) -> dict[str, Any]:
    """Log every call of a system call, when it starts."""
    name = name if name.startswith("sys_") else f"sys_{name}"
    if not re.fullmatch(r"sys_\w+", name):
        raise ToolError(f"{name!r} is not a system call name.")
    return _add(_run_dir(run), type="syscall", name=name, action=f"print {_formats(list(args))}",
                process_filter=process or None)


def trace_list(run: str | None = None) -> dict[str, Any]:
    """The traces that are on."""
    return {"traces": [{"trace": t, "target": h.get("target"),
                        "action": h["action"], "state": h.get("state")}
                       for t, h in _hooks(_run_dir(run)).items()]}


def trace_hits(trace: str, cursor: int = 0, wait_s: float = 0, max_lines: int = 100,
               run: str | None = None) -> dict[str, Any]:
    """The calls a trace has logged since ``cursor``, also after it was removed."""
    run = _run_dir(run)
    path = _log(run, trace)
    until = time.monotonic() + min(wait_s, 45)
    while True:
        lines, following, more = _read_lines(path, max(0, cursor), max(1, min(max_lines, 1000)), records=True)
        if lines or time.monotonic() >= until:
            break
        time.sleep(0.1)
    out = {"next_cursor": following, "more": more, "untrusted_guest_data": {"hits": lines}}
    if not lines and not cursor:
        hook = _hooks(run).get(trace)
        out["hint"] = "There is no such trace." if hook is None else (
            "No call yet. If you expected some: is the program running (commands from guest_exec count only "
            "with as_firmware), is the process name right (at most 15 "
            "characters), and does it use this function? A system call can have another name on this "
            "architecture (open or openat, stat or newfstatat), and a name that does not exist is not an error.")
    return out


def trace_remove(trace: str = "", run: str | None = None) -> dict[str, Any]:
    """Remove one trace, or all of them. What they logged can still be read."""
    run = _run_dir(run)
    hooks = _hooks(run)
    if trace and trace not in hooks:
        raise ToolError(f"Trace {trace!r} is not on. See trace_list.")
    removed = [trace] if trace else list(hooks)
    for t in removed:
        _control(run, type="disable", id=hooks[t]["id"])
    return {"removed": removed}


# --- console ------------------------------------------------------------------------

def console(cursor: int = -2000, wait_for: str = "", wait_s: float = 0, max_lines: int = 100,
            run: str | None = None) -> dict[str, Any]:
    """Console lines since ``cursor`` (negative: that many bytes from the end).
    With ``wait_for``, wait until a line since the cursor has that text."""
    path = os.path.join(_run_dir(run, started=False), "console.log")
    until, seen = time.monotonic() + min(wait_s, 45), False
    lines, following, more = _read_lines(path, cursor, max_lines)
    while wait_for:
        if (seen := any(wait_for in line for line in lines)) or (not more and time.monotonic() >= until):
            break
        cursor = following
        if not more:
            time.sleep(0.2)
        lines, following, more = _read_lines(path, cursor, max_lines)
    return {"next_cursor": following, "more": more, **({"found": seen} if wait_for else {}),
            "untrusted_guest_data": {"lines": lines}}


# --- checkpoints ----------------------------------------------------------------------

def _tag(name: str) -> str:
    """A checkpoint's snapshot tag. A save replaces the project's snapshot with
    the same tag, so keep clear of the ones a person saved."""
    return f"agent_{name}"


def _tags(run: str) -> list[str]:
    """The snapshots in the run's disk overlay."""
    with open(os.path.join(run, "runtime.yaml")) as f:
        pid = (yaml.load(f, Loader=CoreLoader) or {}).get("pid")
    disk = None
    # The file the run has open: another run of the project may use another one.
    for link in glob.glob(f"/proc/{pid}/fd/*"):
        with contextlib.suppress(OSError):
            path = os.readlink(link)
            if re.search(r"/qcows/(snapshot|unsaved)_[^/]*\.qcow2$", path):
                disk = path
    if not disk:
        raise ToolError("Checkpoints need core.snapshot, as in "
                        "`snapshot: {save_at: manual, tag: agent}`, for the next run.")
    out = subprocess.run(["qemu-img", "snapshot", "-l", "-U", disk], capture_output=True, text=True, timeout=30)
    if out.returncode:
        raise ToolError(f"Cannot list the snapshots: {out.stderr.strip()[-300:]}")
    return [line.split()[1] for line in out.stdout.splitlines()[2:] if len(line.split()) > 1]


def _quick(run: str, command: str) -> int:
    return _exec(run, command, 10, 100)["exit_code"]


def checkpoint(name: str = "live", run: str | None = None) -> dict[str, Any]:
    """Save the state of the running guest, to go back to with :func:`rollback`."""
    run = _run_dir(run)
    if not re.fullmatch(r"\w{1,32}", name):
        raise ToolError("Name a checkpoint with letters, digits and _.")
    if _tag(name) in _tags(run):
        raise ToolError(f"There is already a checkpoint {name!r}; use another name.")
    with _channel:
        traces = sorted(_hooks(run))
        if _quick(run, "true") != 0:
            raise ToolError("The guest does not run commands now, so nothing was saved.")
        time.sleep(2)  # let the command channel go quiet
        # Answers when the snapshot is saved, or after 300 s.
        _control(run, timeout=310, type="snapshot", action="save", tag=_tag(name), when="now")
        with open(os.path.join(run, f"checkpoint_{name}.json"), "w") as f:
            json.dump(traces, f)
        time.sleep(1)
        _quick(run, "true")  # raises if the channel did not survive
    return {"checkpoint": name, "traces": traces}


def rollback(name: str = "live", run: str | None = None) -> dict[str, Any]:
    """Put the guest back to a checkpoint of this run."""
    run = _run_dir(run)
    # QEMU stops the guest for good if there is no such snapshot.
    if _tag(name) not in _tags(run) or not os.path.isfile(saved := os.path.join(run, f"checkpoint_{name}.json")):
        raise ToolError(f"There is no checkpoint {name!r} of this run.")
    with open(saved) as f:
        traces = json.load(f)
    with _channel:
        # The guest forgets newer traces, so remove them while it still knows them.
        hooks = _hooks(run)
        newer = [t for t in hooks if t not in traces]
        for t in newer:
            _control(run, type="disable", id=hooks[t]["id"])
        # A file that is gone afterwards shows that the guest went back.
        if _quick(run, f": > {MARKER}") != 0:
            raise ToolError("The guest does not run commands now, so nothing was changed.")
        time.sleep(2)
        _control(run, type="snapshot", action="load", tag=_tag(name))
        time.sleep(2)
        if _quick(run, f"test -e {MARKER}") != 1:
            raise ToolError("The guest did not go back. The run's log says why.")
    return {"checkpoint": name, "removed_traces": newer}


# --- MCP ----------------------------------------------------------------------------------

def register(server, run_dir) -> None:
    """
    Add the tools to the MCP server. ``run_dir`` returns the results directory
    of the one run they may touch, or raises ToolError.
    """
    from pydantic import Field
    from .server import DESTROY, READ, WRITE, call_blocking

    def tool(annotations):
        def add(function):
            @wraps(function)
            async def call(**kwargs):
                return await call_blocking(lambda: function(run=run_dir(), **kwargs))
            # The SDK reads the signature; `run` is ours to fill in.
            signature = inspect.signature(function)
            call.__signature__ = signature.replace(
                parameters=[p for n, p in signature.parameters.items() if n != "run"])
            server.tool(name=function.__name__, annotations=annotations)(call)
            return function
        return add

    Wait = Annotated[float, Field(description="Wait up to this many seconds for something new", ge=0, le=45)]
    Lines = Annotated[int, Field(description="Most lines to return", ge=1, le=1000)]
    Process = Annotated[str | None, Field(description="Only this program (name as in /proc/PID/comm)")]
    Formats = Annotated[list[str], Field(description=(
        "How to print each argument, in order: %d, %u, %x, %p, %s (string), %fd (descriptor with its path), "
        "%s:out (string, read when the function returns), %x32 (32 bits at the pointer)"))]
    Out = dict[str, Any]
    functions = globals()

    @tool(DESTROY)
    def guest_exec(
        command: Annotated[str, Field(description="A shell command line")],
        timeout_s: Annotated[float, Field(description="Kill it after this many seconds", ge=1, le=600)] = 30,
        max_chars: Annotated[int, Field(description="Most output to return", ge=200, le=MAX_CHARS)] = DEFAULT_CHARS,
        as_base64: Annotated[bool, Field(description="Return the output as base64. For binary data: "
                                         "otherwise control characters are left out")] = False,
        as_firmware: Annotated[bool, Field(description="Let trace_syscall and Penguin's logs see the command, "
                                           "as if the firmware ran it. Use it to restart a service")] = False,
        run: str | None = None,
    ) -> Out:
        """Run a command in the running guest, as root. Firmware often lacks common programs; run
        those as `/igloo/utils/busybox ps`, `/igloo/utils/busybox grep` and so on. To try out a fix, change files
        or restart a service here. Such changes are gone at the next run: put what works in the config."""
        return functions["guest_exec"](command, timeout_s, max_chars, as_base64, as_firmware, run)

    @tool(WRITE)
    def trace_function(
        path: Annotated[str, Field(description="Program or library, absolute path in the guest")],
        symbol: Annotated[str, Field(description="Function name, or its file offset such as 0x1234")],
        args: Formats = [],
        returns: Annotated[str, Field(description="How to print the return value, such as %d. Not logged if empty")] = "",
        process: Process = None, run: str | None = None,
    ) -> Out:
        """Log every call of a function in the running guest, with its arguments. Read the calls with
        trace_hits. Slows down functions that are called very often."""
        return functions["trace_function"](path, symbol, args, returns, process, run)

    @tool(WRITE)
    def trace_syscall(
        name: Annotated[str, Field(description="Such as openat, connect or ioctl")],
        args: Formats = [], process: Process = None, run: str | None = None,
    ) -> Out:
        """Log every start of a system call in the running guest, with its arguments. It does not log the
        result. Name a process unless the call is rare."""
        return functions["trace_syscall"](name, args, process, run)

    @tool(READ)
    def trace_hits(
        trace: Annotated[str, Field(description="Name from trace_function or trace_syscall")],
        cursor: Annotated[int, Field(description="next_cursor of the last answer", ge=0)] = 0,
        wait_s: Wait = 0, max_lines: Lines = 100, run: str | None = None,
    ) -> Out:
        """The calls a trace has logged, oldest first. After the run, read trace_NAME.log with results_read."""
        return functions["trace_hits"](trace, cursor, wait_s, max_lines, run)

    @tool(WRITE)
    def trace_remove(
        trace: Annotated[str, Field(description="All traces if empty")] = "", run: str | None = None,
    ) -> Out:
        """Remove a trace. What it logged can still be read."""
        return functions["trace_remove"](trace, run)

    @tool(READ)
    def trace_list(run: str | None = None) -> Out:
        """The traces that are on."""
        return functions["trace_list"](run)

    @tool(READ)
    def console(
        cursor: Annotated[int, Field(description="next_cursor of the last answer; negative for that many "
                                     "bytes from the end")] = -2000,
        wait_for: Annotated[str, Field(description="Wait until a line has this text; use with wait_s")] = "",
        wait_s: Wait = 0, max_lines: Lines = 100, run: str | None = None,
    ) -> Out:
        """What the guest printed on its console."""
        return functions["console"](cursor, wait_for, wait_s, max_lines, run)

    @tool(WRITE)
    def checkpoint(name: str = "live", run: str | None = None) -> Out:
        """Save the running guest's state (memory and disk), to go back to with rollback after an
        experiment. Takes a few seconds. Make sure that nothing talks to the guest's network meanwhile:
        that can cut guest commands and forwarded ports for the rest of the run."""
        return functions["checkpoint"](name, run)

    @tool(DESTROY)
    def rollback(name: str = "live", run: str | None = None) -> Out:
        """Put the running guest back to a checkpoint of this run. Everything it did since is lost, and
        traces added since are removed."""
        return functions["rollback"](name, run)
