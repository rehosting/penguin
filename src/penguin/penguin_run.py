#!/usr/bin/env python3
import os
import shutil
import shlex
import signal
import subprocess
import sys
import tempfile
import socket
import atexit
from contextlib import contextmanager, closing
from pathlib import Path
from time import sleep
from penguin import getColoredLogger, plugins

from .common import (yaml, style_config_for_dump, get_inits_from_proj, ignoring_graceful_stop,
                     EMULATION_STOP)
from yamlcore import CoreDumper
from .defaults import default_plugin_path, vnc_password
from . import snapshots
from penguin.penguin_config import _vpn_enabled, load_config
from .guest_nics import plan_nics
from .plugin_manager import ArgsBox
from .utils import hash_image_inputs, get_file_hash, get_penguin_kernel_version, boot_fingerprint
from .q_config import load_q_config, ROOTFS
from .boot_env import partition_boot_env
from . import arch_registry

# Module-level logger for module-scope helpers (the front-door launchers). The
# run functions create their own scoped loggers locally.
logger = getColoredLogger("penguin.runner")


def _env_int(name: str, default: int, min_value: int = 0) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError as e:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from e
    if value < min_value:
        raise ValueError(f"{name} must be >= {min_value}, got {value}")
    return value


def _runtime_path(value) -> str | None:
    return str(value) if value is not None else None


def cmdline_param(key: str, value) -> str:
    """
    One ``key=value`` token of the kernel command line.

    The kernel splits at white space unless it is in double quotes, and takes
    quotes around a whole value off before it puts the variable in init's
    environment. It has no way to escape a quote, so a value that has some is
    passed as written: the config may have quoted it already.
    """
    if value is None:
        return key
    value = str(value)
    if '"' not in value and any(c.isspace() for c in value):
        value = f'"{value}"'
    return f"{key}={value}"


def split_env_values(env: dict) -> list[str]:
    """The variables of ``env`` whose value the kernel will cut up."""
    cut = []
    for key, value in partition_boot_env(env)[0].items():
        parts = str(value or "").split('"')  # every second one is inside quotes
        if len(parts) > 1 and (len(parts) % 2 == 0 or any(c.isspace() for c in "".join(parts[::2]))):
            cut.append(key)
    return cut


def check_env_count(env: dict, append_parts: list[str], logger) -> None:
    """
    Warn if ``env`` has more variables than the kernel takes.

    It has room for 31 parameters that aren't its own (``MAX_INIT_ENVS``), and
    panics at the next one. A warning only: some of ``env`` may be the
    kernel's own parameters, which don't count.
    """
    names = {k for k, v in partition_boot_env(env)[0].items() if v is not None and "." not in k}
    own = {p.split("=")[0] for p in append_parts if p.startswith(("IGLOO_", "CID="))}
    if len(names | own) > 31:
        logger.warning(f"env has {len(names)} variables, but the kernel takes about {31 - len(own - names)}. If it stops with "
                       "'Too many boot env vars', export the others in a script in the project's source.d folder")


def render_kernel_append(append_parts: list[str], env: dict, extra_cmdline: str = "") -> str:
    """Assemble the kernel ``-append`` string.

    ``append_parts`` is the original whitespace-split append (e.g. ``root=…``,
    ``console=…`` that QEMU/penguin already put there); ``env`` is the full
    ``conf["env"]``; ``extra_cmdline`` is ``core.kernel_cmdline_append`` (raw
    tokens the user wants on the cmdline verbatim).

    Only the *firmware-expected* portion of the env reaches the cmdline:
    :func:`penguin.boot_env.partition_boot_env` strips penguin's internal knobs
    (``ROOT_SHELL``, ``igloo_init``, ``IGLOO_*``, …), which are instead
    delivered over the portal as an early-boot env blob (see
    ``pyplugins/core/live_image.py`` + ``preinit.sh``). What remains on the
    cmdline is user/config ``env:`` entries that a vendor init may read from
    ``/proc/cmdline``.

    Layout is ``critical_args + config_args + extra_cmdline + rest_args``:
      * critical args (``root=``, ``init=``, ``panic=1``, any ``console=``, ``rw``)
        go first and cannot be clobbered by config;
      * then the firmware-expected env;
      * then ``core.kernel_cmdline_append`` tokens, verbatim and never diverted
        to the env blob (the explicit "put this on the kernel cmdline" channel);
      * then whatever else was originally on the append.

    Pure / side-effect free so it can be unit-tested and length-checked
    (see :func:`check_cmdline_size`) before it is handed to the kernel.
    """
    cmdline_env, _blob_env = partition_boot_env(env)
    config_args = [cmdline_param(k, v) for k, v in cmdline_env.items()]
    extra_args = [cmdline_param(*part.split("=", 1)) if "=" in part else part
                  for part in shlex.split(extra_cmdline or "")]

    root_str = f"root={ROOTFS}"
    critical_args = [root_str, "init=/igloo/boot/preinit", "panic=1"]
    critical_args.extend(part for part in append_parts if part.startswith("console="))
    if "rw" in append_parts:
        critical_args.append("rw")
    critical_seen = set(critical_args)
    rest_args = [part for part in append_parts if part not in critical_seen]
    return " ".join(critical_args + config_args + extra_args + rest_args)


def timing_cmdline_args(archend: str) -> str:
    """Default clock/timer kernel args (leading space), per arch.

    On x86_64 we also pass ``tsc=unstable``: under emulation on a loaded host
    the guest's clocksource watchdog can decide mid-run that the TSC is
    unstable and switch clocksource, which makes ``local_clock()`` jump
    backwards. Marking the TSC unstable from boot avoids that switch.
    """
    args = " clocksource=jiffies nohz_full nohz=off no_timer_check"  # Improve determinism?
    try:
        canonical = arch_registry.spec(archend).canonical
    except KeyError:
        canonical = None
    if canonical == "x86_64":
        args += " tsc=unstable"
    return args


def watchdog_acpi_cmdline_args(pkversion: tuple, smp: int) -> str:
    """Default soft-lockup and ACPI kernel args (space on both ends).

    We don't pass ``idle=poll``: only x86 reads it, and it makes an idle guest
    spin, which keeps one host CPU busy for the whole run. A project that wants
    it can set it in ``core.kernel_cmdline_append``.
    """
    # acpi=off blocks x86 secondary-CPU enumeration via MADT; only safe on
    # single-CPU old kernels where PANDA needs it for determinism.
    if pkversion < (6, 13) and smp <= 1:
        return " acpi=off nosoftlockup "
    return " nosoftlockup "


def limit_smp(conf: dict, logger) -> None:
    """Reduce ``core.smp`` in place to what the guest's arch can boot with.

    Done on the config itself, so everything that depends on the vCPU count
    (QEMU's ``-smp``, the kernel cmdline, plugins) sees the same number. See
    ``max_smp`` in :mod:`penguin.arch_registry`.
    """
    arch, smp = conf["core"]["arch"], conf["core"].get("smp") or 1
    limit = arch_registry.spec(arch).max_smp if arch_registry.is_known(arch) else None
    if limit is not None and smp > limit:
        logger.warning(f"core.smp is {smp}, but {arch} guests cannot boot with more "
                       f"than {limit} CPU; running with core.smp: {limit}")
        conf["core"]["smp"] = limit


def check_cmdline_size(cmdline: str, archend: str, logger) -> None:
    """Guard against silent kernel-cmdline truncation.

    The kernel copies at most ``COMMAND_LINE_SIZE - 1`` bytes of ``-append`` into
    ``boot_command_line`` (one byte reserved for the NUL terminator) and
    **silently drops the rest** — so an over-long cmdline quietly loses env
    knobs and produces a baffling rehost. We warn as we approach the cap and
    raise once we'd exceed it, rather than letting the kernel truncate in
    silence. See the per-arch ``command_line_size`` in :mod:`penguin.arch_registry`.
    """
    try:
        cap = arch_registry.spec(archend).command_line_size
    except KeyError:
        # Unknown arch: load_q_config would already have failed; nothing to check.
        return
    usable = cap - 1  # kernel reserves one byte for the trailing NUL
    length = len(cmdline)
    if length > usable:
        raise RuntimeError(
            f"Kernel cmdline is {length} bytes but {archend} kernels cap it at "
            f"COMMAND_LINE_SIZE={cap} ({usable} usable); the kernel would silently "
            "truncate it and drop boot env, breaking the rehost. Reduce the env "
            "passed on the cmdline (see the env-off-cmdline work). Cmdline was:\n"
            f"{cmdline}"
        )
    if length > usable * 9 // 10:
        logger.warning(
            "Kernel cmdline is %d/%d usable bytes for %s "
            "(COMMAND_LINE_SIZE=%d); approaching the limit at which the kernel "
            "silently truncates it.",
            length, usable, archend, cap,
        )


# Kernel switches whose messages are printed at KERN_INFO or KERN_DEBUG.
_LOW_LEVEL_MESSAGE_ARGS = ("user_debug", "initcall_debug", "dyndbg", "dynamic_debug.verbose")


def check_kernel_quiet(cmdline: str, logger) -> None:
    """Warn if the console log level hides messages the command line asks for.

    The kernel applies ``quiet``, ``debug`` and ``loglevel=`` in order and the
    last one wins, so work it out from the final command line.
    """
    level, wanted = 7, []
    for token in cmdline.split():
        key, _, value = token.partition("=")
        if key == "ignore_loglevel":
            return
        if key == "quiet":
            level = 4
        elif key == "debug" and not value:
            level = 10
        elif key == "loglevel" and value.isdigit():
            level = int(value)
        elif key in _LOW_LEVEL_MESSAGE_ARGS or key.endswith(".dyndbg"):
            wanted.append(token)
    if wanted and level < 8:
        logger.warning(
            f"The kernel command line has {', '.join(wanted)}, but the console log level "
            f"({level}) hides some or all of those messages. Add ignore_loglevel to "
            f"core.kernel_cmdline_append to see them in console.log")


def _write_runtime_metadata(out_dir: str, metadata: dict) -> None:
    paths = []
    requested = os.environ.get("PENGUIN_RUNTIME_METADATA")
    if requested:
        paths.append(requested)
    paths.append(os.path.join(out_dir, "runtime.yaml"))

    seen = set()
    for path in paths:
        if path in seen:
            continue
        seen.add(path)
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(path, "w") as f:
            yaml.dump(metadata, f, default_flow_style=False)


# In-container path where the run publishes its serial-root-shell telnet port,
# so the image's `rootshell` helper reaches the actual (dynamically chosen)
# console port instead of a hardcoded guess.
ROOT_SHELL_PORT_FILE = "/tmp/.penguin_root_shell_port"


def _render_connect_script(container_name, telnet_port, root_shell, guest_cmd) -> str:
    """Render the results/<n>/connect.sh helper.

    connect.sh is the one-glance "get me into this device" script. It talks to
    the guest's *serial root shell* over the container's localhost
    (``<engine> exec <container> telnet localhost <telnet_port>``), which is why
    it never needs the container's IP address -- that is re-allocated per run,
    but localhost inside the container always reaches the console. The container
    image ships telnet even when the host lacks it.

    - no args  -> attach to the serial console.
    - ``connect.sh CMD...`` -> run CMD on the serial console and print its output
      (marker-delimited capture; distinct from the vsock ``penguin guest_cmd``).

    Requires ``core.root_shell: true`` (there is no serial console otherwise).
    """
    guest_cmd_hint = (
        'echo "  For scripted commands without a serial shell: '
        'penguin guest_cmd \\"<cmd>\\"" >&2'
        if guest_cmd else ':'
    )
    tmpl = r'''#!/bin/sh
# Connect to this penguin run's guest. GENERATED by penguin -- re-run the
# project to refresh it. Reaches the guest's serial root shell inside the
# container over localhost, so it does NOT depend on the (per-run) container IP.
set -u

CONTAINER="@@CONTAINER@@"
TELNET_PORT="@@PORT@@"
ROOT_SHELL="@@ROOT_SHELL@@"   # true|false

if [ "$ROOT_SHELL" != "true" ]; then
  echo "This run has no serial root shell (core.root_shell is off)." >&2
  echo "Re-run with 'core.root_shell: true' to use connect.sh." >&2
  @@GUEST_CMD_HINT@@
  exit 1
fi

ENGINE=""
for e in docker podman; do
  if command -v "$e" >/dev/null 2>&1; then ENGINE="$e"; break; fi
done
if [ -z "$ENGINE" ]; then
  echo "connect.sh needs docker or podman on PATH." >&2
  exit 1
fi

if [ -z "$CONTAINER" ] || ! "$ENGINE" ps --format '{{.Names}}' | grep -qx "$CONTAINER"; then
  echo "Container '$CONTAINER' is not running -- start the run first." >&2
  exit 1
fi

if [ "$#" -eq 0 ]; then
  # Interactive serial console.
  exec "$ENGINE" exec -it "$CONTAINER" telnet localhost "$TELNET_PORT"
fi

# Command mode: run "$*" over the serial console and print its output.
# The markers are printed by an assembled variable so they appear only in the
# command *output*, not in the console's echo of the typed line (which shows
# the split literals) -- that lets us slice out exactly the command's output.
# The end marker carries the command's exit status so we can propagate it.
CMD="$*"
TAG="$$"
END="__PENGUIN_E_${TAG}__"
TIMEOUT="${PENGUIN_CONNECT_TIMEOUT:-15}"

# Sub-second sleep is not in POSIX; fall back to whole seconds without it.
if sleep 0.2 2>/dev/null; then TICK=0.2; TICKS_PER_SEC=5
else TICK=1; TICKS_PER_SEC=1; fi

work=$(mktemp -d) || exit 1
trap 'rm -rf "$work"' EXIT HUP INT TERM
raw="$work/raw"
: > "$raw"

# Feed the command, then hold stdin open. telnet tears the session down as soon
# as stdin reaches EOF, so a plain `printf | telnet` returned before the guest
# had answered and the marker-slicing awk saw nothing at all. The sentinel file
# releases the holder once we have the output (or the timeout expires).
{
  printf 'B="__PENGUIN""_B_%s__"; E="__PENGUIN""_E_%s__"; echo "$B"; %s; echo "$E$?"\r\n' \
    "$TAG" "$TAG" "$CMD"
  while [ ! -e "$work/done" ]; do sleep "$TICK"; done
} | "$ENGINE" exec -i "$CONTAINER" telnet localhost "$TELNET_PORT" 2>/dev/null > "$raw" &
pipe=$!

i=0
limit=$(( TIMEOUT * TICKS_PER_SEC ))
while [ "$i" -lt "$limit" ]; do
  grep -q "$END" "$raw" 2>/dev/null && break
  sleep "$TICK"
  i=$((i + 1))
done
: > "$work/done"
wait "$pipe" 2>/dev/null

if ! grep -q "$END" "$raw" 2>/dev/null; then
  echo "connect.sh: no answer from the guest console within ${TIMEOUT}s." >&2
  echo "Raise PENGUIN_CONNECT_TIMEOUT if the command is simply slow." >&2
  exit 1
fi

awk -v b="__PENGUIN_B_${TAG}__" -v e="$END" '
    $0 ~ b { grab=1; next }
    $0 ~ e { grab=0 }
    grab   { print }' "$raw"

# Exit with the guest command's own status, so this is usable in a script.
rc=$(sed -n "s/.*${END}\([0-9][0-9]*\).*/\1/p" "$raw" | head -1)
[ -n "$rc" ] && exit "$rc"
exit 0
'''
    return (tmpl
            .replace("@@CONTAINER@@", str(container_name or ""))
            .replace("@@PORT@@", str(telnet_port))
            .replace("@@ROOT_SHELL@@", "true" if root_shell else "false")
            .replace("@@GUEST_CMD_HINT@@", guest_cmd_hint))


def _render_connect_script_vsock(container_name, telnet_port, ssh_port=None,
                                 uds_path=None) -> str:
    """Render results/<n>/connect.sh for the vsock console backend.

    Instead of telnetting a serial port, it drives the guest command channel
    (guesthopper) inside the container -- ttyS1 is free:

    - no args  -> interactive pty shell (``guest_cmd.py --shell`` over an -it exec).
    - ``connect.sh CMD...`` -> run CMD once over vsock; guest_cmd streams
      stdout/stderr and exits with the command's return code.

    A telnet front door on localhost:<telnet_port> is also up by default (see
    _launch_telnet_gateway), so the familiar ``<engine> exec -it <container>
    telnet localhost <telnet_port>`` still works -- both land on the same clean
    vsock channel.

    ``uds_path`` (this run's vsock UDS) is passed to guest_cmd.py as --socket:
    its auto-discovery refuses when more than one ``*vsocket*`` file exists under
    /tmp, and vsock listeners such as penguest_vsock sit at ``<uds_path>_<port>``.
    """
    guest_cmd_py = "/igloo_static/guesthopper/guest_cmd.py"
    tmpl = r'''#!/bin/sh
# Connect to this penguin run's guest over the vsock command channel. GENERATED
# by penguin -- re-run the project to refresh it. No serial console is used.
#
@@FRONTDOOR_HINT@@set -u

CONTAINER="@@CONTAINER@@"
GUEST_CMD="@@GUEST_CMD@@"

usage() {
  cat <<EOF
Usage: connect.sh [--help] [CMD...]

Connect to this penguin run's guest over the vsock command channel.

  (no args)     open an interactive root shell (a pty over vsock)
  CMD...        run CMD once in the guest; stdout/stderr stream back and
                connect.sh exits with the command's status. CMD is an argv,
                like 'docker exec': quoting is preserved, so
                  connect.sh echo "a b"    sends echo a single argument.
                For pipes/redirection, pass one shell string:
                  connect.sh 'a | b > /tmp/c'
  -h, --help    show this help

The guest also answers on its container IP via the front doors listed in
the header comment above and in results/*/runtime.yaml.
EOF
}

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
esac

ENGINE=""
for e in docker podman; do
  if command -v "$e" >/dev/null 2>&1; then ENGINE="$e"; break; fi
done
if [ -z "$ENGINE" ]; then
  echo "connect.sh needs docker or podman on PATH." >&2
  exit 1
fi

_running() { "$ENGINE" ps --format '{{.Names}}' | grep -qx "$1"; }

# Resolve the container. Prefer the name penguin baked in, but that can be empty
# (e.g. the run took docker's random name), so fall back to discovering the
# container by the penguin.root label the wrapper stamps on it. connect.sh lives
# at <project>/results/<n>/connect.sh, and the label value is <project>, so the
# script's own location identifies its run without needing a baked name.
if [ -z "$CONTAINER" ] || ! _running "$CONTAINER"; then
  SELF_DIR="$(cd "$(dirname "$0")" >/dev/null 2>&1 && pwd -P)"
  PROJECT_DIR="$(cd "$SELF_DIR/../.." >/dev/null 2>&1 && pwd -P)"
  if [ -n "$PROJECT_DIR" ]; then
    CONTAINER="$("$ENGINE" ps --filter "label=penguin.root=$PROJECT_DIR" \
      --filter "status=running" --format '{{.Names}}' | head -n1)"
  fi
fi

if [ -z "$CONTAINER" ] || ! _running "$CONTAINER"; then
  echo "connect.sh: no running penguin container found for this run" >&2
  echo "  (start the run first, or pass the container to '<engine> exec')." >&2
  exit 1
fi

if [ "$#" -eq 0 ]; then
  # Interactive pty shell over vsock (-it gives guest_cmd.py a real terminal).
  exec "$ENGINE" exec -it "$CONTAINER" python3 "$GUEST_CMD" --shell@@SOCKET_ARGS@@
fi

# Command mode: run "$@" once over vsock.
exec "$ENGINE" exec -i "$CONTAINER" python3 "$GUEST_CMD"@@SOCKET_ARGS@@ "$@"
'''
    # Telnet/SSH front doors ride the same vsock session and are bound to the
    # container's network on the standard ports (open auth), so the rehosted
    # device answers on its container IP like a real one. Build the hint from
    # this run's container IP when known.
    cname = str(container_name or "")
    container_ip = os.environ.get("CONTAINER_IP") or ""
    host = container_ip or "<container-ip>"
    hint = ["# Front doors onto the SAME session (guest speaks only vsock):"]
    tport = "" if telnet_port == 23 else f" {telnet_port}"
    hint.append(f"#   telnet {host}{tport}")
    if ssh_port is not None:
        sport = "" if ssh_port == 22 else f" -p {ssh_port}"
        hint.append(f"#   ssh root@{host}{sport}")
        # The SSH door also serves scp/sftp (terminated host-side like the
        # shell; the guest needs no scp or sftp-server of its own).
        pport = "" if ssh_port == 22 else f" -P {ssh_port}"
        hint.append(f"#   scp{pport} FILE root@{host}:/tmp/     (copy in; "
                    "swap the arguments to copy out; sftp works too)")
    if not container_ip:
        hint.append("#   (container IP is in runtime.yaml; or from the host: "
                    f"'<engine> exec -it {cname} telnet localhost {telnet_port}')")
    frontdoor_hint = "\n".join(hint) + "\n"
    socket_args = f" --socket {shlex.quote(str(uds_path))}" if uds_path else ""
    return (tmpl
            .replace("@@SOCKET_ARGS@@", socket_args)
            .replace("@@CONTAINER@@", cname)
            .replace("@@FRONTDOOR_HINT@@", frontdoor_hint)
            .replace("@@GUEST_CMD@@", guest_cmd_py))


def _write_connect_script(out_dir, container_name, telnet_port, root_shell,
                          guest_cmd, backend="vsock", ssh_port=None,
                          uds_path=None) -> None:
    """Write results/<n>/connect.sh (executable) for this run."""
    path = os.path.join(out_dir, "connect.sh")
    with open(path, "w") as f:
        if root_shell and backend == "vsock":
            f.write(_render_connect_script_vsock(container_name, telnet_port, ssh_port,
                                                 uds_path))
        else:
            f.write(_render_connect_script(container_name, telnet_port, root_shell,
                                           guest_cmd))
    os.chmod(path, 0o755)


# Front-door gateway subprocesses, tracked so an abnormal exit that bypasses
# _run()'s finally (a hard crash between launch and the run, a SIGKILL of the
# runner) still reaps them instead of leaving them holding the listen ports --
# the same atexit-backed safety net the vpn subprocesses have.
_gateway_procs = []
_gateway_atexit_registered = False


def _terminate_gateway(proc) -> None:
    """Best-effort stop of one gateway subprocess (idempotent, never raises)."""
    if proc is None:
        return
    try:
        if proc.poll() is not None:
            return  # already gone
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except Exception:
            proc.kill()
    except Exception:
        pass


def _kill_gateways() -> None:
    for proc in _gateway_procs:
        _terminate_gateway(proc)


def _launch_gateway(kind, gateway_py, listen_port, uds_path, vsock_port, out_dir=None):
    """Start one host-side front-door gateway and confirm it actually came up.

    Runs inside the container, bridging TCP clients (telnet or ssh) to the
    guest's vsock pty via `gateway_py`, while the guest speaks only the clean
    vsock command channel (ttyS1 stays free). Bound to 0.0.0.0 on `listen_port`
    so the rehosted device answers on its container IP like a real one; nothing
    is published to the host unless the run adds -p (--extra_docker_args).

    The gateway's own stdout/stderr (its "listening on ..." startup line and any
    bind/import error) go to ``<out_dir>/<kind>_gateway.log`` rather than the
    console: penguin already logs the door once (at debug), and the Readiness
    "ready" line is the user-facing "you can connect now" announcement, so the
    gateway's duplicate chatter is just noise on the console. After launch we
    briefly poll: a gateway that dies immediately (port unbindable, `asyncssh`
    missing, bad script) would otherwise leave a live-looking Popen handle and a
    logged "front door up" that lies. On early death we WARN (pointing at the log)
    and return None so the caller doesn't treat a dead door as running.

    We spawn `sys.executable` (the very interpreter running penguin) with an
    explicit PYTHONPATH built from penguin's own `sys.path`. This matters on the
    nix image: the interpreter consumes NIX_PYTHONPATH at startup and unsets it,
    so a bare child `python3` no longer sees penguin's site-packages and the SSH
    gateway's `import asyncssh` fails (telnet survives -- it needs only stdlib +
    the script-dir guest_cmd). Re-exposing sys.path makes the child import the
    exact libraries penguin itself uses; harmless off-nix (site-packages already
    on the child's default path).
    """
    global _gateway_atexit_registered
    env = dict(os.environ)
    child_pythonpath = os.pathsep.join(p for p in sys.path if p)
    if env.get("PYTHONPATH"):
        child_pythonpath = child_pythonpath + os.pathsep + env["PYTHONPATH"]
    env["PYTHONPATH"] = child_pythonpath

    # Send the gateway's stdout+stderr to a per-door log file (kept for
    # debugging) instead of inheriting the console. Fall back to inheriting if we
    # have no out_dir or can't open the file.
    log_path = None
    log_fh = None
    if out_dir:
        try:
            log_path = os.path.join(out_dir, f"{kind}_gateway.log")
            log_fh = open(log_path, "w")
        except OSError:
            log_path = None
            log_fh = None
    # Ignores the graceful-stop SIGUSR1 sent to the emulation's process group;
    # it is stopped after the plugins unload (see ignoring_graceful_stop).
    proc = subprocess.Popen(
        ignoring_graceful_stop([
            sys.executable, gateway_py,
            "--listen-host", "0.0.0.0",
            "--listen-port", str(listen_port),
            "--socket", str(uds_path),
            "--port", str(vsock_port),
        ]),
        env=env,
        stdout=log_fh,
        stderr=subprocess.STDOUT if log_fh else None,
    )
    # The child holds its own dup of the fd; drop our copy so it isn't leaked.
    if log_fh is not None:
        log_fh.close()
    _gateway_procs.append(proc)
    if not _gateway_atexit_registered:
        atexit.register(_kill_gateways)
        _gateway_atexit_registered = True

    # Give it a moment to bind (or fail fast) before declaring it up.
    sleep(0.5)
    if proc.poll() is not None:
        where = log_path if log_path else "run stderr"
        logger.warning(
            f"{kind} front door failed to start on 0.0.0.0:{listen_port} "
            f"(exit {proc.returncode}); see {where}. Other consoles are "
            f"unaffected (guest_cmd over `<engine> exec` still works)."
        )
        return None
    # Healthy launch is a diagnostic detail; the Readiness "ready" line is the
    # user-facing connect announcement, so keep this at debug.
    logger.debug(f"{kind} front door: 0.0.0.0:{listen_port} -> guest vsock pty")
    return proc


def _launch_ssh_gateway(uds_path, vsock_port, ssh_port, out_dir=None):
    """Start the host-side SSH front door (asyncssh, open auth) for the vsock
    console -- `ssh root@<container-ip>`. See _launch_gateway."""
    return _launch_gateway(
        "ssh", "/igloo_static/guesthopper/ssh_gateway.py", ssh_port, uds_path, vsock_port,
        out_dir=out_dir,
    )


def _launch_telnet_gateway(uds_path, vsock_port, telnet_port, out_dir=None):
    """Start the host-side telnet front door for the vsock console --
    `telnet <container-ip>`. See _launch_gateway."""
    return _launch_gateway(
        "telnet", "/igloo_static/guesthopper/telnet_gateway.py", telnet_port, uds_path, vsock_port,
        out_dir=out_dir,
    )


def _write_root_shell_port(telnet_port) -> None:
    """Publish the serial-root-shell telnet port to a fixed in-container path so
    the image's `rootshell` helper connects to the real (dynamically chosen)
    port. Only meaningful when core.root_shell is enabled."""
    with open(ROOT_SHELL_PORT_FILE, "w") as f:
        f.write(str(telnet_port) + "\n")


@contextmanager
def print_to_log(out, err):
    original_stdout = sys.stdout  # Save the original stdout
    original_stderr = sys.stderr  # Save the original stderr
    sys.stdout = open(out, "w")  # Redirect stdout to devnull
    sys.stderr = open(err, "w")  # Redirect stderr to devnull
    try:
        yield
    finally:
        sys.stdout.close()  # close the file
        sys.stderr.close()  # close the file
        sys.stdout = original_stdout  # Restore stdout
        sys.stderr = original_stderr  # Restore stderr


@contextmanager
def redirect_stdout_stderr(stdout_path, stderr_path):
    original_stdout_fd = sys.stdout.fileno()
    original_stderr_fd = sys.stderr.fileno()
    new_stdout = os.open(stdout_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND)
    new_stderr = os.open(stderr_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND)

    # Redirect stdout and stderr to the files
    os.dup2(new_stdout, original_stdout_fd)
    os.dup2(new_stderr, original_stderr_fd)

    try:
        yield
    finally:
        # Restore original stdout and stderr
        # XXX Check if we still have a valid stdout/stderr
        if sys.stdout is not None and sys.stderr is not None:
            os.dup2(original_stdout_fd, sys.stdout.fileno())
            os.dup2(original_stderr_fd, sys.stderr.fileno())

            # Close the file descriptors for the new stdout and stderr
            os.close(new_stdout)
            os.close(new_stderr)
        else:
            # Record that we failed to restore stdout/stderr, this goes into
            # the log file (not stdout/stderr)?
            print("stdout or stderr is None - cannot restore")


def _project_name(proj_dir: str) -> str:
    return os.path.basename(proj_dir).replace("host_", "")


def run_config(
    proj_dir,
    conf_yaml,
    out_dir=None,
    logger=None,
    init=None,
    timeout=None,
    show_output=False,
    verbose=False,
    resolved_kernel=None,
):
    """
    conf_yaml a path to our config within proj_dir
    proj_dir contains config.yaml
    out_dir stores results and a copy of config.yaml
    """

    # Ensure config_yaml is directly in proj_dir
    # XXX did we remove this dependency correctly?
    # if os.path.dirname(conf_yaml) != proj_dir:
    #    raise ValueError(f"config_yaml must be in proj_dir: config directory {os.path.dirname(conf_yaml)} != {proj_dir}")

    if not os.path.isdir(proj_dir):
        raise ValueError(f"Project directory not found: {proj_dir}")

    if not os.path.isfile(conf_yaml):
        raise ValueError(f"Config file not found: {conf_yaml}")

    qcow_dir = os.path.join(proj_dir, "qcows")
    if not os.path.isdir(qcow_dir):
        os.makedirs(qcow_dir, exist_ok=True)

    state_dir = os.path.join(proj_dir, "state")
    if not os.path.isdir(state_dir):
        os.makedirs(state_dir, exist_ok=True)

    if out_dir is None:
        out_dir = os.path.join(proj_dir, "output")
    if not os.path.isdir(out_dir):
        os.makedirs(out_dir, exist_ok=True)

    if logger is None:
        logger = getColoredLogger("penguin.run")

    # Image isn't in our config, but the path we use is a property
    # of configs files section - we'll hash it to get a path
    # Read input config and validate
    if resolved_kernel:
        logger.info(f"Using pre-resolved kernel: {resolved_kernel}")
        conf = load_config(proj_dir, conf_yaml, resolved_kernel=resolved_kernel, verbose=True)
    else:
        conf = load_config(proj_dir, conf_yaml, verbose=True)

    # `penguin run --from-snapshot <tag>` is sugar for core.snapshot.boot_from;
    # it crosses the subprocess boundary as an env var so we apply it here.
    boot_from_env = os.environ.get("PENGUIN_SNAPSHOT_BOOT_FROM")
    if boot_from_env:
        conf["core"].setdefault("snapshot", {})["boot_from"] = boot_from_env
        logger.info("Restoring from snapshot '%s' (--from-snapshot)", boot_from_env)

    # When restoring, default to the *exact config the snapshot was saved with*
    # (persisted next to the overlay at save time). The snapshot froze guest
    # state produced by that config, so reusing it is the coherent, low-surprise
    # default — running a restored guest under a different config is the kind of
    # mismatch the fingerprint exists to catch. A user can opt out with
    # `run --ignore-saved-config` to deliberately drive the restored guest with
    # the provided config instead (still fingerprint-gated).
    snap_cfg = conf["core"].get("snapshot") or {}
    boot_from = snap_cfg.get("boot_from")
    ignore_saved = bool(os.environ.get("PENGUIN_SNAPSHOT_IGNORE_SAVED_CONFIG"))
    snap_file = None
    if boot_from:
        # The file that holds the tag. Usually named after it, but further tags
        # saved in one run share the first one's file. Raises if there is none.
        snap_file = snapshots.find(qcow_dir, boot_from)
        snapshots.check_base(qcow_dir, snap_file)
        snap_cfg["tag"] = snap_file
    if boot_from and not ignore_saved:
        saved_cfg_path = snapshots.snapshot_path(qcow_dir, snap_file, ".config.yaml")
        if os.path.isfile(saved_cfg_path):
            saved_conf = snapshots.load_config(saved_cfg_path)
            # Carry the restore intent onto the saved config.
            saved_conf["core"].setdefault("snapshot", {})
            saved_conf["core"]["snapshot"]["boot_from"] = boot_from
            saved_conf["core"]["snapshot"]["tag"] = snap_file
            conf = saved_conf
            logger.info("Loaded the config this snapshot was saved with (%s); "
                        "pass --ignore-saved-config to override", saved_cfg_path)
        else:
            logger.warning("Snapshot '%s' has no saved config (%s); restoring "
                           "with the provided config", boot_from, saved_cfg_path)
    elif boot_from and ignore_saved:
        logger.info("--ignore-saved-config: restoring with the provided config "
                    "rather than the snapshot's saved config")

    pkversion = get_penguin_kernel_version(conf)
    limit_smp(conf, logger)

    if timeout is not None:
        # A --timeout argument overrides the config's core.timeout
        conf["core"]["timeout"] = timeout

    if "igloo_init" not in conf["env"]:
        if init:
            conf["env"]["igloo_init"] = init
        else:
            # Init candidates live in static/InitFinder.yaml; base/ has held
            # only fs.tar.gz for some time, so this list was always empty and
            # the error below always said "identified the following: []".
            inits = get_inits_from_proj(os.path.dirname(conf_yaml))
            raise RuntimeError(
                f"No init binary is specified in configuration, set one in config's env section as igloo_init. Static analysis identified the following: {inits}"
            )
    if conf["env"]["igloo_init"] == "UNKNOWN_FIX_ME":
        logger.error("No init binary specified in config, and static analysis did not identify any candidates")
        raise RuntimeError(
            "env.igloo_init in configuration is set to UNKNOWN_FIX_ME. This indicates that we could not find the correct init binary. Please determine the correct init binary (candidates are in static/InitFinder.yaml) and set env.igloo_init in config.yaml. If static_patches/base.yaml also sets it (projects from an older penguin), run `penguin refresh <project_dir>` or set it in a patch instead; `penguin validate <project_dir> --explain env.igloo_init` shows which file sets it."
        )

    archend = conf["core"]["arch"]
    q_config = load_q_config(conf)
    config_fs = os.path.join(proj_dir, conf["core"]["fs"])  # Path to tar filesystem
    plugin_path = (
        conf["core"]["plugin_path"]
        if "plugin_path" in conf["core"]
        else default_plugin_path
    )
    # static_files = conf['static_files'] if 'static_files' in conf else {} # FS shims
    conf_plugins = conf["plugins"]  # {plugin_name: {enabled: False, other... opts}}

    if isinstance(conf_plugins, list):
        logger.info("Warning, expected dict of plugins, got list")
        conf_plugins = {plugin: {} for plugin in conf_plugins}

    if not os.path.isfile(conf["core"]["kernel"]):
        raise ValueError(f"Kernel file invalid: {conf['core']['kernel']}")

    if not os.path.isfile(config_fs):
        raise ValueError(f"Missing filesystem archive in base directory: {config_fs}")
    h = hash_image_inputs(proj_dir, conf)
    image_filename = f"image_{h}.qcow2"
    config_image = os.path.join(qcow_dir, image_filename)

    # Make sure we have a clean out_dir every time. XXX should we raise an error here instead?
    if os.path.isdir(out_dir):
        shutil.rmtree(out_dir)
    os.makedirs(out_dir)

    # Make sure we have a qcows dir
    if not os.path.isdir(qcow_dir):
        os.makedirs(qcow_dir, exist_ok=True)

    lock_file = os.path.join(qcow_dir, f".{image_filename}.lock")
    while os.path.isfile(lock_file):
        # Stall while there's a lock
        logger.info("stalling on lock")
        sleep(1)

    # If image isn't in our out_dir already, generate it
    if not os.path.isfile(config_image):
        open(lock_file, "a").close()  # create lock file

        try:
            from .gen_image import make_image
            make_image(config_fs, config_image, qcow_dir, conf)
        except Exception as e:
            logger.error(
                f"Failed to make image: for {config_fs} / {os.path.dirname(qcow_dir)}"
            )
            logger.error(e, exc_info=True)
            if os.path.isfile(os.path.join(qcow_dir, image_filename)):
                os.remove(os.path.join(qcow_dir, image_filename))
            raise e
        finally:
            # Always remove lock file, even if we failed to make the image
            if os.path.isfile(lock_file):
                os.remove(lock_file)

        # We expect to have the image now
        if not os.path.isfile(config_image):
            raise ValueError(f"GenImage failed to produce {config_image}")

        # If the file is empty, something has gone wrong - delete it and abort
        if os.path.getsize(config_image) == 0:
            os.remove(config_image)
            raise ValueError(f"GenImage produced empty image file: {config_image}")

    # We have to set up vsock args for qemu CLI arguments if we're using the vpn. We
    # special case this here and add the arguments to the plugin later
    # Shared with _resolve_console_backend so the console backend decision and
    # the vsock transport setup can't disagree (and this no longer crashes on a
    # present-but-null vpn value).
    vpn_enabled = _vpn_enabled(conf_plugins)
    vsock_args = []
    vpn_args = {}

    if vpn_enabled:
        vpn_tmpdir = tempfile.TemporaryDirectory()
        path = Path(vpn_tmpdir.name)
        CID = _env_int("PENGUIN_VSOCK_CID", 4, min_value=3)
        socket_path = path / "socket"
        uds_path = path / "vsocket"
        mem_path = path / "mem_path"

        vpn_args = {"socket_path": socket_path, "uds_path": uds_path, "CID": CID}
        conf["env"]["CID"] = CID

        vsock_args = [
            "-object",
            f'memory-backend-file,id=mem0,mem-path={mem_path},size={conf["core"]["mem"]},share=on',
            "-chardev",
            f"socket,id=char0,path={socket_path}",
            "-device",
            "vhost-user-vsock-pci,chardev=char0",
        ]

        if "mips" not in q_config["arch"]:   # and "ppc" not in q_config["arch"]:
            vsock_args.extend(["-numa", "node,memdev=mem0"])

    append = f"root={ROOTFS} init=/igloo/boot/preinit console=ttyS0 rw panic=1"  # Required
    if "kernel_quiet" in conf["core"] and conf["core"]["kernel_quiet"]:
        append += " quiet"

    append += " rootfstype=ext4 norandmaps nokaslr"  # Nice to have
    append += timing_cmdline_args(archend)

    if pkversion < (6, 13):
        append += (
            " systemd.unified_cgroup_hierarchy=0"
            " systemd.legacy_systemd_cgroup_controller=1"
            " IGLOO_CGROUP_MODE=v1"
            " IGLOO_IPTABLES_BACKEND=legacy"
        )
    else:
        append += " IGLOO_CGROUP_MODE=v2 IGLOO_IPTABLES_BACKEND=nft"

    append += watchdog_acpi_cmdline_args(pkversion, conf["core"].get("smp") or 1)
    if vpn_enabled:
        append += f" CID={vpn_args['CID']} "

    _console = arch_registry.spec(archend).console_replacement
    if _console is not None:
        append = append.replace(_console[0], _console[1])

    telnet_port = find_free_port()
    if telnet_port is None:
        raise OSError("No available port found in the specified range")

    # Resolve snapshot (savevm/loadvm) configuration. Snapshotting is *active*
    # whenever save_at or boot_from is set (no separate enable flag). When active
    # we cannot use QEMU's throwaway `snapshot=on` overlay (its internal
    # snapshots are discarded on exit); instead we run on a persistent qcow2
    # overlay backed by the cached base image so savevm state survives and a
    # later run can boot from it. See core.snapshot in the config schema.
    snap_cfg = conf["core"].get("snapshot") or {}
    snapshot_save_at = snap_cfg.get("save_at")
    snapshot_boot_from = snap_cfg.get("boot_from")
    snapshot_enabled = (snapshot_save_at is not None) or (snapshot_boot_from is not None)
    drive_image = config_image
    snapshot_disk = None

    if snapshot_enabled and snap_cfg.get("backend", "internal") == "file":
        # The standalone migration-file backend (migrate file:/-incoming with
        # mapped-ram) is designed but not yet implemented — it is async and
        # captures only RAM+devices, needing the disk overlay bundled alongside.
        # Until then, only the qcow2-internal backend is wired.
        raise NotImplementedError(
            "core.snapshot.backend='file' is not implemented yet; use 'internal'")

    if snapshot_enabled:
        # A snapshot freezes guest state produced by the boot-frozen inputs; a
        # restore is only coherent if those inputs still match.
        fingerprint = boot_fingerprint(proj_dir, conf)
        # Not in the fingerprint, so that older snapshots still restore
        kernel_hash = get_file_hash(conf["core"]["kernel"])
        if snapshot_boot_from:
            snapshot_disk = snapshots.SnapshotDisk.open(qcow_dir, snap_file)
            meta = snapshots.read_meta(qcow_dir, snap_file)
            saved_fp = meta.get("fingerprint")
            if saved_fp is None:
                logger.warning(
                    "Snapshot '%s' has no fingerprint metadata; cannot verify "
                    "it matches the current config — restoring anyway", snapshot_boot_from)
            elif saved_fp != fingerprint:
                raise ValueError(
                    f"snapshot.boot_from='{snapshot_boot_from}': the boot-frozen "
                    f"config (kernel, env/append, arch, machine, nvram, netdevs, NICs, "
                    f"pseudofile set), the firmware's filesystem or Penguin's own guest "
                    f"files (they change with its version) changed since this snapshot was "
                    f"saved, so the restored guest state would be incoherent. Re-create the "
                    f"snapshot (snapshot.save_at), or go back to what it was saved with. "
                    f"(saved {saved_fp[:12]} != current {fingerprint[:12]})")
            if meta.get("kernel", kernel_hash) != kernel_hash:
                raise snapshots.SnapshotError(
                    f"{conf['core']['kernel']} is another build than the one snapshot "
                    f"'{snapshot_boot_from}' was saved with. Save the snapshot again, or use the "
                    "Penguin version that saved it")
            logger.info("Booting from snapshot '%s' in %s",
                        snapshot_boot_from, snapshot_disk.path)
        else:
            # Save mode: start from a fresh overlay over the cached base so
            # the saved snapshot reflects a clean boot. It only takes the place
            # of an existing snapshot once a save has succeeded.
            #
            # The fingerprint lets a later restore verify that it matches. The
            # exact resolved config goes along too, so a restore can default to
            # it (see the boot_from handling above). Rendered like dump_config
            # (octal modes, hex addresses), read back with CoreLoader; already
            # validated, so we don't re-validate here.
            snap_tag = snap_cfg.get("tag", "boot")
            snapshots.check_tag(snap_tag)
            snapshot_disk = snapshots.SnapshotDisk.create(
                qcow_dir, config_image,
                {"tag": snap_tag, "fingerprint": fingerprint, "kernel": kernel_hash,
                 "base": snapshots.image_id(config_image)},
                yaml.dump(style_config_for_dump(conf), sort_keys=False,
                          default_flow_style=False, width=None, Dumper=CoreDumper))
            logger.info("This run can save snapshots; its disk is %s over %s (fingerprint %s)",
                        snapshot_disk.path, config_image, fingerprint[:12])
        atexit.register(snapshot_disk.close)
        drive_image = snapshot_disk.path

    # If core config specifes immutable: False we'll run without snapshot.
    # Snapshotting forces a persistent (non-throwaway) overlay regardless.
    no_snapshot_drive = f"file={drive_image},id=hd0"
    snapshot_drive = no_snapshot_drive + ",cache=unsafe,snapshot=on"
    if snapshot_enabled:
        drive = no_snapshot_drive + ",cache=unsafe"
    else:
        drive = snapshot_drive if conf["core"].get("immutable", True) else no_snapshot_drive
    if vpn_enabled and ("mips" in q_config["arch"]):  # and "ppc" not in q_config["arch"]):
        machine_args = q_config["qemu_machine"]+",memory-backend=mem0"
    else:
        machine_args = q_config["qemu_machine"]

    if q_config["arch"] == "arm" and pkversion <= (4, 19):
        machine_args += ",highmem=off,highmem-ecam=off,highmem-mmio=off"

    if q_config["arch"] in ["arm", "aarch64"]:
        drive += ",if=none"
        drive_args = [
            "-device", "virtio-blk-device,drive=hd0",
            "-drive", drive,
        ]
    elif "mips" in q_config["arch"]:
        drive += ",if=none"
        drive_args = [
            "-device", "virtio-blk-pci,drive=hd0,disable-modern=on,disable-legacy=off",
            "-drive", drive,
        ]
    else:
        drive += ",if=virtio"
        drive_args = [
            "-drive", drive,
        ]

    args = [
        "-M",
        machine_args,
        "-kernel",
        conf["core"]["kernel"],
        "-append",
        append,
        # No virtio-rng here, deliberately. It was added in effcb8a1 and
        # commented out in 950a85c0 ("temporarily drop virtio-rng-pci for
        # mips32"), whose message recorded no symptom; a rebuild with the device
        # restored boots clean on all three mips arches on both kernels, so
        # whatever that was is gone. It stays out because it does not solve
        # #918: the device is host-backed (so output varies per run, against
        # the determinism rehosting wants), it only reaches the pool on the
        # kernels whose config has CONFIG_HW_RANDOM_VIRTIO at all, and on 4.10
        # the hwrng core credits nothing unless rng_core.default_quality is
        # set, since virtio-rng declares no quality of its own there. The
        # blocking-getrandom hang is handled in the guest kernel instead, via
        # the "random.mode" setting -- see pyplugins/hyper/igloo_settings.py.
        *drive_args,
    ]
    if q_config["arch"] == "loongarch64":
        args += ["-bios", "/usr/local/share/qemu/edk2-loongarch64-code.fd"]

    if not conf["core"].get("allow_reboot", False):
        # Default: a guest-initiated reboot terminates the VM (one boot per run).
        # With core.allow_reboot=True we omit -no-reboot so QEMU resets in place
        # and the guest reboots within the run (drives + backing files persist).
        args += ["-no-reboot"]

    if snapshot_enabled and snapshot_boot_from:
        # Restore device + RAM state from the named internal snapshot at boot.
        args += ["-loadvm", snapshot_boot_from]

    nics = plan_nics(conf, q_config["arch"], _project_name(proj_dir))
    # A restored guest keeps the MACs it was saved with.
    for netdev_id, mac in nics.macs.items() if not snapshot_boot_from else ():
        logger.info("Guest NIC '%s' has MAC %s", netdev_id, mac)
    for warning in nics.warnings:
        logger.warning(warning)
    # First of the PCI devices, so that it is the guest's first NIC.
    args += nics.args

    graphics = conf["core"].get("graphics", False)
    show_output_bool = conf["core"].get("show_output", False)
    root_shell_enabled = conf["core"].get("root_shell", False)
    # remove ldpreload for libinject if libinject is disabled
    ldpreload_enabled = conf.get("lib_inject", dict()).get("enabled", True)
    if not ldpreload_enabled:
        conf["env"].pop("LD_PRELOAD", None)
    # Backend is already resolved at config load (vsock may have fallen back to
    # telnet if the VPN transport was unavailable). The telnet console is the
    # only one that consumes ttyS1 / a telnet port.
    root_shell_backend = conf["core"].get("root_shell_backend", "vsock")
    telnet_console = root_shell_enabled and root_shell_backend == "telnet"

    if graphics and show_output_bool:
        logger.warning("Graphics and show_output are mutually exclusive. Using graphics")
        conf["core"]["show_output"] = False
        show_output_bool = False

    # Resolve the graphics<->telnet conflict BEFORE writing connect.sh / runtime
    # metadata / the root-shell port, so those artifacts reflect the real end
    # state rather than advertising a shell this run won't have. Only the telnet
    # console conflicts with graphics (both are display/serial backends); a vsock
    # console rides the command channel and coexists. Disabling telnet here for
    # graphics leaves no shell, so mark the run shell-less too.
    if graphics and telnet_console:
        logger.warning("Graphics and the telnet root_shell are mutually exclusive. Using graphics")
        telnet_console = False
        root_shell_enabled = False
        conf["core"]["root_shell"] = False

    # The vsock console's telnet/SSH front doors ride the guest command channel.
    # Allocate the SSH port here (localhost, unpublished by default) so it lands
    # in runtime.yaml and connect.sh; the gateways themselves are launched once
    # the transport socket exists.
    vsock_console = vpn_enabled and root_shell_enabled and root_shell_backend == "vsock"
    # SSH front door on the standard SSH port by default (override with
    # PENGUIN_SSH_PORT). Bound wide (see _launch_ssh_gateway) so the rehosted
    # device is reachable on its container IP like a real device. The container
    # runs with --cap-add=NET_BIND_SERVICE so binding 22 is allowed -- but that
    # cap is only *effective* for a root container process; on the non-rootless
    # path the run drops to a non-root user, where the bind can fail. So probe
    # the port (exactly as find_free_port() does for telnet) and fall back to a
    # free high port rather than launching a gateway that silently can't bind.
    ssh_port = (
        _pick_gateway_port(
            _env_int("PENGUIN_SSH_PORT", 22, min_value=1),
            exclude={telnet_port},
        )
        if vsock_console
        else None
    )

    _write_runtime_metadata(out_dir, {
        "pid": os.getpid(),
        "project": proj_dir,
        "config": conf_yaml,
        "output": out_dir,
        "container_ip": os.environ.get("CONTAINER_IP"),
        "container_name": os.environ.get("CONTAINER_NAME"),
        "root_shell": root_shell_enabled,
        "guest_cmd": conf["core"].get("guest_cmd", False),
        "telnet_port": telnet_port,
        "telnet_port_base": os.environ.get("PENGUIN_TELNET_PORT_BASE"),
        "telnet_port_range": os.environ.get("PENGUIN_TELNET_PORT_RANGE"),
        "vpn_enabled": vpn_enabled,
        "vsock_cid": vpn_args.get("CID"),
        "vsock_socket_path": _runtime_path(vpn_args.get("socket_path")),
        "vsock_uds_path": _runtime_path(vpn_args.get("uds_path")),
        "ssh_port": ssh_port,
        "cpus": conf["core"].get("smp") or 1,
    })

    # A one-glance "get into the guest" helper next to runtime.yaml. Reaches the
    # serial root shell via the container's localhost (IP-agnostic); see
    # _render_connect_script.
    _write_connect_script(
        out_dir,
        os.environ.get("CONTAINER_NAME"),
        telnet_port,
        root_shell_enabled,
        conf["core"].get("guest_cmd", False),
        root_shell_backend,
        ssh_port,
        vpn_args.get("uds_path"),
    )
    if telnet_console:
        # Let the image's `rootshell` helper find the real console port.
        _write_root_shell_port(telnet_port)

    root_shell = []
    if telnet_console:
        root_shell = [
            "-serial",
            "telnet:0.0.0.0:" + str(telnet_port) + ",server,nowait",
        ]  # ttyS1: root shell

    if show_output_bool and not graphics:
        logger.info("Logging console output to stdout")
        console_out = [
                "-chardev", f"stdio,id=char1,logfile={out_dir}/console.log,signal=on",
                "-serial", "chardev:char1",
                "-display", "none",
                ]
    elif graphics:
        logger.info(f"Setting VNC password to {vnc_password}")
        args += [
            "-object", f'secret,id=vncpasswd,data={vnc_password}',
            "-vnc",    "0.0.0.0:0,password-secret=vncpasswd",
            "-device", "virtio-gpu",
            "-device", "virtio-keyboard-pci",
            "-device", "virtio-mouse-pci",
            "-k", "en-us",
        ]
        console_out = []
        # if we do not set show_output it breaks our logging
    else:
        logger.info(f"Logging console output to {out_dir}/console.log")
        console_out = [
            "-serial",
            f"file:{out_dir}/console.log",
            "-monitor",
            "null",
            "-display", "none",
        ]  # ttyS0: guest console output

    # Shared directory and core dumps both ride a single 9p mount at
    # /igloo/shared, so provision it when either is configured. shared_dir is
    # normalized to a dict (or absent) by the config schema.
    shared_dir_conf = conf["core"].get("shared_dir")
    if shared_dir_conf or conf["core"].get("core_dumps"):
        host_path = shared_dir_conf.get("host_path") if isinstance(shared_dir_conf, dict) else None
        if host_path:
            shared_dir = host_path
        else:
            rel = shared_dir_conf.get("path", "shared") if isinstance(shared_dir_conf, dict) else "shared"
            shared_dir = os.path.join(out_dir, rel.lstrip("/"))
        os.makedirs(shared_dir, exist_ok=True)
        args += [
            "-virtfs",
            ",".join(
                (
                    "local",
                    f"path={shared_dir}",
                    "mount_tag=igloo_shared_dir",
                    "security_model=mapped-xattr",
                )
            ),
        ]

    args = args + console_out + root_shell

    if conf["core"].get("cpu", None):
        args += ["-cpu", conf["core"]["cpu"]]
    elif q_config.get("cpu", None):
        args += ["-cpu", q_config["cpu"]]

    # ############ Reduce determinism ##############

    execution_mode = conf["core"].get("execution_mode", "qemu")
    if execution_mode == "panda":
        raise RuntimeError(
            "PANDA execution mode is no longer supported by this branch. "
            "Use core.execution_mode: qemu or kvm."
        )

    # Fixed start time. clock=vm makes the RTC follow the guest's clock, which
    # stops while the guest is paused, instead of the host's.
    args = args + ["-rtc", "base=2023-01-01T00:00:00,clock=vm"]

    # Add vsock args
    args += vsock_args

    if execution_mode == "kvm":
        args += ["-accel", "kvm"]

    # Add args from config
    args += nics.extra_args

    # If we have network args
    if network := conf.get("network", None):
        if "external" in network:
            mac = nics.external_mac
            args += nics.external_args
            arg_str = ""
            # Supported in future versions of QEMU
            # if net := network["external"].get("net", None):
            #     arg_str += ",net={net}"
            if network["external"].get("pcap"):
                pcap_path = os.path.join(out_dir, "ext.pcap")
                logger.info(f"Logging external traffic to {pcap_path}")
                arg_str += f" -object filter-dump,id=fext,netdev=ext,file={pcap_path}"
            args += shlex.split(arg_str)
            conf["env"]["IGLOO_EXT_MAC"] = mac
            logger.info(f"Starting external network on interface {mac}. Host is available on 10.0.2.2")

    cpus = conf['core'].get('smp') or 1
    logger.info(f"Guest CPUs: {cpus}")
    if cpus > 1:
        args += ["-smp", str(cpus)]

    # Disable audio (allegedly speeds up emulation by avoiding running another thread)
    os.environ["QEMU_AUDIO_DRV"] = "none"

    # Setup PANDA or KVM. Do not let it print.
    # qemu stdout/stderr default to out_dir's parent. Compose runs override
    # this via PENGUIN_QEMU_LOG_DIR so logs land in the per-device meta dir
    # rather than alongside other devices' out_dirs.
    log_dir = os.environ.get("PENGUIN_QEMU_LOG_DIR") or os.path.dirname(out_dir)
    os.makedirs(log_dir, exist_ok=True)
    stdout_path = os.path.join(log_dir, "qemu_stdout.txt")
    stderr_path = os.path.join(log_dir, "qemu_stderr.txt")

    sys.path.append("/pyplugins")
    from compat.qemu_compat import KVMQemu

    with print_to_log(stdout_path, stderr_path):
        qemu_mode = "kvm" if execution_mode == "kvm" else "system"
        # libqemu-system-* is named by the base arch (an Octeon variant reuses mips64's).
        qemu_lib_arch = q_config["arch"] if qemu_mode == "kvm" else arch_registry.base_arch(archend)
        logger.info("Using %s execution mode for %s", execution_mode, qemu_lib_arch)
        panda = KVMQemu.from_installation(qemu_mode, qemu_lib_arch)
        args = ["-L", "/usr/local/share/qemu/"] + args
        panda.panda_args = [f"qemu-system-{q_config['arch']}", "-m", conf["core"]["mem"]] + args

    # Plugins names are given out of order (by nature of yaml and sorting),
    # but plugins may have dependencies. We sort by dependencies
    # to get a safe load order.

    # As we load each plugin, it may mutate conf. We only really allow
    # changes to conf['env'] as a plugin (pseudofiles) might want to
    # read in a config and update boot args based on them

    # Set umask so that plugin created files are o+rw. Since we're in a container
    # and we want host user to be able to read (and delete)
    os.umask(0o001)
    os.makedirs(out_dir, exist_ok=True)

    logger.info("Loading plugins")
    args = {
        "plugins": conf_plugins,
        "conf": ArgsBox(conf),
        "proj_name": _project_name(proj_dir),
        "proj_dir": proj_dir,
        "plugin_path": plugin_path,
        "fs": config_fs,
        "fw": config_image,
        "outdir": out_dir,
        "statedir": state_dir,
        "verbose": verbose,
        "telnet_port": telnet_port,
        # Front-door reachability, so Readiness can announce how to connect
        # (telnet + ssh) once the guest is actually up.
        "ssh_port": ssh_port,
        "root_shell_enabled": root_shell_enabled,
        "root_shell_backend": root_shell_backend,
        "snapshot_disk": snapshot_disk,
    }
    args.update(vpn_args)

    plugins.initialize(panda, args)
    if execution_mode in {"qemu", "kvm"}:
        from apis.hypercall import Hypercall
        plugins.load(Hypercall, args)
    plugins.load_plugins(conf_plugins)

    # When booting from a snapshot, rehydrate host-side plugin state now that
    # all plugins are loaded but before the guest resumes (panda.run below).
    if snapshot_enabled and snapshot_boot_from:
        snap_plugin = plugins.get_plugin_by_name("Snapshot")
        if snap_plugin is not None:
            snap_plugin.dispatch_restore()

    # XXX HACK: normally panda args are set at the constructor. But we want to load
    # our plugins first and these need a handle to panda. So after we've constructed
    # our panda object, we'll directly insert our args into panda.panda_args in
    # the string entry after the "-append" argument which is a string list of
    # the kernel append args. We put our values at the start of this list

    # Find the argument after '-append' in the list and re-render it based on updated env
    append_idx = panda.panda_args.index("-append") + 1

    # We had some args originally (e.g., rootfs), not from our config, so we
    # need to keep those. render_kernel_append keeps the critical args
    # (root=/dev/vda, init=, panic=) first so config can't clobber them, then
    # the firmware-expected env, then the rest of the original append. Penguin's
    # internal knobs are stripped here and delivered over the portal instead
    # (LiveImage serves igloo_env.sh; preinit.sh sources it).
    append_parts = panda.panda_args[append_idx].split()
    for name in split_env_values(conf["env"]):
        logger.warning(f"env.{name} has a double quote, which the kernel command line can't carry: "
                       "the guest gets another value, and may lose the parameters after it")
    check_env_count(conf["env"], append_parts, logger)
    rendered_append = render_kernel_append(
        append_parts, conf["env"], conf["core"].get("kernel_cmdline_append") or ""
    )
    # Never let the kernel silently truncate an over-long cmdline (MIPS caps it
    # at 256B); warn near the limit and fail loudly past it.
    check_cmdline_size(rendered_append, archend, logger)
    check_kernel_quiet(rendered_append, logger)
    panda.panda_args[append_idx] = rendered_append

    @panda.cb_pre_shutdown
    def pre_shutdown():
        """
        Ensure pyplugins nicely clean up. Working around some panda bug
        """
        plugins.unload_all()

    # Wait for vhost-device-vsock to create its char0 socket before starting
    # PANDA (closes a startup race). Bound the wait: if the transport binary is
    # missing or crashes on startup the socket never appears, and an unbounded
    # loop would hang the run forever with no diagnostic.
    if vpn_enabled:
        logger.info(f"Waiting for vsock socket {socket_path} to be created")
        waited = 0.0
        while not os.path.exists(socket_path):
            if waited >= 30.0:
                raise RuntimeError(
                    f"vhost-device-vsock socket {socket_path} never appeared "
                    "(waited 30s); the vsock transport failed to start -- check "
                    "the vpn plugin and the vhost-device-vsock binary."
                )
            sleep(0.1)
            waited += 0.1

    # Bring up the telnet front door for the vsock console. On by default: it
    # replicates the familiar serial-telnet UX (telnet localhost <telnet_port>
    # inside the container) but rides the vsock channel, so ttyS1 stays free.
    # Only when the vsock root shell is actually active and the transport is up.
    telnet_gateway_proc = None
    ssh_gateway_proc = None
    if vsock_console:
        # 12341234 is the guest agent's default vsock port (guesthopper /
        # guest_cmd.py); keep them in lockstep.
        telnet_gateway_proc = _launch_telnet_gateway(
            vpn_args["uds_path"], 12341234, telnet_port, out_dir=out_dir
        )
        if ssh_port is not None:
            ssh_gateway_proc = _launch_ssh_gateway(
                vpn_args["uds_path"], 12341234, ssh_port, out_dir=out_dir
            )
        # Tell Readiness which doors actually came up so the READY line (emitted
        # later, once the guest signals init readiness) only advertises doors a
        # user can really reach -- not one whose gateway failed to bind.
        readiness = plugins.get_plugin_by_name("Readiness")
        if readiness is not None:
            readiness.telnet_up = telnet_gateway_proc is not None
            readiness.ssh_up = ssh_gateway_proc is not None

    if snapshot_boot_from:
        # QEMU exits by itself if it can't load the snapshot, so say it beforehand.
        load_failed = os.path.join(out_dir, snapshots.FAILED_FILE)
        with open(load_failed, "w") as f:
            f.write(f"QEMU could not load snapshot '{snapshot_boot_from}' (its message is in the log "
                    "above, or in qemu_stderr.txt). The snapshot is damaged, or was saved by a "
                    "Penguin version with another QEMU. Save it again\n")
        panda.on_machine_up = lambda: os.unlink(load_failed)

    logger.info("Launching rehosting")

    def _run():
        try:
            panda.run()
        except KeyboardInterrupt:
            logger.info("Stopping for ctrl-c")
        except Exception as e:
            logger.exception(e)
        finally:
            # think about this and maybe join on the thread.
            # Guard plugin unload so a throwing uninit() (e.g. vpn's
            # host_vpn.wait timing out) can't strand the gateway/tmpdir cleanup
            # that follows it.
            try:
                plugins.unload_all()
            except Exception as e:
                logger.exception(e)
            for gw in (telnet_gateway_proc, ssh_gateway_proc):
                _terminate_gateway(gw)
            if vpn_enabled:
                shutil.rmtree(vpn_tmpdir.name, ignore_errors=True)

    if show_output:
        _run()
    else:
        with redirect_stdout_stderr(stdout_path, stderr_path):
            _run()


def _port_is_free(port: int) -> bool:
    # SO_REUSEADDR mirrors what QEMU's telnet chardev listener does, so this
    # probe accepts a port lingering in TIME_WAIT from a prior run's accepted
    # connection -- QEMU can rebind it. Without it the probe returns a false
    # negative and find_free_port needlessly skips a usable port.
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("0.0.0.0", port))
            return True
        except OSError:
            return False


def _random_free_port(exclude=()) -> int:
    # Retry a few times so we can avoid an already-claimed port (e.g. the telnet
    # door's port when picking the ssh door's) rather than returning a collision.
    port = 0
    for _ in range(20):
        with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", 0))
            port = sock.getsockname()[1]
        if port not in exclude:
            return port
    return port  # give up avoiding after 20 tries (astronomically unlikely)


def _pick_gateway_port(preferred: int, exclude=()) -> int:
    """Return `preferred` if this process can actually bind it, else a free high
    port. Privileged ports (<1024) need the container's NET_BIND_SERVICE cap to
    be *effective*, which it is not for the non-root user the run drops to on the
    non-rootless path -- so `_port_is_free(22)` fails there and we self-heal to a
    high port instead of launching a gateway that can never bind. Mirrors how
    find_free_port() keeps the telnet door from silently failing to bind 23.

    `exclude` ports are treated as unavailable so two doors (telnet + ssh) can't
    be handed the same number when either falls back to a random high port."""
    if preferred not in exclude and _port_is_free(preferred):
        return preferred
    return _random_free_port(exclude)


def find_free_port():
    base = _env_int("PENGUIN_TELNET_PORT_BASE", 23, min_value=1)
    range_size = os.environ.get("PENGUIN_TELNET_PORT_RANGE")

    if range_size is not None:
        count = _env_int("PENGUIN_TELNET_PORT_RANGE", 1, min_value=1)
        for port in range(base, min(65535, base + count - 1) + 1):
            if _port_is_free(port):
                return port
        return _random_free_port()

    telnet_port = base
    while telnet_port <= 65535:
        if _port_is_free(telnet_port):
            return telnet_port
        telnet_port += 1000

    return _random_free_port()


#: Signals that ask the emulation to stop. ``penguin run`` starts this process
#: with them blocked (manager.GracefulStop.spawn) so one sent during startup
#: stays pending instead of killing the process.
STOP_SIGNALS = (signal.SIGTERM, signal.SIGUSR1)


def _defer_stop_signals() -> None:
    """Record a stop request until QEMU is up, then let it through.

    Installed before anything else runs, and before any helper process is
    started (they inherit the signal mask, and must not start with these
    blocked). The request is acted on once QEMU is initialised
    (common.EmulationStop); from then on QEMU's own SIGTERM handler and the
    core plugin's SIGUSR1 handler take over.
    """
    def handler(signum, frame):
        EMULATION_STOP.request(signal.Signals(signum).name)

    for sig in STOP_SIGNALS:
        signal.signal(sig, handler)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, STOP_SIGNALS)


def main():
    _defer_stop_signals()
    logger = getColoredLogger("penguin.runner")
    if verbose := any(x == "verbose" for x in sys.argv):
        logger.setLevel("DEBUG")

    if len(sys.argv) < 4:
        raise RuntimeError(f"USAGE {sys.argv[0]} [proj_dir] [config.yaml] [out_dir]")

    proj_dir = sys.argv[1]
    config = sys.argv[2]
    out_dir = sys.argv[3]

    # Two optional args: init and timeout
    init = sys.argv[4] if len(sys.argv) > 4 and sys.argv[4] != "None" else None
    timeout = int(sys.argv[5]) if len(sys.argv) > 5 and sys.argv[5] != "None" else None
    show_output = sys.argv[6] == "show" if len(sys.argv) > 6 else False

    # Check for resolved kernel flag (internal use - passed from main process to subprocess)
    resolved_kernel = None
    if "--resolved-kernel" in sys.argv:
        idx = sys.argv.index("--resolved-kernel")
        if idx + 1 < len(sys.argv):
            resolved_kernel = sys.argv[idx + 1]

    logger.debug("penguin_run start:")
    logger.debug(f"proj_dir={proj_dir}")
    logger.debug(f"config={config}")
    logger.debug(f"out_dir={out_dir}")
    logger.debug(f"init={init}")
    logger.debug(f"timeout={timeout}")
    logger.debug(f"show_output={show_output}")
    logger.debug(f"resolved_kernel={resolved_kernel}")

    run_config(
        proj_dir, config, out_dir, logger, init, timeout, show_output, verbose=verbose, resolved_kernel=resolved_kernel
    )


if __name__ == "__main__":
    main()
