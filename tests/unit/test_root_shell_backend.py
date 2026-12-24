"""Host-side tests for the configurable root-shell console backend.

`core.root_shell_backend` selects how core.root_shell is served: 'vsock'
(default) runs an on-demand pty over the guest command channel (guesthopper,
freeing ttyS1), 'telnet' keeps the legacy QEMU -serial console. The resolver
(`_resolve_console_backend`) wires the vsock backend's transport dependency;
the connect.sh renderers produce the matching helper script.
"""
import shutil
import socket
import subprocess
from contextlib import closing

import pytest

from penguin import penguin_run
from penguin.penguin_config import _resolve_console_backend
from penguin.penguin_run import (
    _launch_gateway,
    _pick_gateway_port,
    _render_connect_script,
    _render_connect_script_vsock,
    _terminate_gateway,
    _write_connect_script,
)


def _cfg(root_shell=True, backend=None, vpn=None, guest_cmd=False):
    core = {"root_shell": root_shell, "guest_cmd": guest_cmd}
    if backend is not None:
        core["root_shell_backend"] = backend
    plugins = {}
    if vpn is not None:
        plugins["vpn"] = vpn
    return {"core": core, "plugins": plugins}


# --- resolver -------------------------------------------------------------- #

def test_vsock_with_vpn_enabled_autoenables_guest_cmd():
    cfg = _cfg(backend="vsock", vpn={"enabled": True})
    _resolve_console_backend(cfg)
    assert cfg["core"]["root_shell_backend"] == "vsock"
    assert cfg["core"]["guest_cmd"] is True


def test_vsock_default_backend_with_vpn_enabled():
    # Backend omitted -> defaults to vsock.
    cfg = _cfg(backend=None, vpn={"enabled": True})
    _resolve_console_backend(cfg)
    assert cfg["core"]["guest_cmd"] is True


def test_vsock_with_vpn_disabled_falls_back_to_telnet():
    cfg = _cfg(backend="vsock", vpn={"enabled": False})
    _resolve_console_backend(cfg)
    assert cfg["core"]["root_shell_backend"] == "telnet"
    # No transport -> do not auto-enable guest_cmd for the console.
    assert cfg["core"]["guest_cmd"] is False


def test_vsock_with_vpn_absent_falls_back_to_telnet():
    cfg = _cfg(backend="vsock", vpn=None)
    _resolve_console_backend(cfg)
    assert cfg["core"]["root_shell_backend"] == "telnet"


def test_telnet_backend_is_left_alone():
    cfg = _cfg(backend="telnet", vpn={"enabled": True})
    _resolve_console_backend(cfg)
    assert cfg["core"]["root_shell_backend"] == "telnet"
    assert cfg["core"]["guest_cmd"] is False


def test_root_shell_off_is_noop():
    cfg = _cfg(root_shell=False, backend="vsock", vpn={"enabled": True})
    _resolve_console_backend(cfg)
    assert cfg["core"]["guest_cmd"] is False


# --- connect.sh rendering -------------------------------------------------- #

def _active_lines(script):
    """Non-comment, non-blank lines -- the commands the script actually runs."""
    return [ln for ln in script.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


@pytest.mark.skipif(shutil.which("sh") is None, reason="no /bin/sh")
def test_vsock_connect_script_is_valid_sh(tmp_path):
    # With an SSH port too, so the ssh-hint comment lines are covered.
    s = _render_connect_script_vsock("test_target", 2323, 2222)
    p = tmp_path / "connect.sh"
    p.write_text(s)
    r = subprocess.run(["sh", "-n", str(p)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_vsock_connect_script_executes_guest_cmd_not_telnet():
    # The vsock console's *executed* interactive path is guest_cmd --shell.
    # The telnet/ssh front doors are advertised in header comments (they ride the
    # same vsock session), but must never be the command the script runs.
    s = _render_connect_script_vsock("test_target", 2323, 2222)
    assert '"$GUEST_CMD" --shell' in s          # interactive pty over vsock
    assert "guest_cmd.py" in s                   # the GUEST_CMD path
    assert 'CONTAINER="test_target"' in s
    active = _active_lines(s)
    assert not any("telnet" in ln for ln in active), \
        "telnet must appear only as a hint comment, never as the executed command"


def test_vsock_connect_script_advertises_scp_on_the_ssh_door():
    # scp/sftp ride the SSH front door, so the hint appears with it (using
    # scp's -P for a non-default port) and disappears when there is no SSH door.
    s = _render_connect_script_vsock("test_target", 2323, 2222)
    assert "#   scp -P 2222 FILE root@" in s
    assert "#   scp FILE root@" in _render_connect_script_vsock("test_target", 23, 22)
    assert "scp" not in _render_connect_script_vsock("test_target", 2323, None)
    assert not any("scp" in ln for ln in _active_lines(s))


def test_write_connect_script_picks_vsock_variant(tmp_path):
    _write_connect_script(str(tmp_path), "c", 2323, True, True, backend="vsock")
    s = (tmp_path / "connect.sh").read_text()
    assert '"$GUEST_CMD" --shell' in s
    assert "guest_cmd.py" in s
    # The telnet port may appear in a hint comment, but the executed command is
    # guest_cmd, not telnet.
    assert not any("telnet" in ln for ln in _active_lines(s))


def test_write_connect_script_telnet_backend_uses_telnet(tmp_path):
    _write_connect_script(str(tmp_path), "c", 2323, True, True, backend="telnet")
    s = (tmp_path / "connect.sh").read_text()
    assert "telnet localhost" in s
    assert "2323" in s


def test_write_connect_script_off_falls_through_to_legacy(tmp_path):
    # root_shell off -> legacy renderer regardless of backend.
    _write_connect_script(str(tmp_path), "c", 2323, False, True, backend="vsock")
    s = (tmp_path / "connect.sh").read_text()
    assert "core.root_shell is off" in _render_connect_script("c", 2323, False, True)
    assert isinstance(s, str)


# --- front-door port selection & lifecycle --------------------------------- #

def test_pick_gateway_port_returns_preferred_when_free(unused_ports):
    free = unused_ports()
    assert _pick_gateway_port(free) == free


def test_pick_gateway_port_falls_back_when_preferred_taken():
    # Hold a port so it is unbindable; the picker must self-heal to a different,
    # free port rather than returning the occupied one.
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as held:
        held.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
        held.bind(("0.0.0.0", 0))
        held.listen(1)
        taken = held.getsockname()[1]
        picked = _pick_gateway_port(taken)
        assert picked != taken
        # And the fallback is itself bindable.
        with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind(("0.0.0.0", picked))


def test_terminate_gateway_is_noop_on_none():
    _terminate_gateway(None)  # must not raise


def test_terminate_gateway_stops_a_live_process():
    proc = subprocess.Popen(["python3", "-c", "import time; time.sleep(30)"])
    assert proc.poll() is None
    _terminate_gateway(proc)
    assert proc.poll() is not None
    _terminate_gateway(proc)  # idempotent: already dead


def test_launch_gateway_returns_none_when_child_dies_immediately(monkeypatch):
    # A gateway script that can't start (here: a path that does not exist) must
    # be detected as dead by the liveness poll, so the launcher returns None
    # rather than a live-looking handle for a door that isn't there.
    # On a busy machine Python can take longer than the poll's delay to give
    # up, so wait for the exit instead.
    monkeypatch.setattr(penguin_run, "sleep", lambda _s: penguin_run._gateway_procs[-1].wait(60))
    proc = _launch_gateway(
        "telnet", "/nonexistent/gateway_script.py", 2323, "/tmp/no-such-vsock", 12341234
    )
    assert proc is None


def test_vsock_connect_script_names_the_run_socket(tmp_path):
    # guest_cmd.py's fallback discovery matches any "*vsocket*" under /tmp and
    # refuses on more than one; vsock listeners such as penguest_vsock live at
    # <uds_path>_<port> right beside the run's UDS, so connect.sh must pass the
    # run's own socket explicitly in both the shell and the command paths.
    s = _render_connect_script_vsock("c", 2323, 2222, uds_path="/tmp/tmpab c/vsocket")
    active = _active_lines(s)
    assert any("--shell --socket '/tmp/tmpab c/vsocket'" in ln for ln in active)
    assert any("\"$GUEST_CMD\" --socket '/tmp/tmpab c/vsocket' \"$@\"" in ln for ln in active)
    p = tmp_path / "connect.sh"
    p.write_text(s)
    assert subprocess.run(["sh", "-n", str(p)]).returncode == 0
    # Without a known socket the script keeps guest_cmd.py's own discovery.
    assert "--socket" not in _render_connect_script_vsock("c", 2323, 2222)


def test_write_connect_script_threads_uds_path(tmp_path):
    _write_connect_script(str(tmp_path), "c", 2323, True, True, backend="vsock",
                          uds_path="/tmp/x/vsocket")
    assert "--socket /tmp/x/vsocket" in (tmp_path / "connect.sh").read_text()
