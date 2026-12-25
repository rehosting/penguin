"""RemoteCtrl's socket is only for the user that Penguin runs as."""
import json
import os
import socket
import stat
import time
from pathlib import Path

import pytest

from penguin.testing import load_pyplugin

REMOTECTRL = Path(__file__).resolve().parents[2] / "pyplugins" / "interventions" / "remotectrl.py"


@pytest.fixture
def plugin(tmp_path, monkeypatch):
    # Penguin's own umask, which leaves files writable for everybody.
    old = os.umask(0o001)
    modes = []

    class Socket(socket.socket):
        def bind(self, path):
            super().bind(path)
            modes.append(stat.S_IMODE(os.stat(path).st_mode))

    monkeypatch.setattr(socket, "socket", Socket)
    p = load_pyplugin(str(REMOTECTRL), outdir=tmp_path).plugin
    p.modes = modes
    until = time.monotonic() + 5
    while not hasattr(p, "server") and time.monotonic() < until:
        time.sleep(0.01)
    yield p
    p.uninit()
    os.umask(old)


def test_owner_only_from_the_start(plugin):
    assert plugin.modes == [0o600]
    assert stat.S_IMODE(os.stat(plugin.socket_path).st_mode) == 0o600


def test_the_owner_can_still_connect(plugin):
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(plugin.socket_path)
        s.sendall(json.dumps({"type": "nonsense"}).encode())
        s.shutdown(socket.SHUT_WR)
        assert json.loads(s.recv(4096)) == {"status": "error", "message": "Unknown command: nonsense"}
