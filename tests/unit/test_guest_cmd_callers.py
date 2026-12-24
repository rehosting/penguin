"""How plugins start guesthopper's client: it forwards its standard input to
the guest and passes output on byte for byte, so a plugin must not hand it the
run's own input, and must cope with output that isn't text."""
import importlib.util
import logging
import os
import subprocess
import sys
import types
from pathlib import Path

import pytest

PYPLUGINS = Path(__file__).resolve().parents[2] / "pyplugins"
CLIENT = "/igloo_static/guesthopper/guest_cmd.py"


def load(path):
    sys.modules.setdefault("jc", types.ModuleType("jc"))  # not a test dependency
    spec = importlib.util.spec_from_file_location(f"callers_{Path(path).stem}", PYPLUGINS / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_on_bind(tmp_path):
    mod = load("actuation/run_on_bind.py")
    plugin = mod.RunOnBind.__new__(mod.RunOnBind)
    plugin.__dict__.update(outdir=str(tmp_path), timeout=20, attempts=1,
                           host_cwd=str(tmp_path), logger=logging.getLogger("run_on_bind"))
    plugin.get_arg = {"uds_path": "/tmp/x/vsocket"}.get
    return mod, plugin


@pytest.fixture
def client(monkeypatch, tmp_path):
    """Replaces guesthopper's client with one that reports the input it got."""
    fake = tmp_path / "client.py"
    fake.write_text("import sys\nd = sys.stdin.buffer.read()\n"
                    f"open({str(tmp_path / 'input')!r}, 'wb').write(d)\n"
                    "sys.stdout.buffer.write(b'raw \\xff')\n")
    real, started = subprocess.Popen, []

    class Popen(real):
        def __init__(self, argv, **kw):
            assert CLIENT in argv
            super().__init__([str(fake) if a == CLIENT else a for a in argv], **kw)
            started.append(self)

    monkeypatch.setattr(subprocess, "Popen", Popen)
    return started


@pytest.mark.parametrize("caller", ["vpn", "indiv_debug", "run_on_bind"])
def test_the_runs_input_is_not_sent_to_the_guest(client, caller, tmp_path):
    # The test's own standard input, with something in it to take.
    with open(tmp_path / "terminal", "w+b") as terminal:
        terminal.write(b"typed into the run\n")
        terminal.flush()
        terminal.seek(0)
        saved = os.dup(0)
        os.dup2(terminal.fileno(), 0)
        try:
            if caller == "vpn":
                assert load("actuation/vpn.py").guest_cmd("cat").stdout == b"raw \xff"
            elif caller == "indiv_debug":
                load("analysis/indiv_debug.py").guest_cmd("cat")
            else:
                assert run_on_bind(tmp_path)[1]._run_guest_command("cat")
            assert client[0].wait(timeout=20) == 0
        finally:
            os.dup2(saved, 0)
            os.close(saved)
    assert (tmp_path / "input").read_bytes() == b""


def test_run_on_bind_accepts_guest_output_that_is_not_text(client, tmp_path):
    mod, plugin = run_on_bind(tmp_path)
    assert plugin._run_guest_command("cat /bin/busybox")
    assert "raw \ufffd" in (tmp_path / mod.OUTPUT_FILENAME).read_text()


def test_run_on_bind_accepts_host_output_that_is_not_text(tmp_path):
    mod, plugin = run_on_bind(tmp_path)
    assert plugin._run_host_command(r"printf 'raw \377'", "tcp:0.0.0.0:80", 80)
    assert "raw \ufffd" in (tmp_path / mod.OUTPUT_FILENAME).read_text()
