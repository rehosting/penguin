"""``preinit.sh`` stops with a clear message when ``igloo.ko`` does not load.

The script runs as PID 1 in the guest, so it is exercised here by rewriting its
absolute ``/igloo/`` paths into a temporary tree of stub tools and running it
with the host ``sh``. The stubs record each call so the tests can check what
the script did after the module load succeeded or failed.
"""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

# Read through the package (not src/) so the test also runs from the nix check,
# whose test tree holds only tests/ and the installed penguin package.
from penguin.defaults import default_preinit_script

pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX sh")

BUSYBOX_STUB = """#!/bin/sh
echo "busybox $*" >> "{calls}"
case "$1" in
  insmod) exit "${{INSMOD_RC:-0}}" ;;
  dmesg)  i=1; while [ $i -le 20 ]; do echo "kmsg line $i"; i=$((i+1)); done ;;
  tail)   shift; exec tail "$@" ;;
  sh)     shift; exec sh "$@" ;;
esac
exit 0
"""

HYP_FILE_OP_STUB = """#!/bin/sh
echo "hyp_file_op $*" >> "{calls}"
: > "$3"
exit 0
"""

INIT_STUB = """#!/bin/sh
echo "init" >> "{calls}"
exit 0
"""


def _write_exec(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)


def _run_preinit(tmp_path: Path, insmod_rc: int):
    root = tmp_path / "igloo"
    calls = tmp_path / "calls.log"
    calls.write_text("")
    fmt = {"calls": calls}
    _write_exec(root / "boot" / "busybox", BUSYBOX_STUB.format(**fmt))
    _write_exec(root / "boot" / "hyp_file_op", HYP_FILE_OP_STUB.format(**fmt))
    _write_exec(root / "init", INIT_STUB.format(**fmt))
    script = tmp_path / "preinit.sh"
    script.write_text(default_preinit_script.replace("/igloo/", f"{root}/"))
    env = dict(os.environ, INSMOD_RC=str(insmod_rc))
    proc = subprocess.run(["sh", str(script)], capture_output=True, text=True,
                          env=env, timeout=30)
    return proc, calls.read_text().splitlines()


def test_failed_insmod_stops_with_a_clear_message(tmp_path):
    proc, calls = _run_preinit(tmp_path, insmod_rc=1)
    assert proc.returncode != 0
    assert "FATAL: igloo.ko failed to load" in proc.stderr
    # The kernel's own explanation is shown, trimmed to the last few lines.
    assert "kmsg line 20" in proc.stderr
    assert "kmsg line 1\n" not in proc.stderr
    # Nothing after the load runs: no host file fetch, no misleading
    # gen_live_image.sh error, no handoff to init.
    assert not any(c.startswith("hyp_file_op") for c in calls)
    assert "gen_live_image.sh failed" not in proc.stderr
    assert "init" not in calls


def test_successful_insmod_continues_to_init(tmp_path):
    proc, calls = _run_preinit(tmp_path, insmod_rc=0)
    assert proc.returncode == 0, proc.stderr
    assert "FATAL" not in proc.stderr
    assert any(c.startswith("hyp_file_op get gen_live_image.sh") for c in calls)
    assert calls[-1] == "init"
