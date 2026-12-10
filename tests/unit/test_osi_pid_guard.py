"""OSI lookups must not send a pid the portal header cannot carry.

The portal request header stores the pid as a u32. A negative pid (for example
a process-group id taken from kill(2)) or one above 2**32-1 used to reach
``struct.pack`` inside the hypercall handler, where the error ended the run.
Each per-process lookup now returns its not-found value without issuing a
portal command.
"""
from pathlib import Path

import pytest

from penguin.testing import RealKffi, drive, load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
OSI = str(REPO_ROOT / "pyplugins" / "apis" / "osi.py")


class _KFFI(RealKffi):
    def sizeof(self, type_name):
        return self.ffi.sizeof(type_name)

    def from_buffer(self, type_name, buf, instance_offset_in_buffer=0):
        return self.ffi.from_buffer(type_name, bytearray(buf),
                                    offset=instance_offset_in_buffer)


def _load(tmp_path, isf):
    return load_pyplugin(OSI, outdir=tmp_path, real_isf=isf,
                         doubles={"kffi": _KFFI([isf])})


BAD_PIDS = [-1, -545, 0xFFFFFFFFFFFFFDDF, 1 << 32]


@pytest.mark.parametrize("pid", BAD_PIDS)
@pytest.mark.parametrize("method,expected", [
    ("get_args", []),
    ("get_proc_name", "[???]"),
    ("get_env", {}),
    ("get_proc", None),
    ("get_proc_exe", "[???]"),
    ("get_fds", []),
    ("get_fd_name", None),
])
def test_out_of_range_pid_issues_no_portal_command(tmp_path, igloo_ko_isf,
                                                   method, expected, pid):
    lp = _load(tmp_path, igloo_ko_isf)
    call = getattr(lp.plugin, method)
    gen = call(0, pid=pid) if method == "get_fd_name" else call(pid=pid)
    result, yielded = drive(gen, collect=True)
    assert yielded == []
    assert result == expected


@pytest.mark.parametrize("pid", BAD_PIDS)
def test_out_of_range_pid_mappings_empty(tmp_path, igloo_ko_isf, pid):
    lp = _load(tmp_path, igloo_ko_isf)
    result, yielded = drive(lp.plugin.get_mappings(pid=pid), collect=True)
    assert yielded == []
    assert len(result) == 0


@pytest.mark.parametrize("pid", [None, 0, 1, 0xFFFFFFFF])
def test_in_range_pid_still_queries_portal(tmp_path, igloo_ko_isf, pid):
    lp = _load(tmp_path, igloo_ko_isf)
    _, yielded = drive(lp.plugin.get_args(pid=pid), responses=[None], collect=True)
    assert len(yielded) == 1
