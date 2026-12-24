"""In-place harness coverage for the pseudofile *write* models
(pyplugins/hyperfile/models/write.py), driven host-side with no PANDA/guest.

These back ``write: {model: ...}`` in a pseudofile config. Each ``write()`` is a
portal generator that reads the guest payload via ``plugins.mem.read`` and (for
the recording models) derefs/bumps the offset pointer. We drive them through the
pump with a ``mem`` double whose ``read`` returns the payload under test and a
``kffi`` double whose ``deref`` returns the offset we pass as the pointer.
"""
from pathlib import Path
from types import SimpleNamespace

import pytest

from penguin.testing import drive, load_module

REPO_ROOT = Path(__file__).resolve().parents[2]
WRITE = str(REPO_ROOT / "pyplugins" / "hyperfile" / "models" / "write.py")

USER_BUF = 0x2000


class _KFFI:
    def deref(self, ptr):
        yield from ()
        return int(ptr)


class _Mem:
    def __init__(self):
        self.read_data = b""
        self.writes = []

    def read(self, addr, size, fmt=None):
        yield from ()
        return self.read_data[:size]

    def write(self, addr, data):
        yield from ()
        self.writes.append((addr, data))


class _PtRegs:
    retval = None


@pytest.fixture(scope="module")
def env():
    mem = _Mem()
    mod, _mgr = load_module(WRITE, doubles={"kffi": _KFFI(), "mem": mem})
    return mod, mem


def _write(env, model, payload=b"", offset=0):
    _mod, mem = env
    mem.read_data = payload
    mem.writes.clear()
    pt = _PtRegs()
    drive(model.write(pt, None, USER_BUF, len(payload), offset))
    return pt.retval


def test_discard_returns_size_without_recording(env):
    mod, _ = env
    assert _write(env, mod.WriteDiscard(), payload=b"junk") == 4


def test_return_const(env):
    mod, _ = env
    assert _write(env, mod.WriteReturnConst(const=7), payload=b"x") == 7


def test_unhandled_returns_einval(env):
    mod, _ = env
    assert _write(env, mod.WriteUnhandled(), payload=b"x") == -22


def test_record_stores_payload_and_bumps_offset(env):
    mod, mem = env
    rec = mod.WriteRecord()
    assert _write(env, rec, payload=b"AB", offset=0) == 2
    assert rec.written_data == b"AB"
    assert (0, 2) in mem.writes  # offset pointer advanced to 2


def test_record_overwrites_at_offset(env):
    mod, _ = env
    rec = mod.WriteRecord()
    _write(env, rec, payload=b"AB", offset=0)
    _write(env, rec, payload=b"CD", offset=2)
    assert rec.written_data == b"ABCD"
    _write(env, rec, payload=b"XY", offset=0)
    assert rec.written_data == b"XYCD"


def test_record_keeps_what_follows_the_written_part(env):
    mod, _ = env
    rec = mod.WriteRecord()
    _write(env, rec, payload=b"ABCDEFGH", offset=0)
    _write(env, rec, payload=b"xy", offset=3)
    assert rec.written_data == b"ABCxyFGH"


def test_record_zero_pads_gap_before_offset(env):
    mod, _ = env
    rec = mod.WriteRecord()
    _write(env, rec, payload=b"Z", offset=3)
    assert rec.written_data == b"\x00\x00\x00Z"


def test_default_is_record(env):
    mod, _ = env
    rec = mod.WriteDefault()
    _write(env, rec, payload=b"hi", offset=0)
    assert rec.written_data == b"hi"


# --- to_file: position and O_APPEND ------------------------------------------ #

class _FileKFFI(_KFFI):
    """kffi double whose struct file carries the open(2) flags under test."""

    def __init__(self):
        self.f_flags = 0

    def read_field(self, addr, type_, field):
        yield from ()
        assert (type_, field) == ("struct file", "f_flags")
        return self.f_flags


def _to_file(tmp_path, arch):
    kffi, mem = _FileKFFI(), _Mem()
    args = {"proj_dir": str(tmp_path), "conf": {"core": {"arch": arch}}}
    mod, _mgr = load_module(
        WRITE, doubles={"kffi": kffi, "mem": mem, "get_arg": args.get})
    return mod.WriteToFile(write_filepath="out.bin"), kffi, mem


def _file_write(model, mem, payload, offset=0, file=0x1000):
    mem.read_data = payload
    mem.writes.clear()
    pt = _PtRegs()
    drive(model.write(pt, file, USER_BUF, len(payload), offset))
    return pt.retval


@pytest.mark.parametrize("arch,o_append,other", [
    ("armel", 0x400, 0x8),
    ("mipsel", 0x8, 0x400),            # 0x400 is O_EXCL on MIPS
    ("mips64eb_octeon", 0x8, 0x400),
])
def test_to_file_append_lands_at_the_end(tmp_path, arch, o_append, other):
    """`echo x >> node` opens a new file each time, so the position passed in
    is 0; O_APPEND is what says the write belongs at the end."""
    model, kffi, mem = _to_file(tmp_path, arch)
    out = tmp_path / "out.bin"
    kffi.f_flags = 0o1 | o_append
    assert _file_write(model, mem, b"one\n") == 4
    assert _file_write(model, mem, b"two\n") == 4
    assert out.read_bytes() == b"one\ntwo\n"
    assert (0, 8) in mem.writes          # the file position moved to the end

    kffi.f_flags = 0o1 | other           # some other flag on this arch
    _file_write(model, mem, b"ONE\n")
    assert out.read_bytes() == b"ONE\ntwo\n"


def test_to_file_without_append_uses_the_file_position(tmp_path):
    model, _kffi, mem = _to_file(tmp_path, "x86_64")
    _file_write(model, mem, b"abcd")
    _file_write(model, mem, b"XY", offset=1)
    assert (tmp_path / "out.bin").read_bytes() == b"aXYd"


def test_to_file_on_a_sysctl_has_no_struct_file(tmp_path):
    model, kffi, mem = _to_file(tmp_path, "x86_64")
    kffi.f_flags = 0x400
    assert _file_write(model, mem, b"1\n", file=None) == 2
    assert (tmp_path / "out.bin").read_bytes() == b"1\n"


@pytest.mark.parametrize("flags", [0x1, 0x401])
def test_to_file_host_failure_gives_eio_and_logs_once(tmp_path, flags):
    """With no return value the guest saw write() return 0 and could retry
    forever."""
    model, kffi, mem = _to_file(tmp_path, "x86_64")
    model.write_filepath = str(tmp_path)        # a directory
    errors = []
    model.logger = SimpleNamespace(error=errors.append)
    kffi.f_flags = flags
    for _ in range(2):
        assert _file_write(model, mem, b"x") == -5
        assert mem.writes == []                 # the file position didn't move
    assert len(errors) == 1 and str(tmp_path) in errors[0]
