"""SysfsBridge: /sys show()/store() must run the configured read/write models
(penguin#1048). Host-side, with a small fake guest memory."""
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from penguin.testing import drive, load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
PSEUDOFILES = str(REPO_ROOT / "pyplugins" / "hyperfile" / "pseudofiles.py")
BUF = 0x1000
MAX = 4095  # the most a /sys read returns


class _Guest:
    """Doubles for plugins.mem and plugins.kffi over one bytearray."""

    def __init__(self):
        self.ram = bytearray(0x5000)
        self.allocs = 0
        self.ffi = SimpleNamespace(
            cast=lambda ctype, addr: SimpleNamespace(address=addr))

    def write(self, addr, data):
        yield from ()
        addr = getattr(addr, "address", addr)
        if isinstance(data, int):
            data = data.to_bytes(8, "little")
        self.ram[addr:addr + len(data)] = data

    def read(self, addr, size, fmt=None):
        yield from ()
        return bytes(self.ram[addr:addr + size])

    def deref(self, ptr):
        yield from ()
        return int.from_bytes(self.ram[ptr.address:ptr.address + 8], "little")

    def kmalloc(self, size):
        yield from ()
        self.allocs += 1
        return 0x4000 + 16 * self.allocs


class _Handlers:
    def __init__(self, guest):
        self.guest = guest

    def gen_read(self, ptregs, file, user_buf, size, loff):
        yield from self.guest.write(user_buf, b"gen")
        ptregs.retval = 3

    def plain_eio(self, ptregs, file, user_buf, size, loff):
        ptregs.retval = -5

    def silent(self, ptregs, file, user_buf, size, loff):
        pass

    def raises(self, ptregs, file, user_buf, size, loff):
        raise RuntimeError("boom")

    def legacy_read(self, node, filename, user_buf, size, offset, details=None):
        return b"x" * 9000, 9000


class _Sys:
    def __init__(self, tmp_path, monkeypatch):
        self.guest = _Guest()
        self.failed = []
        lp = load_pyplugin(
            PSEUDOFILES, call_init=False, class_name="Pseudofiles",
            doubles={"mem": self.guest, "kffi": self.guest,
                     "handlers": _Handlers(self.guest),
                     "handler_failed": self.failed.append,
                     "get_arg": {"proj_dir": str(tmp_path)}.get})
        # The model modules may be cached from an earlier load
        for name in ("read", "write", "base"):
            monkeypatch.setattr(sys.modules[f"hyperfile.models.{name}"],
                                "plugins", lp.manager)
        self.pf = lp.plugin
        self.pf._tracking = False

    def node(self, **details):
        base = type(self.pf)._populate_hf_config.__globals__["SysFile"]
        return self.pf._create_dynamic_class("/sys/test/node", details, base)

    @staticmethod
    def _call(fn, *args):
        # As kffi does: a returned int replaces ptregs.retval, which starts
        # out holding an argument
        regs = SimpleNamespace(retval=0xdead)
        res = drive(fn(regs, None, None, BUF, *args))
        return regs.retval if res is None else res

    def show(self, node):
        n = self._call(node.show)
        return n if n < 0 else bytes(self.guest.ram[BUF:BUF + n])

    def store(self, node, data):
        self.guest.ram[BUF:BUF + len(data)] = data
        return self._call(node.store, len(data))


@pytest.fixture
def s(tmp_path, monkeypatch):
    return _Sys(tmp_path, monkeypatch)


def test_sequence_advances_once_per_show(s):
    node = s.node(read={"model": "sequence", "vals": ["a", "b", "c"]})
    assert [s.show(node) for _ in range(4)] == [b"a", b"b", b"c", b"c"]


def test_sequence_entry_longer_than_a_page_is_cut_and_passed(s):
    node = s.node(read={"model": "sequence", "vals": ["x" * 5000, "next"]})
    assert s.show(node) == b"x" * MAX
    assert s.show(node) == b"next"


def test_stateful_reads_back_only_the_last_write(s):
    node = s.node(read={"model": "stateful", "initial": "1"},
                  write={"model": "default"})
    assert s.show(node) == b"1"
    assert s.store(node, b"1234\n") == 5
    assert s.show(node) == b"1234\n"
    assert s.store(node, b"0\n") == 2
    assert s.show(node) == b"0\n"


@pytest.mark.parametrize("function,want", [
    ("gen_read", b"gen"), ("plain_eio", -5), ("silent", b""), ("raises", -5),
    ("legacy_read", b"x" * MAX)])
def test_from_plugin_read(s, function, want):
    node = s.node(read={"model": "from_plugin", "plugin": "handlers",
                        "function": function})
    s.guest.ram[BUF + 4096] = 0x55
    assert s.show(node) == want
    assert s.guest.ram[BUF + 4096] == 0x55, "wrote past the page"
    # Recorded, so that core.on_plugin_error applies to /sys as to /dev and /proc
    assert [str(e) for e in s.failed] == (["boom"] if function == "raises" else [])


@pytest.mark.parametrize("write,want", [
    ({"model": "unhandled"}, -22), ({"model": "return_const", "const": -1}, -1),
    ({"model": "discard"}, 3), ({}, 3),
    ({"model": "from_plugin", "plugin": "handlers", "function": "raises"}, -5)])
def test_write_model_result_reaches_store(s, write, want):
    assert s.store(s.node(write=write), b"abc") == want


def test_to_file_appends_and_fails_with_eio(s, tmp_path):
    node = s.node(write={"model": "to_file", "filename": "out"})
    assert s.store(node, b"one\n") == 4 and s.store(node, b"two\n") == 4
    assert (tmp_path / "out").read_bytes() == b"one\ntwo\n"
    assert s.store(s.node(write={"model": "to_file", "filename": "."}), b"x") == -5


def test_const_map_file_serves_the_host_file(s, tmp_path):
    (tmp_path / "map").write_bytes(b"edited")
    node = s.node(read={"model": "const_map_file", "filename": "map",
                        "vals": {0: "A"}, "size": 6})
    assert s.show(node) == b"edited"


@pytest.mark.parametrize("read,want", [
    ({"model": "const_buf", "val": "abc"}, b"abc"),
    ({"model": "const_buf", "val": "z" * 5000}, b"z" * MAX),
    ({"model": "const_map", "pad": ".", "size": 6, "vals": {0: "A", 3: ["B", "C"]}},
     b"A..B\0C"),
    ({"model": "const_map", "vals": {0: "A"}}, b"A" + bytes(MAX - 1)),
    ({"model": "zero"}, b"0"), ({"model": "empty"}, b""),
    ({"model": "default"}, b""), ({}, b"")])
def test_fixed_contents_unchanged(s, read, want):
    # These all passed before the models were connected
    node = s.node(read=read)
    assert s.show(node) == want and s.show(node) == want


def test_overlapping_shows_do_not_share_an_offset(s):
    node = s.node(read={"model": "const_buf", "val": "abc"})
    in_use = []
    real_read = type(node).read

    def nested(self, ptregs, file, user_buf, size, loff):
        in_use.append(loff.address)
        if len(in_use) == 1:
            assert s.show(node) == b"abc"  # a second reader, mid-call
        yield from real_read(self, ptregs, file, user_buf, size, loff)

    type(node).read = nested
    assert s.show(node) == b"abc"
    assert len(set(in_use)) == 2 and s.guest.allocs == 2
    assert s.show(node) == b"abc" and s.guest.allocs == 2  # reused, not leaked
