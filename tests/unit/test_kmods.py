"""In-place harness coverage for the KmodTracker intervention plugin
(pyplugins/interventions/kmods.py), driven host-side with no PANDA/guest.

The syscall handlers (init_module/finit_module) are portal generators reaching
into ``plugins.osi`` (out of scope for the cheap harness), but the decision
logic they lean on — name extraction, allow/deny classification, and the
modules.log writer — is plain host logic and is what we drive here.
"""
import logging
import struct
from pathlib import Path

import pytest

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
KMODS = REPO_ROOT / "pyplugins" / "interventions" / "kmods.py"


def test_extract_module_name_strips_path_and_ko(tmp_path):
    lp = load_pyplugin(str(KMODS), outdir=tmp_path)
    assert lp.plugin._extract_module_name("/lib/modules/foo.ko") == "foo"
    assert lp.plugin._extract_module_name("bar") == "bar"
    assert lp.plugin._extract_module_name("") is None


def test_allow_and_deny_classification(tmp_path):
    lp = load_pyplugin(str(KMODS), outdir=tmp_path,
                       args={"allowlist": ["wireguard"], "denylist": ["evil"]})
    assert lp.plugin.is_allowed("/lib/wireguard.ko") is True
    assert lp.plugin.is_allowed("/lib/other.ko") is False
    assert lp.plugin.is_denied("/lib/evil.ko") is True
    assert lp.plugin.is_denied("/lib/wireguard.ko") is False
    # Empty path is neither allowed nor denied.
    assert lp.plugin.is_allowed("") is False and lp.plugin.is_denied("") is False


def test_track_kmod_appends_to_modules_log(tmp_path):
    lp = load_pyplugin(str(KMODS), outdir=tmp_path)
    lp.plugin.track_kmod("/lib/modules/a.ko")
    lp.plugin.track_kmod("/lib/modules/b.ko")
    rows = (tmp_path / "modules.log").read_text().splitlines()
    assert rows == ["/lib/modules/a.ko", "/lib/modules/b.ko"]


def test_defaults_empty_lists(tmp_path):
    lp = load_pyplugin(str(KMODS), outdir=tmp_path)
    assert lp.plugin.allowlist == [] and lp.plugin.denylist == []
    assert lp.plugin.is_allowed("/lib/anything.ko") is False


# --- generator syscall handlers, driven through the harness pump --------------

class _OSI:
    """Generator doubles for the sibling ``plugins.osi`` calls kmods makes."""
    def __init__(self, args=None, fd_name=None):
        self._args = args or []
        self._fd_name = fd_name

    def get_args(self, pid=None):
        yield from ()
        return list(self._args)

    def get_fds(self):
        yield from ()
        return []

    def get_fd_name(self, fd):
        yield from ()
        return self._fd_name


class _Sys:
    def __init__(self):
        self.retval = None
        self.skip_syscall = False


def test_init_module_blocks_unlisted_module_by_default(tmp_path):
    osi = _OSI(args=["insmod", "/lib/modules/foo.ko"])
    lp = load_pyplugin(str(KMODS), outdir=tmp_path, doubles={"osi": osi})
    sc = _Sys()
    lp.dispatch_syscall("init_module", None, None, sc, 0, 0, 0, on_return=False)
    assert sc.skip_syscall is True and sc.retval == 0
    assert (tmp_path / "modules.log").read_text().splitlines() == ["/lib/modules/foo.ko"]


def test_init_module_allows_allowlisted_module(tmp_path):
    osi = _OSI(args=["insmod", "/lib/wireguard.ko"])
    lp = load_pyplugin(str(KMODS), outdir=tmp_path,
                       args={"allowlist": ["wireguard"]}, doubles={"osi": osi})
    sc = _Sys()
    lp.dispatch_syscall("init_module", None, None, sc, 0, 0, 0, on_return=False)
    assert sc.skip_syscall is False  # allowed to load
    assert (tmp_path / "modules.log").read_text().splitlines() == ["/lib/wireguard.ko"]


def test_init_module_passes_through_igloo_ko(tmp_path):
    osi = _OSI(args=["/igloo/utils/busybox", "insmod", "/igloo/boot/igloo.ko"])
    lp = load_pyplugin(str(KMODS), outdir=tmp_path, doubles={"osi": osi})
    sc = _Sys()
    lp.dispatch_syscall("init_module", None, None, sc, 0, 0, 0, on_return=False)
    assert sc.skip_syscall is False               # our own module loads
    assert not (tmp_path / "modules.log").exists()  # and isn't tracked


def test_finit_module_blocks_denied_module(tmp_path):
    osi = _OSI(fd_name="/lib/evil.ko")
    lp = load_pyplugin(str(KMODS), outdir=tmp_path,
                       args={"denylist": ["evil"]}, doubles={"osi": osi})
    sc = _Sys()
    lp.dispatch_syscall("finit_module", None, None, sc, 5, 0, 0, on_return=False)
    assert sc.skip_syscall is True and sc.retval == 0
    assert (tmp_path / "modules.log").read_text().splitlines() == ["/lib/evil.ko"]


# --- outcome record and configurable result for blocked loads ----------------


def _kmods_rows(tmp_path):
    import csv
    with open(tmp_path / "kmods.csv", newline="") as f:
        rows = list(csv.reader(f))
    assert rows[0] == ["path", "action", "retval", "count"]
    return rows[1:]


def _finit(lp, osi, name):
    osi._fd_name = name
    sc = _Sys()
    lp.dispatch_syscall("finit_module", None, None, sc, 5, 0, 0, on_return=False)
    return sc


def test_kmods_csv_records_what_happened_to_each_load(tmp_path):
    osi = _OSI()
    lp = load_pyplugin(str(KMODS), outdir=tmp_path,
                       args={"allowlist": ["wireguard"], "denylist": ["evil"]},
                       doubles={"osi": osi})
    for name in ("/lib/wireguard.ko", "/lib/evil.ko", "/lib/foo.ko", "/lib/foo.ko"):
        _finit(lp, osi, name)
    assert _kmods_rows(tmp_path) == [
        ["/lib/wireguard.ko", "allowed", "", "1"],
        ["/lib/evil.ko", "denied", "0", "1"],
        ["/lib/foo.ko", "faked", "0", "1"],
        ["/lib/foo.ko", "faked", "0", "2"],
    ]
    # modules.log keeps its one-path-per-line format.
    assert (tmp_path / "modules.log").read_text().splitlines() == [
        "/lib/wireguard.ko", "/lib/evil.ko", "/lib/foo.ko", "/lib/foo.ko"]


def test_kmods_csv_quotes_guest_paths(tmp_path):
    # The path comes from the guest: a comma or newline must not split a row.
    osi = _OSI()
    lp = load_pyplugin(str(KMODS), outdir=tmp_path, doubles={"osi": osi})
    _finit(lp, osi, "/tmp/a,b.ko")
    _finit(lp, osi, "/tmp/x\ny.ko")
    assert _kmods_rows(tmp_path) == [
        ["/tmp/a,b.ko", "faked", "0", "1"],
        ["/tmp/x\ny.ko", "faked", "0", "1"],
    ]


def test_blocked_and_denied_results_are_configurable(tmp_path):
    osi = _OSI()
    lp = load_pyplugin(str(KMODS), outdir=tmp_path,
                       args={"denylist": ["evil"], "blocked_result": "ENODEV",
                             "denied_result": "EPERM"},
                       doubles={"osi": osi})
    sc = _finit(lp, osi, "/lib/foo.ko")
    assert sc.skip_syscall is True and sc.retval == -19   # -ENODEV
    sc = _finit(lp, osi, "/lib/evil.ko")
    assert sc.skip_syscall is True and sc.retval == -1    # -EPERM
    assert [r[1:3] for r in _kmods_rows(tmp_path)] == [["faked", "-19"], ["denied", "-1"]]


def test_init_module_uses_blocked_result(tmp_path):
    osi = _OSI(args=["insmod", "/lib/modules/foo.ko"])
    lp = load_pyplugin(str(KMODS), outdir=tmp_path,
                       args={"blocked_result": "ENOENT"}, doubles={"osi": osi})
    sc = _Sys()
    lp.dispatch_syscall("init_module", None, None, sc, 0, 0, 0, on_return=False)
    assert sc.skip_syscall is True and sc.retval == -2   # -ENOENT
    assert _kmods_rows(tmp_path) == [["/lib/modules/foo.ko", "faked", "-2", "1"]]


def test_repeated_blocked_load_warns(tmp_path):
    osi = _OSI()
    lp = load_pyplugin(str(KMODS), outdir=tmp_path, doubles={"osi": osi})
    # Capture on the plugin's own logger: penguin loggers need not propagate.
    records = []
    handler = logging.Handler(logging.WARNING)
    handler.emit = records.append
    lp.plugin.logger.addHandler(handler)
    try:
        for _ in range(9):
            _finit(lp, osi, "/lib/usb-host.ko")
        assert not records
        _finit(lp, osi, "/lib/usb-host.ko")
    finally:
        lp.plugin.logger.removeHandler(handler)
    assert len(records) == 1 and "faked 10 times" in records[0].getMessage()


# --- modprobe: the arguments don't say which module this is -------------------


def _module(name, bits=32, order="<", modinfo=True):
    """A minimal module file with its name in .modinfo or in struct module."""
    cls, word, header = (2, "Q", 64) if bits == 64 else (1, "I", 52)
    names = b"\0.shstrtab\0.modinfo\0.gnu.linkonce.this_module\0"
    info = b"license=GPL\0" + (b"name=" + name.encode() + b"\0" if modinfo else b"")
    this = b"\0" * (24 if bits == 64 else 12) + name.encode().ljust(56, b"\0")
    body, sections = b"", [(0, 0, 0)]
    for label, data in ((b".shstrtab", names), (b".modinfo", info),
                        (b".gnu.linkonce.this_module", this)):
        sections.append((names.index(label), header + len(body), len(data)))
        body += data
    table = b""
    for label, offset, length in sections:
        if bits == 64:
            table += struct.pack(order + "IIQQQQIIQQ", label, 1, 0, 0, offset, length, 0, 0, 1, 0)
        else:
            table += struct.pack(order + "10I", label, 1, 0, 0, offset, length, 0, 0, 1, 0)
    ident = bytes([0x7f, *b"ELF", cls, 2 if order == ">" else 1, 1]).ljust(16, b"\0")
    head = ident + struct.pack(order + f"HHI{word}{word}{word}IHHHHHH", 1, 0, 1, 0, 0, header + len(body),
                               0, header, 0, 0, len(table) // 4, 4, 1)
    return head + body + table


class _Mem:
    def __init__(self, image=b""):
        self.image = image

    def read_bytes(self, addr, size, required=False):
        yield from ()
        data = self.image[addr - 0x1000:addr - 0x1000 + size]
        return data if len(data) == size else None


def _modprobe(tmp_path, args, image=b"", **conf):
    lp = load_pyplugin(str(KMODS), outdir=tmp_path, args={"denylist": ["evil_mod"], **conf},
                       doubles={"osi": _OSI(args=args), "mem": _Mem(image)})
    sc = _Sys()
    lp.dispatch_syscall("init_module", None, None, sc, 0x1000, len(image), 0, on_return=False)
    return sc


@pytest.mark.parametrize("args", [
    ["modprobe", "evil_mod"], ["/sbin/modprobe", "-q", "--", "evil-mod"],
    ["busybox", "modprobe", "-d", "/other", "evil_mod", "param=1"]])
def test_modprobe_of_a_denied_module_is_blocked(tmp_path, args):
    sc = _modprobe(tmp_path, args, denied_result="EPERM")
    assert sc.skip_syscall is True and sc.retval == -1
    assert [r[1:] for r in _kmods_rows(tmp_path)] == [["denied", "-1", "1"]]


@pytest.mark.parametrize("bits,order", [(32, "<"), (32, ">"), (64, "<"), (64, ">")])
@pytest.mark.parametrize("modinfo", [True, False])
def test_modprobe_dependency_is_known_by_its_own_name(tmp_path, bits, order, modinfo):
    sc = _modprobe(tmp_path, ["modprobe", "harmless"], _module("evil_mod", bits, order, modinfo))
    assert sc.skip_syscall is True
    assert _kmods_rows(tmp_path) == [["evil_mod", "denied", "0", "1"]]


def test_modprobe_loads_what_a_denied_module_depends_on(tmp_path):
    sc = _modprobe(tmp_path, ["modprobe", "evil_mod"], _module("harmless"))
    assert sc.skip_syscall is False
    assert _kmods_rows(tmp_path) == [["harmless", "allowed", "", "1"]]


@pytest.mark.parametrize("args,name", [
    (["modprobe", "other"], "other"), (["modprobe"], ""), (["modprobe", "-C"], "")])
def test_modprobe_of_an_unlisted_module_still_loads(tmp_path, args, name):
    sc = _modprobe(tmp_path, args)
    assert sc.skip_syscall is False
    assert _kmods_rows(tmp_path) == [[name, "allowed", "", "1"]]


def test_a_damaged_image_falls_back_to_the_argument(tmp_path):
    good = _module("other")
    for i, image in enumerate((b"\x7fELF", good[:-30], good[:32] + b"\xff" * 20 + good[52:],
                               b"\x7fELF" + b"\xff" * 200)):
        out = tmp_path / str(i)
        out.mkdir()
        assert _modprobe(out, ["modprobe", "evil_mod"], image).skip_syscall is True


# --- init_module from memory: no path in the arguments or open files ----------


def _direct(tmp_path, image, **conf):
    lp = load_pyplugin(str(KMODS), outdir=tmp_path,
                       args={"allowlist": ["good-mod"], "denylist": ["evil_mod"],
                             "blocked_result": "ENODEV", "denied_result": "EPERM", **conf},
                       doubles={"osi": _OSI(args=["/bin/loader"]), "mem": _Mem(image)})
    records, handler = [], logging.Handler()
    handler.emit = records.append
    lp.plugin.logger.addHandler(handler)
    sc = _Sys()
    try:
        lp.dispatch_syscall("init_module", None, None, sc, 0x1000, len(image), 0, on_return=False)
    finally:
        lp.plugin.logger.removeHandler(handler)
    return sc, [r.getMessage() for r in records if r.levelno >= logging.WARNING]


@pytest.mark.parametrize("modinfo", [True, False])
@pytest.mark.parametrize("name,skipped,retval,row", [
    ("good_mod", False, None, ["allowed", ""]),
    ("evil_mod", True, -1, ["denied", "-1"]),
    ("other", True, -19, ["faked", "-19"])])
def test_direct_load_goes_by_the_name_in_the_image(tmp_path, name, skipped, retval, row, modinfo):
    sc, warnings = _direct(tmp_path, _module(name, modinfo=modinfo))
    assert (sc.skip_syscall, sc.retval) == (skipped, retval) and not warnings
    assert _kmods_rows(tmp_path) == [[name, *row, "1"]]
    assert (tmp_path / "modules.log").read_text() == name + "\n"


@pytest.mark.parametrize("image,reason", [
    (b"#!/bin/sh\n".ljust(80), "not an ELF file"), (b"\x7fELF", "damaged ELF file"),
    (b"\x7fELF" + b"\xff" * 200, "damaged ELF file"), (_module("a b"), "it has no valid name")])
def test_direct_load_without_a_readable_name_is_blocked(tmp_path, image, reason):
    sc, warnings = _direct(tmp_path, image)
    assert sc.skip_syscall is True and sc.retval == -19
    assert len(warnings) == 1 and warnings[0].endswith(reason)
    assert _kmods_rows(tmp_path) == [["", "faked", "-19", "1"]]


def test_finit_module_without_a_file_name_uses_the_arguments(tmp_path):
    osi = _OSI(args=["insmod", "/lib/evil.ko"])
    lp = load_pyplugin(str(KMODS), outdir=tmp_path, args={"denylist": ["evil"]}, doubles={"osi": osi})
    assert _finit(lp, osi, None).skip_syscall is True
    osi._args = ["modprobe", "other"]
    assert _finit(lp, osi, None).skip_syscall is False
    assert _kmods_rows(tmp_path) == [["/lib/evil.ko", "denied", "0", "1"], ["other", "allowed", "", "1"]]


def test_dash_and_underscore_are_the_same(tmp_path):
    lp = load_pyplugin(str(KMODS), outdir=tmp_path,
                       args={"allowlist": ["nf-nat"], "denylist": ["my_mod"]})
    assert lp.plugin.is_denied("/lib/my-mod.ko") and lp.plugin.is_allowed("/lib/nf_nat.ko")
