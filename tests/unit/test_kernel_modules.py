"""kernel_modules.yaml: which modules the firmware tried to load, and the result."""
import io
import stat
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from penguin.kernel_modules import ModuleAttempts, provides, requested_modules
from penguin.testing import load_pyplugin
from penguin.testing.harness import drive

KMODS = Path(__file__).resolve().parents[2] / "pyplugins" / "interventions" / "kmods.py"


@pytest.mark.parametrize("command, modules", [
    ("insmod /lib/a.ko debug=1", ["/lib/a.ko"]),
    ("/sbin/insmod -f a.ko", ["a.ko"]),
    ("busybox insmod a.ko", ["a.ko"]),
    ("modprobe a debug=1", ["a"]),
    ("modprobe -q -C /etc/m.conf a", ["a"]),
    ("modprobe -a a b", ["a", "b"]),
    ("modprobe -r a", []),
    ("modprobe -qr a", []),
    ("modprobe --show-depends a", []),
    ("insmod", []),
    ("rmmod a", []),
    ("busybox", []),
    ("", []),
])
def test_requested_modules(command, modules):
    assert requested_modules(command.split()) == modules


def module(calls, bits=32, order="<", defined=()):
    """A relocatable ELF file with a symbol table and nothing else."""
    names, symbols = b"\0", []
    for name, shndx in [("", 0), *((c, 0) for c in calls), *((d, 1) for d in defined)]:
        offset = len(names) if name else 0
        if name:
            names += name.encode() + b"\0"
        symbols.append(struct.pack(order + "IBBHQQ", offset, 0x10, 0, shndx, 0, 0) if bits == 64
                       else struct.pack(order + "IIIBBH", offset, 0, 0, 0x10, 0, shndx))
    shstr = b"\0.symtab\0.strtab\0.shstrtab\0"
    table = b"".join(symbols)
    head = 64 if bits == 64 else 52
    parts, at = [], head
    for data in (table, names, shstr):
        parts.append((at, len(data)))
        at += len(data)
    long = "Q" if bits == 64 else "I"

    def section(name, kind, place, link=0, entry=0):
        return struct.pack(order + "II" + long * 4 + "II" + long * 2,
                           name, kind, 0, 0, *place, link, 1, 1, entry)

    sections = (section(0, 0, (0, 0)) + section(1, 2, parts[0], 2, 24 if bits == 64 else 16)
                + section(9, 3, parts[1]) + section(17, 3, parts[2]))
    ident = b"\x7fELF" + bytes([bits // 32, 1 if order == "<" else 2, 1]) + bytes(9)
    header = ident + struct.pack(order + "HHI" + long * 3 + "I6H", 1, 8, 1, 0, 0, at, 0,
                                 head, 0, 0, 64 if bits == 64 else 40, 4, 3)
    return header + table + names + shstr + sections


@pytest.mark.parametrize("bits", [32, 64])
@pytest.mark.parametrize("order", "<>")
def test_provides(bits, order):
    def of(*calls, **kw):
        return provides(io.BytesIO(module(calls, bits, order, **kw)))
    assert of("printk") == []
    assert of("misc_register", "proc_create_data") == ["device", "proc"]
    assert of("register_netdev", "__netlink_kernel_create") == ["netdev", "netlink"]
    # Only calls count, not a module's own functions or the reverse call
    assert of("unregister_netdev", defined=["misc_register"]) == []


def test_damaged_modules_are_not_described():
    good = module(["misc_register"])
    assert provides(io.BytesIO(b"")) is None
    assert provides(io.BytesIO(b"#!/bin/sh\n")) is None
    for cut in range(0, len(good), 7):
        provides(io.BytesIO(good[:cut]))
    for at in range(len(good)):
        provides(io.BytesIO(good[:at] + b"\xff" + good[at + 1:]))


def test_only_the_last_of_repeated_starts_counts():
    attempts = ModuleAttempts()
    argv = ["insmod", "/a.ko"]
    attempts.command(5, argv, ["/a.ko"], False)   # /bin/insmod: not there
    attempts.command(5, argv, ["/a.ko"], True)    # /sbin/insmod: the stand-in
    attempts.command(6, argv, ["/a.ko"], True)    # a second try by the firmware
    entry, = attempts.summary(lambda name, path: path, lambda path: [])
    assert entry["result"] == {"faked": 2}


class _FS:
    files = {"/lib/modules/4.4/net/my-net.ko": module(["register_netdev"]),
             "/opt/dev.ko": module(["misc_register"]),
             "/lib/modules/4.4/idle.ko": module([])}

    def _resolve_path(self, path):
        return path, None

    def exists(self, path):
        return path in self.files

    def open(self, path):
        return io.BytesIO(self.files[path])

    def list_mode(self, folder):
        out = {}
        for path in self.files:
            if path.startswith(folder + "/"):
                name, _, rest = path[len(folder) + 1:].partition("/")
                out[name] = stat.S_IFDIR if rest else stat.S_IFREG
        return out


class _OSI:
    def get_cwd(self):
        yield from ()
        return "/opt"

    def get_fd_name(self, fd):
        yield from ()
        return "/lib/modules/4.4/net/my-net.ko"


def test_plugin_writes_every_kind_of_result(tmp_path):
    shim = {"type": "shim", "target": "/igloo/utils/exit0.sh"}
    lp = load_pyplugin(str(KMODS), outdir=tmp_path, doubles={"osi": _OSI(), "static_fs": _FS()},
                       args={"conf": {"static_files": {"/sbin/insmod": shim}}})

    def start(pid, program, *argv):
        for step in lp.dispatch("exec_event", {
                "procname": program, "argv": list(argv), "proc": SimpleNamespace(pid=pid)}):
            drive(step)

    start(1, "/sbin/insmod", "insmod", "dev.ko")            # relative, stand-in
    start(2, "/sbin/insmod", "insmod", "/nowhere.ko")
    start(3, "/sbin/modprobe", "modprobe", "my_net")        # reaches the system call
    syscall = SimpleNamespace(retval=None, skip_syscall=False)
    lp.dispatch_syscall("finit_module", None, None, syscall, 3, 0, 0, on_return=False)
    start(4, "/sbin/modprobe", "modprobe", "absent")
    start(5, "/sbin/modprobe", "modprobe", "idle")
    start(6, "/bin/ls", "ls", "/")
    lp.finalize()

    assert yaml.safe_load((tmp_path / "kernel_modules.yaml").read_text()) == [
        {"module": "dev", "path": "/opt/dev.ko", "result": {"faked": 1}, "provides": ["device"]},
        {"module": "nowhere", "path": None, "result": {"faked": 1}, "provides": None},
        {"module": "my_net", "path": "/lib/modules/4.4/net/my-net.ko", "result": {"faked": 1},
         "provides": ["netdev"]},
        {"module": "absent", "path": None, "result": {"missing": 1}, "provides": None},
        {"module": "idle", "path": "/lib/modules/4.4/idle.ko", "result": {"not loaded": 1},
         "provides": []},
    ]


def test_nothing_tried_gives_an_empty_list(tmp_path):
    lp = load_pyplugin(str(KMODS), outdir=tmp_path, doubles={"static_fs": _FS()})
    lp.finalize()
    assert yaml.safe_load((tmp_path / "kernel_modules.yaml").read_text()) == []
