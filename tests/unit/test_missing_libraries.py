"""Programs that can't start because a library or their loader is missing."""

import logging
import os
import pickle
import struct
import types
from pathlib import Path

import pytest
import yaml

from penguin.init_plugin import InitContext
from penguin.missing_libraries import LoaderWatch, check_filesystem, compare, describe, parse_loader_messages, summary_line
from penguin.plugin_manager import _import_plugin_classes
from penguin.run_summary import build_run_summary
from penguin.testing import load_pyplugin

PYPLUGINS = Path(__file__).resolve().parents[2] / "pyplugins"
ARM, MIPS = 40, 8
NEEDED, STRTAB, SONAME, RPATH, RUNPATH = 1, 5, 14, 15, 29
UCLIBC = b"\0%s: can't load library '%s'\n\0/lib:/usr/lib:/usr/X11R6/lib\0"
GLIBC = b"\0error while loading shared libraries\0/lib/tri-plet/\0/usr/lib/\0"
MUSL = b"\0Error loading shared library %s: %m (needed by %s)\0/lib:/usr/local/lib:/usr/lib\0"


def elf(needed=(), interp=None, soname=None, rpath=None, runpath=None, machine=ARM, bits=32, end="<", kind=3):
    """A small ELF file with program headers only."""
    word = "Q" if bits == 64 else "I"
    names, tags = b"\0", []
    for tag, name in [(NEEDED, n) for n in needed] + [(SONAME, soname), (RPATH, rpath), (RUNPATH, runpath)]:
        if name is not None:
            tags.append((tag, len(names)))
            names += name.encode() + b"\0"
    header, entry = (64, 56) if bits == 64 else (52, 32)
    start = header + 3 * entry
    interp_at = start + len(names)
    text = names + (interp or "").encode() + b"\0"
    text += bytes(-(start + len(text)) % 8)
    dynamic_at = start + len(text)
    dynamic = b"".join(struct.pack(f"{end}2{word}", *t) for t in tags + [(STRTAB, start), (0, 0)])
    size = dynamic_at + len(dynamic)
    segments = [(1, 0, size), (2, dynamic_at, len(dynamic))]
    segments.append((3, interp_at, len(interp) + 1) if interp else (0, 0, 0))
    out = b"\x7fELF" + bytes([bits // 32, 1 if end == "<" else 2, 1]) + bytes(9)
    out += struct.pack(f"{end}HHI3{word}IHHHHHH", kind, machine, 1, 0, header, 0, 0, header, entry, 3, 0, 0, 0)
    for type_, at, length in segments:
        out += struct.pack(f"{end}IIQQQQQQ", type_, 4, at, at, at, length, length, 8) if bits == 64 else \
            struct.pack(f"{end}8I", type_, at, at, at, length, length, 4, 4)
    return out + text + dynamic


class Firmware:
    def __init__(self, root, loader=UCLIBC, interp="/lib/ld.so.0"):
        self.root, self.interp = root, interp
        if loader:
            self.add(interp, elf() + loader)

    def add(self, path, data=b""):
        file = self.root / path.lstrip("/")
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
        return self

    def link(self, path, target):
        file = self.root / path.lstrip("/")
        file.parent.mkdir(parents=True, exist_ok=True)
        file.symlink_to(target)
        return self

    def program(self, path, *needed, **kw):
        return self.add(path, elf(needed, self.interp, **kw))

    def check(self):
        """({(missing, program)}, {(missing, program): why})"""
        self.result = check_filesystem(str(self.root))
        flat = [{(e["missing"], p): e["why"] for e in self.result[k] for p in e["programs"]} for k in ("cant_start", "maybe")]
        return set(flat[0]), flat[1]


@pytest.fixture
def fw(tmp_path):
    return Firmware(tmp_path / "fs")


@pytest.mark.parametrize("bits,end", [(32, "<"), (32, ">"), (64, "<"), (64, ">")])
def test_a_library_that_is_nowhere(fw, bits, end):
    form = {"bits": bits, "end": end}
    fw.program("/bin/web", "liba.so.1", **form).program("/bin/good", "libb.so", **form)
    fw.add("/usr/lib/liba.so.1", elf(["libgone.so.2"], **form)).add("/lib/libb.so", elf(**form))
    assert fw.check() == ({("libgone.so.2", "/bin/web")}, {})
    entry, = fw.result["cant_start"]
    assert entry["programs"] == {"/bin/web": "/usr/lib/liba.so.1"} and not entry["loader"]
    assert describe(entry) == "/bin/web can't start: libgone.so.2 is missing (the firmware has no such file)"
    assert summary_line(fw.result) == "1 of 2 programs can't start, because the firmware lacks libgone.so.2"


def test_nothing_missing(fw):
    fw.program("/bin/web", "liba.so").add("/lib/liba.so", elf())
    assert fw.check() == (set(), {})
    assert summary_line(fw.result) is None


def test_the_loader_is_missing(tmp_path):
    fw = Firmware(tmp_path, loader=None)
    fw.program("/bin/web", "libc.so.0").add("/bin/static", elf())
    assert fw.check() == ({("/lib/ld.so.0", "/bin/web")}, {})
    assert fw.result["cant_start"][0]["loader"] and "its loader /lib/ld.so.0 is missing" in describe(fw.result["cant_start"][0])


def test_unknown_loader_gives_no_statement_about_libraries(tmp_path):
    assert Firmware(tmp_path, loader=b"some other loader").program("/bin/web", "libgone.so").check() == (set(), {})


def test_libraries_and_scripts_are_not_programs(fw):
    fw.add("/lib/libc.so.6", elf(["libgone.so"], fw.interp, soname="libc.so.6")).add("/bin/x.sh", b"#!/bin/sh\n")
    assert fw.check() == (set(), {}) and fw.result["programs"] == 0


def test_links_stay_in_the_firmware(fw):
    fw.program("/bin/web", "liba.so", "libb.so", "libc.so")
    fw.add("/usr/lib/real/liba.so.1", elf()).link("/lib/liba.so", "/usr/lib/real/liba.so.1")
    fw.link("/lib/libb.so", "libb.so.gone").link("/lib/libc.so", "/tmp/libc.so")
    missing, maybe = fw.check()
    assert missing == {("libb.so", "/bin/web")}
    assert "link to /tmp/libc.so" in maybe["libc.so", "/bin/web"]


@pytest.mark.parametrize("wrong", [{"machine": MIPS}, {"end": ">"}, {"bits": 64}])
def test_a_library_for_another_cpu(fw, wrong):
    fw.program("/bin/web", "liba.so", "libb.so").add("/lib/liba.so", elf(**wrong))
    fw.add("/lib/libb.so", elf(**wrong)).add("/usr/lib/libb.so", elf())
    assert fw.check() == ({("liba.so", "/bin/web")}, {})
    assert fw.result["cant_start"][0]["why"] == "/lib/liba.so is for another CPU"


def test_damaged_files_are_only_maybe(fw):
    fw.program("/bin/web", "liba.so", "libb.so").add("/lib/liba.so").add("/lib/libb.so", b"GROUP ( libb.so.1 )")
    missing, maybe = fw.check()
    assert not missing and set(maybe) == {("liba.so", "/bin/web"), ("libb.so", "/bin/web")}


def test_library_in_a_folder_that_is_not_searched(fw):
    fw.program("/bin/web", "liba.so", "libb.so")
    fw.add("/opt/a/liba.so", elf()).add("/opt/b/libb.so", elf()).add("/etc/rc", b"#!/bin/sh\nexport LD_LIBRARY_PATH=/opt/a:$X\n")
    missing, maybe = fw.check()
    assert not missing
    assert maybe["liba.so", "/bin/web"].endswith("LD_LIBRARY_PATH from /etc/rc")
    assert maybe["libb.so", "/bin/web"].endswith("only if LD_LIBRARY_PATH names it")


def test_folders_filled_at_run_time(fw):
    fw.program("/bin/web", "libgone.so", rpath="/app/lib")
    assert fw.check()[0]
    fw.add("/etc/fstab", b"# x\n/dev/mtdblock5 /app squashfs ro 0 0\n")
    assert "/etc/fstab mounts /app" in fw.check()[1]["libgone.so", "/bin/web"]
    fw.add("/etc/fstab").add("/etc/init.d/rcS", b"#!/bin/sh\n#mount /dev/x /app\nmount -t jffs2 /dev/mtdblock6 /app && echo ok\n")
    assert "/etc/init.d/rcS mounts /app" in fw.check()[1]["libgone.so", "/bin/web"]
    fw.add("/etc/init.d/rcS").add("/bin/tool", b"\x7fELF\0LD_LIBRARY_PATH=/path/to/plugins\0")
    assert fw.check()[0]                                            # a help text
    (fw.root / "mnt2").mkdir()
    fw.add("/bin/tool", b"\x7fELF\0LD_LIBRARY_PATH=/mnt2/lib\0")
    assert "/bin/tool adds /mnt2/lib" in fw.check()[1]["libgone.so", "/bin/web"]


def test_glibc_search(tmp_path):
    fw = Firmware(tmp_path, GLIBC)
    for name, folder in {"libdef.so": "/lib/tri-plet", "libplain.so": "/lib", "libmine.so": "/opt/web/lib", "libcache.so": "/opt/c"}.items():
        fw.add(f"{folder}/{name}", elf())
    fw.program("/opt/web/bin/web", "libdef.so", "libmine.so", "libplain.so", "libcache.so", rpath="$ORIGIN/../lib")
    missing, maybe = fw.check()
    assert not missing and set(m for m, _ in maybe) == {"libplain.so", "libcache.so"}     # /lib is not one of its folders
    fw.add("/etc/ld.so.conf", b"include /etc/ld.so.conf.d/*.conf\n").add("/etc/ld.so.conf.d/c.conf", b"/opt/c\n")
    assert "after ldconfig has run" in fw.check()[1]["libcache.so", "/opt/web/bin/web"]
    fw.add("/etc/ld.so.cache", b"glibc-ld.so.cache1.1\0libcache.so\0/opt/c/libcache.so\0")
    assert ("libcache.so", "/opt/web/bin/web") not in fw.check()[1]


def test_whose_rpath_counts(tmp_path):
    def result(loader, **kw):
        fw = Firmware(tmp_path / f"{loader[1:4]}{kw}", loader)
        fw.program("/bin/web", "liba.so", **kw).add("/opt/liba.so", elf(["libb.so"])).add("/opt/libb.so", elf())
        return {m for m, _ in fw.check()[1]}
    # RUNPATH is for the program's own libraries only in glibc; musl also uses it for theirs
    assert result(GLIBC, rpath="/opt") == set()
    assert result(GLIBC, runpath="/opt") == {"libb.so"}
    assert result(MUSL, runpath="/opt") == set()


def test_musl_path_file_and_built_in_names(tmp_path):
    fw = Firmware(tmp_path, MUSL, "/lib/ld-musl-arm.so.1")
    fw.program("/bin/web", "libc.so", "libpthread.so.0", "libx.so").add("/opt/lib/libx.so", elf())
    assert set(fw.check()[1]) == {("libx.so", "/bin/web")}
    fw.add("/etc/ld-musl-arm.path", b"/lib\n/opt/lib\n")
    assert fw.check() == (set(), {})


def test_a_loaded_library_serves_its_soname(fw):
    fw.program("/bin/web", "liba.so", "libother.so.1").add("/lib/liba.so", elf(soname="libother.so.1"))
    assert fw.check() == (set(), {})


def test_damaged_programs_do_not_stop_the_check(fw):
    good = elf(["libgone.so"], fw.interp)
    for size in range(4, len(good), 7):
        fw.add(f"/bin/cut{size}", good[:size])
    fw.add("/bin/web", good)
    assert ("libgone.so", "/bin/web") in fw.check()[0]


# ---- what the loaders print ----

GLIBC_LINE = "/usr/sbin/smbd: error while loading shared libraries: libx.so.1: cannot open shared object file: No such file or directory\n"
MUSL_LINE = "Error loading shared library libx.so.1: No such file or directory (needed by /usr/bin/web)\n"


@pytest.mark.parametrize("text,library,by", [
    (GLIBC_LINE, "libx.so.1", None), (MUSL_LINE, "libx.so.1", "/usr/bin/web"),
    ("web: can't load library 'libx.so.1'\n", "libx.so.1", None)])
def test_messages(text, library, by):
    message, = parse_loader_messages("Starting web: " + text)
    assert (message.library, message.needed_by) == (library, by)


@pytest.mark.parametrize("text", [
    "ERROR: ld.so: object 'x.so' from LD_PRELOAD cannot be preloaded (cannot open shared object file): ignored.\n",
    "web: can't resolve symbol 'foo' in lib 'libx.so'\n", "modprobe: can't load module snd (snd.ko): invalid module format\n",
    "Error relocating /bin/web: foo: symbol not found\n",
    "web: error while loading shared libraries: libx.so: wrong ELF class: ELFCLASS64\n", "sh: web: not found\n"])
def test_other_messages(text):
    assert parse_loader_messages(text) == []


def test_a_message_counts_only_with_the_loaders_exit_status():
    watch = LoaderWatch()
    watch.wrote(5, GLIBC_LINE)
    assert watch.exits(6, 127) == []
    assert watch.exits(5, 1) == [] and watch.exits(5, 127) == []
    watch.wrote(5, GLIBC_LINE)
    assert [m.library for m in watch.exits(5, 127)] == ["libx.so.1"]


def test_uclibc_writes_its_message_in_pieces():
    watch = LoaderWatch()
    for text in (": can't load library '", "libx.so.1"):
        watch.wrote(7, text)
        watch.wrote(8, "libother.so.1")
    assert [m.library for m in watch.exits(7, 16)] == ["libx.so.1"] and watch.exits(8, 16) == []


@pytest.mark.parametrize("size", [30, 45, 80, 200])
def test_musl_writes_in_pieces_and_names_every_missing_library(size):
    """musl's vdprintf() has a buffer of 80 bytes, and a new message starts a new write."""
    watch = LoaderWatch()
    for line in (MUSL_LINE, MUSL_LINE.replace("libx", "liby"), "Error relocating /bin/web: foo: symbol not found\n"):
        for at in range(0, len(line), size):
            watch.wrote(1, line[at:at + size])
    assert [(m.library, m.needed_by) for m in watch.exits(1, 127)] == [("libx.so.1", "/usr/bin/web"), ("liby.so.1", "/usr/bin/web")]


# ---- the plugins ----

def test_messages_without_an_exit_do_not_pile_up():
    watch = LoaderWatch()
    for n in range(1000):
        watch.wrote(n, GLIBC_LINE + "x: can't load library '")
        watch.wrote("one", f"x: can't load library 'lib{n}.so'\n")
        watch.wrote("long", "Error loading shared library " if n == 0 else "libx.so" * 100)
    assert len(pickle.dumps(watch)) < 200_000
    assert watch.exits(999, 127) and not watch.exits(0, 127)


def test_init_plugin(tmp_path, caplog):
    fw = Firmware(tmp_path / "fs").program("/bin/web", "libgone.so")
    plugin = dict(_import_plugin_classes(str(PYPLUGINS / "init/missing_libraries.py")))["MissingLibraries"]()
    plugin.logger = logging.getLogger("missing")
    plugin.ctx = InitContext(fs_archive=tmp_path / "none", extracted_fs=fw.root, proj_dir=tmp_path,
                             static_dir=tmp_path / "s", patch_dir=tmp_path / "p")
    assert plugin.static_result()["cant_start"][0]["programs"] == {"/bin/web": None}
    assert "1 of 1 programs can't start, because the firmware lacks libgone.so" in caplog.text


class Guest:
    """Memory and the current process, as the plugin asks for them."""

    def __init__(self):
        self.memory, self.proc = {}, None

    def read_bytes(self, addr, size):
        yield from ()
        return self.memory[addr][:size]

    def read_str(self, addr):
        yield from ()
        return self.memory[addr].decode()

    def get_proc(self, pid=None):
        yield from ()
        return self.proc

    def get_proc_exe(self, pid=None):
        yield from ()
        return self.proc.exe


def process(pid, exe, start=1, pgd=0xc1000000):
    """What the driver says about a process. A new process has another start
    time, and execve() gives a process other memory."""
    return types.SimpleNamespace(pid=pid, exe=exe, create_time=start, pgd=pgd, start_stack=0xbefff000,
                                 arg_start=0xbefff100, end_code=0x8000)


def run_plugin(tmp_path, isf, static=None):
    (tmp_path / "static").mkdir(exist_ok=True)
    if static is not None:
        (tmp_path / "static/MissingLibraries.yaml").write_text(yaml.safe_dump(static))
    guest = Guest()
    lp = load_pyplugin(str(PYPLUGINS / "analysis/loader_failures.py"), outdir=str(tmp_path), real_isf=isf,
                       args={"proj_dir": str(tmp_path)}, doubles={"mem": guest, "OSI": guest})
    lp.panda.bits, lp.panda.endianness = 32, "little"
    return lp, guest


@pytest.fixture
def plugin_log(caplog, monkeypatch):
    """What the run plugin logs. Its logger doesn't propagate, so caplog must
    listen on that logger itself."""
    monkeypatch.setattr(logging.getLogger("plugins.loader_failures"), "handlers", [caplog.handler])
    return caplog


def call(handler, *args, **event):
    for _ in handler(None, None, types.SimpleNamespace(**event), *args):
        pass


def report(tmp_path):
    return yaml.safe_load((tmp_path / "cannot_start.yaml").read_text())["cannot_start"]


def test_run_plugin_uclibc(tmp_path, igloo_ko_isf):
    static = {"programs": 1, "maybe": [], "cant_start": [
        {"missing": "libx.so.1", "loader": False, "why": "the firmware has no such file", "programs": {"/sbin/web": None}}]}
    lp, guest = run_plugin(tmp_path, igloo_ko_isf, static)
    assert report(tmp_path) == []
    guest.memory = {1: b": can't load library '", 2: b"libx.so.1\0junk"}
    for pid in (10, 11):
        guest.proc = process(pid, "/sbin/web")
        call(lp.plugin.on_write, 2, 1, 22)
        call(lp.plugin.on_write, 2, 2, 9)
        call(lp.plugin.on_exit, 16)
    assert report(tmp_path) == [{
        "program": "/sbin/web", "missing": "libx.so.1", "loader": False, "needed_by": None, "preload": False,
        "exit_status": 16, "count": 2, "firmware": "agrees: the firmware has no such file"}]
    assert build_run_summary(str(tmp_path), {})["cannot_start"] == report(tmp_path)


@pytest.mark.parametrize("bits,end,word", [(32, "<", "I"), (32, ">", "I"), (64, "<", "Q"), (64, "<", "I"), (64, ">", "I")])
def test_run_plugin_writev(tmp_path, igloo_ko_isf, bits, end, word):
    lp, guest = run_plugin(tmp_path, igloo_ko_isf, {"programs": 1, "cant_start": [], "maybe": []})
    guest.proc = process(3, "/usr/sbin/smbd")
    lp.panda.bits, lp.panda.endianness = bits, "little" if end == "<" else "big"
    text = GLIBC_LINE.encode()
    guest.memory = {100: struct.pack(f"{end}4{word}", 200, 20, 300, len(text) - 20), 200: text[:20] + b"more", 300: text[20:]}
    call(lp.plugin.on_writev, 2, 100, 2)
    call(lp.plugin.on_exit, 127)
    entry, = report(tmp_path)
    assert entry["missing"] == "libx.so.1" and entry["firmware"].startswith("disagrees")


@pytest.mark.parametrize("later", [
    process(3, "/bin/other", start=2, pgd=0xc2000000),      # exited with another status or killed, and the pid reused
    process(3, "/bin/first", start=2),                      # the same program again, in the same memory
    process(3, "/bin/other", pgd=0xc2000000),               # execve() after the message
    process(3, "/bin/first", pgd=0xc2000000),               # execve() of the same program
], ids=["pid reused", "pid reused, same program", "execve", "execve, same program"])
@pytest.mark.parametrize("text,status", [(GLIBC_LINE, 127), ("web: can't load library '", 16)], ids=["whole", "begun"])
def test_run_plugin_old_message(tmp_path, igloo_ko_isf, later, text, status):
    """Only some exits are seen: a message must not count for what runs later
    under the same pid."""
    lp, guest = run_plugin(tmp_path, igloo_ko_isf)
    guest.memory = {1: text.encode(), 2: b"libother.so.1'\n"}
    guest.proc = process(3, "/bin/first")
    call(lp.plugin.on_write, 2, 1, len(text))
    guest.proc = later
    call(lp.plugin.on_write, 2, 2, len(guest.memory[2]))
    call(lp.plugin.on_exit, status)
    assert report(tmp_path) == []


@pytest.mark.parametrize("exe,by", [("/usr/bin/web", None), ("/bin/other", "/usr/bin/web")])
def test_run_plugin_needed_by(tmp_path, igloo_ko_isf, exe, by):
    lp, guest = run_plugin(tmp_path, igloo_ko_isf)
    guest.proc = process(3, exe)
    guest.memory = {1: MUSL_LINE.encode()}
    call(lp.plugin.on_write, 2, 1, len(MUSL_LINE))
    call(lp.plugin.on_exit, 127)
    assert report(tmp_path)[0]["needed_by"] == by


def test_run_plugin_preload(tmp_path, igloo_ko_isf):
    lp, guest = run_plugin(tmp_path, igloo_ko_isf)
    guest.proc = process(3, "/sbin/web")
    guest.memory = {1: b"web: can't load library 'libp.so'\n"}
    call(lp.plugin.on_write, 2, 1, len(guest.memory[1]))
    call(lp.plugin.on_exit, 15)
    assert report(tmp_path)[0]["preload"] and report(tmp_path)[0]["firmware"] is None


def test_run_plugin_missing_loader(tmp_path, igloo_ko_isf):
    static = {"programs": 2, "maybe": [], "cant_start": [
        {"missing": "/lib/ld.so.9", "loader": True, "why": "the firmware has no such file", "programs": {"/sbin/web": None}}]}
    lp, guest = run_plugin(tmp_path, igloo_ko_isf, static)
    guest.memory = {1: b"/sbin/web", 2: b"/usr/bin/web"}
    call(lp.plugin.on_execve_failed, 2, 0, 0)
    assert report(tmp_path) == []
    call(lp.plugin.on_execve_failed, 1, 0, 0)
    entry, = report(tmp_path)
    assert entry["loader"] and entry["missing"] == "/lib/ld.so.9" and entry["firmware"].startswith("agrees")


GOOD = {"missing": "libx.so.1", "loader": False, "why": "gone", "programs": {"/sbin/web": None}}


@pytest.mark.parametrize("text", [
    "cant_start: [", "- a", "just words", "cant_start: 3", "cant_start: [libx.so.1]", "a: \0", b"\xff\xfe\xff",
    "cant_start: [{missing: libx.so.1, loader: true, why: gone, programs: 3}]",
    "cant_start: [{missing: [a], loader: true, why: gone, programs: {/sbin/web: null}}]",
    "cant_start: !!python/object:os.x {}",
    *(yaml.safe_dump({"maybe": [GOOD, {k: v for k, v in GOOD.items() if k != left_out}], "cant_start": []})
      for left_out in GOOD)], ids=str)
def test_run_plugin_damaged_static_result(tmp_path, igloo_ko_isf, text, plugin_log):
    (tmp_path / "static").mkdir()
    (tmp_path / "static/MissingLibraries.yaml").write_bytes(text if isinstance(text, bytes) else text.encode())
    lp, guest = run_plugin(tmp_path, igloo_ko_isf)
    assert [r.levelname for r in plugin_log.records if "is damaged" in r.getMessage()] == ["WARNING"]
    guest.proc, guest.memory = process(3, "/sbin/web"), {1: GLIBC_LINE.encode()}
    call(lp.plugin.on_write, 2, 1, len(GLIBC_LINE))
    call(lp.plugin.on_exit, 127)
    assert report(tmp_path)[0]["firmware"] is None


@pytest.mark.parametrize("static", [None, {"programs": 1, "cant_start": [], "maybe": [GOOD]}])
def test_run_plugin_no_warning_without_damage(tmp_path, igloo_ko_isf, static, plugin_log):
    run_plugin(tmp_path, igloo_ko_isf, static)
    assert not plugin_log.records


def test_compare_without_a_result():
    assert compare({}, "/bin/web", "libx.so") is None


def test_summary_without_the_plugin(tmp_path):
    assert build_run_summary(str(tmp_path), {})["cannot_start"] is None
    (tmp_path / "cannot_start.yaml").write_text("")
    assert build_run_summary(str(tmp_path), {})["cannot_start"] is None
    assert os.listdir(tmp_path) == ["cannot_start.yaml"]
