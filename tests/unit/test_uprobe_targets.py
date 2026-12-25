"""Which file and offset a uprobe goes to (pyplugins/apis/symbols.py), and
withdrawing a probe before the guest has it (pyplugins/apis/uprobes.py)."""
import importlib.util
import sys
import types
from pathlib import Path

import pytest

from penguin.testing import drive, load_pyplugin

APIS = Path(__file__).resolve().parents[2] / "pyplugins" / "apis"

DB = {
    "/opt/a/libdup.so": {"dup_work": 0x100},
    "/opt/b/libdup.so": {"dup_work": 0x200, "only_b": 0x210},
    "/lib/ld-musl-arm.so.1": {"puts": 0x300, "strcmp": 0x310},
    "/lib/libc.so": {"puts": 0x300, "strcmp": 0x310},
    "/lib/libcrypt.so.1": {"puts": 0x999},
    "/lib/libm-2.31.so": {"sin": 0x400},
}


class FakeFS:
    """The firmware's files; libc.so is a symlink to the loader, as on musl."""
    _fs = None
    links = {"/lib/libc.so": "/lib/ld-musl-arm.so.1"}

    def _resolve_path(self, path):
        path = self.links.get(path, path)
        return (path, None) if self.exists(path) else (None, None)

    def exists(self, path):
        return path in DB or path == "/usr/bin/tool"

    def open(self, path):
        return None


@pytest.fixture
def symbols(tmp_path, monkeypatch):
    if importlib.util.find_spec("cxxfilt") is None:
        monkeypatch.setitem(sys.modules, "cxxfilt", types.ModuleType("cxxfilt"))
    lp = load_pyplugin(str(APIS / "symbols.py"), outdir=tmp_path,
                       args={"proj_dir": str(tmp_path)}, doubles={"static_fs": FakeFS()})
    lp.plugin._symbols_cache, lp.plugin._symbols_loaded = dict(DB), True
    lp.plugin.warnings = []
    lp.plugin.logger.warning = lp.plugin.warnings.append
    return lp.plugin


def test_full_path_is_that_file(symbols):
    assert symbols.lookup("/opt/a/libdup.so", "dup_work") == ("/opt/a/libdup.so", 0x100)
    assert symbols.lookup("/opt/b/libdup.so", "dup_work") == ("/opt/b/libdup.so", 0x200)
    assert symbols.warnings == []


def test_existing_file_without_the_symbol_does_not_use_another(symbols):
    assert symbols.lookup("/opt/a/libdup.so", "only_b") == (None, None)
    # Not in the database at all, but in the firmware
    symbols._symbols_cache["/usr/bin/tool_static"] = {"main": 0x500}
    assert symbols.lookup("/usr/bin/tool", "main") == (None, None)


def test_name_matches_versions_but_not_other_libraries(symbols):
    # libcrypt.so.1 also starts with "libc" and has puts
    assert symbols.lookup("libc", "puts") == ("/lib/libc.so", 0x300)
    assert symbols.lookup("libm", "sin") == ("/lib/libm-2.31.so", 0x400)
    assert symbols.lookup("libm-", "sin") == ("/lib/libm-2.31.so", 0x400)
    assert symbols.warnings == []


def test_ambiguous_name_warns_and_lists_the_files(symbols):
    assert symbols.lookup("libdup.so", "dup_work") == ("/opt/a/libdup.so", 0x100)
    assert len(symbols.warnings) == 1
    assert "/opt/b/libdup.so" in symbols.warnings[0]


def test_unknown_path_falls_back_to_the_name_with_a_warning(symbols):
    assert symbols.lookup("/moved/libm-2.31.so", "sin") == ("/lib/libm-2.31.so", 0x400)
    assert len(symbols.warnings) == 1


def test_find_all_lists_a_file_with_two_names_once(symbols):
    assert symbols.find_all("strcmp") == [("/lib/ld-musl-arm.so.1", 0x310)]
    assert [p for p, _ in symbols.find_all("puts")] == ["/lib/ld-musl-arm.so.1", "/lib/libcrypt.so.1"]
    assert len(symbols.find_all("dup_work")) == 2


class FakeSymbols:
    def lookup(self, path, symbol):
        return (path, 0x101) if symbol in ("strcmp", "work") else (None, None)

    def probe_offset(self, path, symbol, offset):
        return offset


@pytest.fixture
def uprobes(tmp_path, igloo_ko_isf):
    conf = {"core": {"arch": "armel"}, "lib_inject": {"aliases": {"strcmp": "libinject_strcmp"}}}
    lp = load_pyplugin(str(APIS / "uprobes.py"), outdir=tmp_path, args={"conf": conf},
                       real_isf=igloo_ko_isf, doubles={"symbols": FakeSymbols()})
    p = lp.plugin
    p.log = []
    p.logger.warning = p.logger.error = p.log.append
    p.asked = []

    def register(config):
        p.asked.append(config["symbol"])
        if p.during:
            p.during()
        return len(p.asked)
        yield
    p.during = None
    p._register_uprobe = register
    return p


def work(regs):
    pass


def other(regs):
    pass


@pytest.mark.parametrize("target", ["handle", "function", "name"])
def test_unregister_before_the_guest_has_the_probe(uprobes, target):
    handle = uprobes.uprobe("/bin/a", "work")(work)
    uprobes.uprobe("/bin/b", "work")(other)
    uprobes.unregister({"handle": handle, "function": work, "name": "work"}[target])
    drive(uprobes._uprobe_interrupt_handler())
    assert [h._original_func for h, *_ in uprobes._hooks.values()] == [other]
    assert not [m for m in uprobes.log if "No uprobes found" in m]


def test_unregister_while_the_guest_is_placing_the_probe(uprobes):
    handle = uprobes.uprobe("/bin/a", "work")(work)
    uprobes.during = lambda: uprobes.unregister(handle)
    _, commands = drive(uprobes._uprobe_interrupt_handler(), collect=True)
    assert uprobes._hooks == {}
    assert [c.addr for c in commands] == [1]


@pytest.mark.parametrize("bound", [False, True])
def test_handle_withdraws_only_its_probe(uprobes, bound):
    first = uprobes.uprobe("/bin/a", "work")(work)
    second = uprobes.uprobe("/bin/b", "work")(work)
    uprobes.unregister(first.__get__(object()) if bound else first)
    drive(uprobes._uprobe_interrupt_handler())
    assert [h for h, *_ in uprobes._hooks.values()] == [second]


@pytest.mark.parametrize("removed", [0, 1])
def test_handle_withdraws_only_its_probe_while_placing(uprobes, removed):
    # The first probe is being placed, the second still waits
    handles = [uprobes.uprobe(path, "work")(work) for path in ("/bin/a", "/bin/b")]
    calls = iter([lambda: uprobes.unregister(handles[removed])])
    uprobes.during = lambda: next(calls, lambda: None)()
    drive(uprobes._uprobe_interrupt_handler())
    assert [h for h, *_ in uprobes._hooks.values()] == [handles[1 - removed]]


def test_unregister_unknown_target_still_warns(uprobes):
    uprobes.unregister(work)
    assert [m for m in uprobes.log if "No uprobes found" in m]


def test_missing_symbol_places_no_probe(uprobes):
    assert uprobes.uprobe("/bin/a", "nope")(work) is work
    assert uprobes._pending_uprobes == []
    assert "not found" in uprobes.log[0]


@pytest.mark.parametrize("path,symbol,warned", [
    ("/lib/libc.so", "strcmp", "lib_inject replaces 'strcmp'"),
    ("/lib/libc.so", "work", None),
    ("/bin/static_tool", "strcmp", None),
])
def test_replaced_function_warns(uprobes, path, symbol, warned):
    uprobes.get_arg("conf")["core"]["arch"] = "aarch64"
    uprobes.uprobe(path, symbol)(work)
    assert (warned in uprobes.log[0]) if warned else uprobes.log == []


def test_thumb_function_warns(uprobes):
    uprobes.uprobe("/lib/libx.so", "work")(work)
    assert "Thumb" in uprobes.log[0]
