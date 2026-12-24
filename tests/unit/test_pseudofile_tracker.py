"""In-place harness coverage for the pseudofile tracker
(pyplugins/hyperfile/pseudofile_tracker.py), driven host-side with no
PANDA/guest.

The tracker sits behind the FFI-enum boundary (``from apis.syscalls import
ValueFilter``), so it loads with ``real_isf=``. Its host-side logic is what the
guest-boot matrix ultimately asserts on: the ``pseudofiles_failures.yaml``
impact ranking (crashing_callers >> crashing_callers_by_name >>
distinct_callers > hits), caller attribution, the crashes.yaml join, the
suggested starting models, and the default-model provenance events
(record_default_hit) that the Pseudofiles plugin forwards.

The -ENOENT/-ENOTTY syscall handlers are portal generators; they are driven
through ``dispatch_syscall`` with ``mem``/``osi`` generator doubles.
"""
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from penguin.testing import load_module, load_pyplugin
from penguin.testing.harness import drive

REPO_ROOT = Path(__file__).resolve().parents[2]
TRACKER = str(REPO_ROOT / "pyplugins" / "hyperfile" / "pseudofile_tracker.py")

FAILURES = "pseudofiles_failures.yaml"


class _Mem:
    """plugins.mem double: read_str returns the path string under test."""

    def __init__(self, s=""):
        self.s = s

    def read_str(self, addr):
        yield from ()
        return self.s


class _Osi:
    """plugins.osi double: caller identity and fd-name resolution."""

    def __init__(self, name="cat", pid=77, fd_name=None):
        self.name, self.pid, self.fd_name = name, pid, fd_name

    def get_proc(self, pid=None):
        yield from ()
        return SimpleNamespace(name=self.name, pid=self.pid)

    def get_fd_name(self, fd):
        yield from ()
        return self.fd_name


def _load(tmp_path, isf, mem=None, osi=None, args=None, arch=None):
    args = dict(args or {})
    if arch:
        args["conf"] = {"core": {"arch": arch, **args.get("conf", {}).get("core", {})}}
    lp = load_pyplugin(
        TRACKER, outdir=tmp_path, real_isf=isf, args=args,
        doubles={"mem": mem or _Mem(), "osi": osi or _Osi()},
    )
    # The handlers normalize raw retvals via panda; tests pass signed values.
    lp.panda.from_unsigned_guest = lambda v: v
    return lp


def _filter_matches(vft, f, value, string):
    """The kernel's value_matches_filter() for the filter types the tracker
    uses. `string` stands in for the guest string at a pointer argument."""
    if f is None:
        return True
    t = f.filter_type
    pat = (f.pattern or b"").rstrip(b"\x00").decode()
    if t == vft.SYSCALLS_HC_FILTER_EXACT:
        return value == f.value
    if t == vft.SYSCALLS_HC_FILTER_LESS:
        return value < f.value
    if t == vft.SYSCALLS_HC_FILTER_GREATER:
        return value > f.value
    if t == vft.SYSCALLS_HC_FILTER_RANGE:
        return f.min_value <= value <= f.max_value
    if t == vft.SYSCALLS_HC_FILTER_STR_STARTSWITH:
        return string.startswith(pat)
    if t == getattr(vft, "SYSCALLS_HC_FILTER_STR_NOT_STARTSWITH", None):
        return not string.startswith(pat)
    raise AssertionError(f"filter type {t} not modelled here")


def _kernel_dispatch(lp, name, retval, *sysargs, string=""):
    """Deliver one syscall return the way the driver does: only to the hooks
    whose retval and argument filters match. Returns how many hooks fired."""
    vft = type(lp.plugin).__init__.__globals__["ValueFilter"].__init__.__globals__["vft"]
    clean = name[4:] if name.startswith("sys_") else name
    fired = 0
    for h in lp.manager.syscall_hooks:
        if h["name"] != clean or not h["on_return"]:
            continue
        kw = h.get("kwargs", {})
        if not _filter_matches(vft, kw.get("retval_filter"), retval, None):
            continue
        afs = kw.get("arg_filters") or []
        if not all(_filter_matches(vft, f, sysargs[i] if i < len(sysargs) else 0, string)
                   for i, f in enumerate(afs)):
            continue
        drive(lp._bind(h["handler"])(None, _proto(name), _syscall(retval), *sysargs))
        fired += 1
    return fired


def _syscall(retval=-2):
    return SimpleNamespace(retval=retval)


def _proto(name):
    return SimpleNamespace(name=name)


def _open_enoent(lp, flags=0, proto="sys_open", retval=-2):
    """Drive an arg0-style -ENOENT hook (open/stat family) through the pump."""
    lp.dispatch_syscall(proto, None, _proto(proto), _syscall(retval), 0xBEEF,
                        flags, on_return=True)


def _failures(lp):
    text = (Path(lp.plugin.outdir) / FAILURES).read_text()
    return text, yaml.safe_load(text)


@pytest.fixture
def tracker_mod(igloo_ko_isf):
    """The tracker *module* (for its pure helpers), loaded via the harness."""
    module, _manager = load_module(TRACKER, real_isf=igloo_ko_isf)
    return module


# --- load + hook registration ----------------------------------------------- #

def test_plugin_loads_behind_enum_boundary_and_registers_hooks(tmp_path, igloo_ko_isf):
    lp = _load(tmp_path, igloo_ko_isf)
    assert type(lp.plugin).__name__ == "PseudofileTracker"
    hooks = {h["name"] for h in lp.manager.syscall_hooks}
    # open/stat families at arg0 and arg1, plus the -ENOTTY ioctl hook
    assert {"open", "openat", "stat", "newfstatat", "ioctl"} <= hooks
    # init wrote an (empty) failures file so consumers can rely on it
    assert (Path(tmp_path) / FAILURES).exists()


# --- pure helpers ------------------------------------------------------------ #

def test_open_access_intents(tracker_mod):
    pt = tracker_mod
    assert pt.open_access_intents(0o0) == {"read"}
    assert pt.open_access_intents(0o1 | 0o1100) == {"write"}  # |O_CREAT|O_TRUNC
    assert pt.open_access_intents(0o2) == {"read", "write"}


def test_suggest_models(tracker_mod):
    pt = tracker_mod
    assert pt.suggest_models({"open": {"count": 1}}, set()) == {
        "read": {"model": "zero"}}
    assert pt.suggest_models({"open": {"count": 1}}, {"write"}) == {
        "write": {"model": "discard"}}
    assert pt.suggest_models({"open": {"count": 1}}, {"read", "write"}) == {
        "read": {"model": "zero"}, "write": {"model": "discard"}}
    assert pt.suggest_models({"ioctl": {799: {"count": 2}}}, set()) == {
        "ioctl": {"*": {"model": "return_const", "val": 0}}}
    assert pt.suggest_models({}, set()) == {}
    # default_* events mean a model already serves the path; nothing to paste
    assert pt.suggest_models({"default_read": {"count": 3}}, set()) == {}


def test_load_crashes_tolerates_all_forms(tracker_mod, tmp_path):
    pt = tracker_mod
    f = tmp_path / "c.yaml"
    assert pt.load_crashes(str(tmp_path / "absent.yaml")) == (set(), set())
    for content in ("", "crashes: []\n", "just a string\n", "crashes: 7\n"):
        f.write_text(content)
        assert pt.load_crashes(str(f)) == (set(), set())
    # dict form; one record lacks a pid
    f.write_text(
        "crashes:\n"
        "- {proc: cat, pid: 77, signal: 11, signame: SIGSEGV,"
        " pc: '0x0040abcd', time: 3.2, count: 2}\n"
        "- {proc: httpd, signal: 6}\n"
    )
    assert pt.load_crashes(str(f)) == ({("cat", 77)}, {"cat", "httpd"})
    # bare list form, with junk entries
    f.write_text("- {proc: cat, pid: 77}\n- {pid: 99}\n- notadict\n")
    assert pt.load_crashes(str(f)) == ({("cat", 77)}, {"cat"})


def test_count_crashing_callers_exact_vs_by_name(tracker_mod):
    pt = tracker_mod
    pairs, names = {("cat", 77)}, {"cat"}
    assert pt.count_crashing_callers({("cat", 77)}, pairs, names) == (1, 0)
    assert pt.count_crashing_callers({("cat", 999)}, pairs, names) == (0, 1)
    assert pt.count_crashing_callers({("init", 1)}, pairs, names) == (0, 0)
    # exact match is not double-counted as a name match
    assert pt.count_crashing_callers(
        {("cat", 77), ("cat", 999), ("init", 1)}, pairs, names) == (1, 1)


def test_impact_score_tier_ordering(tracker_mod):
    pt = tracker_mod

    def impact(hits=0, distinct=0, crashing=0, by_name=0):
        return {"hits": hits, "distinct_callers": distinct,
                "crashing_callers": crashing, "crashing_callers_by_name": by_name}

    assert pt.impact_score(impact(hits=5)) == 5
    assert pt.impact_score(impact(distinct=1)) > pt.impact_score(impact(hits=999))
    assert pt.impact_score(impact(by_name=1)) > pt.impact_score(impact(distinct=9))
    assert pt.impact_score(impact(crashing=1)) > pt.impact_score(impact(by_name=99))


# --- the -ENOENT open/stat generator handlers (syscall pump) ----------------- #

def test_open_enoent_records_caller_and_intent(tmp_path, igloo_ko_isf):
    lp = _load(tmp_path, igloo_ko_isf, mem=_Mem("/dev/missing"),
               osi=_Osi("httpd", 42))
    _open_enoent(lp, flags=0o2)  # O_RDWR
    lp.finalize()
    _, data = _failures(lp)
    entry = data["/dev/missing"]
    assert entry["callers"] == ["httpd:42"]
    assert entry["impact"]["distinct_callers"] == 1
    assert entry["suggest"] == {"read": {"model": "zero"},
                                "write": {"model": "discard"}}


def test_stat_enoent_has_unknown_intent_suggests_read(tmp_path, igloo_ko_isf):
    lp = _load(tmp_path, igloo_ko_isf, mem=_Mem("/sys/foo/missing"))
    lp.dispatch_syscall("sys_stat", None, _proto("sys_stat"), _syscall(-2),
                        0xBEEF, on_return=True)
    lp.finalize()
    _, data = _failures(lp)
    assert data["/sys/foo/missing"]["suggest"] == {"read": {"model": "zero"}}


def test_non_enoent_and_uninteresting_paths_ignored(tmp_path, igloo_ko_isf):
    lp = _load(tmp_path, igloo_ko_isf, mem=_Mem("/etc/passwd"))
    _open_enoent(lp)                     # not a pseudofile path
    lp2 = _load(tmp_path, igloo_ko_isf, mem=_Mem("/dev/missing"))
    _open_enoent(lp2, retval=-13)        # -EACCES, not -ENOENT
    for plugin in (lp, lp2):
        plugin.finalize()
        _, data = _failures(plugin)
        assert data == {}


def test_relative_path_resolved_against_dfd(tmp_path, igloo_ko_isf):
    lp = _load(tmp_path, igloo_ko_isf, mem=_Mem("watchdog"),
               osi=_Osi("wd", 9, fd_name="/dev"))
    lp.dispatch_syscall("sys_openat", None, _proto("sys_openat"), _syscall(-2),
                        3, 0xBEEF, 0o0, on_return=True)
    lp.finalize()
    _, data = _failures(lp)
    assert "/dev/watchdog" in data


def test_proc_pid_paths_collapse(tmp_path, igloo_ko_isf):
    lp = _load(tmp_path, igloo_ko_isf, mem=_Mem("/proc/1234/missing"))
    _open_enoent(lp)
    lp.finalize()
    _, data = _failures(lp)
    assert "/proc/PID/missing" in data


def test_flush_is_eager_not_only_at_uninit(tmp_path, igloo_ko_isf):
    # Results must survive a run that never reaches uninit (SIGKILL, emulator
    # crash) -- see rehosting/penguin#175.
    lp = _load(tmp_path, igloo_ko_isf, mem=_Mem("/dev/missing"))
    _open_enoent(lp)
    _, data = _failures(lp)  # no finalize()
    assert "/dev/missing" in data


# --- the -ENOTTY ioctl generator handler ------------------------------------- #

def test_ioctl_enotty_recorded_with_suggestion(tmp_path, igloo_ko_isf):
    lp = _load(tmp_path, igloo_ko_isf,
               osi=_Osi("wdog", 5, fd_name="/dev/watchdog"))
    assert _kernel_dispatch(lp, "sys_ioctl", -25, 4, 0x6700, 0) == 1
    lp.finalize()
    _, data = _failures(lp)
    entry = data["/dev/watchdog"]
    assert entry["events"]["ioctl"][0x6700]["count"] == 1
    assert entry["callers"] == ["wdog:5"]
    assert entry["suggest"]["ioctl"] == {"*": {"model": "return_const", "val": 0}}


def test_ioctl_tty_cmds_and_proc_paths_ignored(tmp_path, igloo_ko_isf):
    lp = _load(tmp_path, igloo_ko_isf, osi=_Osi(fd_name="/dev/ttyS0"))
    # TCGETS (TTY range): dropped by the hooks' own filters now
    assert _kernel_dispatch(lp, "sys_ioctl", -25, 4, 0x5401, 0) == 0
    lp2 = _load(tmp_path, igloo_ko_isf, osi=_Osi(fd_name="/proc/sys/foo"))
    assert _kernel_dispatch(lp2, "sys_ioctl", -25, 4, 0x6700, 0) == 1
    for plugin in (lp, lp2):
        plugin.finalize()
        _, data = _failures(plugin)
        assert data == {}


# --- default-model provenance (record_default_hit) ---------------------------- #

def test_record_default_hit_lands_in_events(tmp_path, igloo_ko_isf):
    lp = _load(tmp_path, igloo_ko_isf)
    lp.plugin.record_default_hit("/dev/stub", "read")
    lp.plugin.record_default_hit("/dev/stub", "ioctl", details={"cmd": 0x31F})
    _, data = _failures(lp)  # record_default_hit flushes itself
    entry = data["/dev/stub"]
    assert entry["events"]["default_read"]["count"] == 1
    assert entry["events"]["default_ioctl"]["details"] == [{"cmd": 0x31F}]
    # default hits carry no caller identity and must not pollute callers
    assert "callers" not in entry
    assert entry["impact"]["hits"] == 2


def test_record_default_hit_filters_uninteresting_paths(tmp_path, igloo_ko_isf):
    lp = _load(tmp_path, igloo_ko_isf)
    lp.plugin.record_default_hit("/etc/passwd", "read")
    lp.finalize()
    _, data = _failures(lp)
    assert data == {}


# --- ranking + crashes.yaml join, end to end ---------------------------------- #

def test_ranking_by_impact_with_crash_join(tmp_path, igloo_ko_isf):
    (tmp_path / "crashes.yaml").write_text(
        "crashes:\n- {proc: watchdogd, pid: 412, signal: 11, signame: SIGSEGV,"
        " pc: '0x0040abcd', time: 3.2, count: 1}\n"
    )
    lp = _load(tmp_path, igloo_ko_isf)
    t = lp.plugin
    # many hits, one caller
    for _ in range(100):
        t.centralized_log("/proc/foo/missing", "open",
                          caller=("cat", 77), intents={"read"})
    # fewer hits, two callers, one of which crashed (exact proc+pid match)
    t.centralized_log("/dev/watchdog", "open",
                      caller=("watchdogd", 412), intents={"read", "write"})
    t.centralized_log("/dev/watchdog", "open", caller=("init", 1),
                      intents={"read", "write"})
    for _ in range(5):
        t.log_ioctl_failure("/dev/watchdog", 0x80045700,
                            caller=("watchdogd", 412))
    # name-only crash match (pid recycled)
    t.centralized_log("/dev/mtd", "open", caller=("watchdogd", 999))
    t.centralized_log("/sys/foo/missing", "open")  # no caller resolved
    lp.finalize()

    text, data = _failures(lp)  # safe_load also proves comments parse cleanly
    assert list(data) == ["/dev/watchdog", "/dev/mtd",
                          "/proc/foo/missing", "/sys/foo/missing"]
    assert data["/dev/watchdog"]["impact"] == {
        "hits": 7, "distinct_callers": 2,
        "crashing_callers": 1, "crashing_callers_by_name": 0}
    assert data["/dev/watchdog"]["callers"] == ["init:1", "watchdogd:412"]
    assert data["/dev/watchdog"]["events"]["ioctl"][0x80045700]["count"] == 5
    assert data["/dev/mtd"]["impact"]["crashing_callers_by_name"] == 1
    assert data["/dev/mtd"]["impact"]["crashing_callers"] == 0
    assert "callers" not in data["/sys/foo/missing"]
    assert "# TODO" in text


def test_ioctl_hooks_split_around_the_tty_range(tmp_path, igloo_ko_isf):
    """Every -ENOTTY command outside 0x5400-0x54ff reaches exactly one hook,
    and the TTY range (which ignore_cmd() would drop) reaches none."""
    lp = _load(tmp_path, igloo_ko_isf, osi=_Osi(fd_name="/dev/watchdog"))
    for cmd in (0, 0x53FF, 0x6700, 0x80045430 - (1 << 32), 0x80045430):
        assert _kernel_dispatch(lp, "sys_ioctl", -25, 4, cmd, 0) == 1, hex(cmd)
    for cmd in (0x5400, 0x5401, 0x54FF):
        assert _kernel_dispatch(lp, "sys_ioctl", -25, 4, cmd, 0) == 0, hex(cmd)
    assert _kernel_dispatch(lp, "sys_ioctl", -22, 4, 0x6700, 0) == 0  # not -ENOTTY


# 't' (0x74) commands from the kernel's uapi headers, as MIPS and PowerPC number them
TIOCGWINSZ, TIOCSWINSZ, TIOCGPGRP = 0x40087468, 0x80087467, 0x40047477
TCGETS_PPC, TCFLSH_PPC, TIOCMGET_MIPS = 0x402C7413, 0x2000741F, 0x741D
NOT_TTY = {
    "PPPIOCGFLAGS": 0x4004745A, "PPPIOCSFLAGS": 0x80047459, "PPPIOCNEWUNIT": 0xC004743E,
    "PPPIOCATTCHAN": 0x80047438, "PPPIOCDISCONN": 0x20007439, "PPPIOCGCHAN": 0x40047437,
    "PPPIOCGL2TPSTATS": 0x40487436, "TOSH_SMM": 0xC0187490,
    # a terminal ioctl's number (104, 19) with another size or direction
    "vendor 104": 0x40047468, "vendor 104 write": 0x80087468, "vendor 19": 0x40047413,
}


@pytest.mark.parametrize("arch, tty, other", [
    ("mipseb", [TIOCGWINSZ, TIOCSWINSZ, TIOCGPGRP, TIOCMGET_MIPS], [TCGETS_PPC, TCFLSH_PPC]),
    ("mips64el", [TIOCGWINSZ, TIOCSWINSZ, TIOCGPGRP, TIOCMGET_MIPS], [TCGETS_PPC, TCFLSH_PPC]),
    ("powerpc", [TIOCGWINSZ, TIOCSWINSZ, TIOCGPGRP, TCGETS_PPC, TCFLSH_PPC], [TIOCMGET_MIPS]),
    ("powerpc64le", [TIOCGWINSZ, TIOCGPGRP, TCGETS_PPC, TCFLSH_PPC], [TIOCMGET_MIPS]),
    ("armel", [], [TIOCGWINSZ, TIOCSWINSZ, TIOCGPGRP, TCGETS_PPC, TIOCMGET_MIPS]),
])
def test_tty_ioctls_per_arch(tmp_path, igloo_ko_isf, arch, tty, other):
    """Terminal ioctls with type 0x74 are left out on the arches that use it.
    Everything else reaches exactly one hook and is reported."""
    lp = _load(tmp_path, igloo_ko_isf, osi=_Osi(fd_name="/dev/ppp"), arch=arch)
    for cmd in tty + [0x5401, 0x5413]:
        for value in {cmd, cmd - (1 << 32) if cmd >> 31 else cmd}:  # sign-extended or not
            assert _kernel_dispatch(lp, "sys_ioctl", -25, 4, value, 0) <= 1, hex(cmd)
    lp.plugin.dump_results()
    assert _failures(lp)[1] == {}

    kept = other + list(NOT_TTY.values()) + [
        0, 0x53FF, 0x5500, 0x7402, TIOCGWINSZ - 1, TIOCGWINSZ + 1, TCGETS_PPC - 1, TCGETS_PPC + 1]
    for cmd in kept:
        assert _kernel_dispatch(lp, "sys_ioctl", -25, 4, cmd, 0) == 1, hex(cmd)
    lp.finalize()
    assert set(_failures(lp)[1]["/dev/ppp"]["events"]["ioctl"]) == set(kept)


@pytest.mark.parametrize("arch, dropped", [
    ("mipsel", [TIOCGWINSZ]), ("powerpc", [TIOCGWINSZ, TCGETS_PPC]), ("x86_64", [])])
def test_common_tty_ioctls_stay_in_the_guest(tmp_path, igloo_ko_isf, arch, dropped):
    lp = _load(tmp_path, igloo_ko_isf, osi=_Osi(fd_name="/dev/x"), arch=arch)
    for cmd in (0x5400, 0x54FF, TIOCGWINSZ, TCGETS_PPC):
        hooks = 0 if cmd < 0x5500 or cmd in dropped else 1
        assert _kernel_dispatch(lp, "sys_ioctl", -25, 4, cmd, 0) == hooks, hex(cmd)


# TCGETS2, TCSETS2, TCSETSW2, TCSETSF2
TERMIOS2_MIPS = [0x4030542A, 0x8030542B, 0x8030542C, 0x8030542D]
TERMIOS2 = [0x802C542A, 0x402C542B, 0x402C542C, 0x402C542D]
# type 'T' (0x54) as well, but no terminal ioctls: TUNSETIFF, TUNSETPERSIST,
# TUNGETFEATURES, SNDRV_TIMER_IOCTL_INFO
TYPE_T_NOT_TTY = [0x400454CA, 0x400454CB, 0x800454CF, 0x80E85411]


@pytest.mark.parametrize("arch, tty, other", [
    ("mipsel", TERMIOS2_MIPS, TERMIOS2), ("mips64eb", TERMIOS2_MIPS, TERMIOS2),
    ("armel", TERMIOS2, TERMIOS2_MIPS), ("aarch64", TERMIOS2, TERMIOS2_MIPS),
    ("x86_64", TERMIOS2, TERMIOS2_MIPS), ("riscv64", TERMIOS2, TERMIOS2_MIPS),
    ("powerpc", [], TERMIOS2 + TERMIOS2_MIPS),
])
def test_termios2_ioctls_are_terminal_ioctls(tmp_path, igloo_ko_isf, arch, tty, other):
    """isatty() on a model, by a libc that uses TCGETS2, is no missing ioctl."""
    lp = _load(tmp_path, igloo_ko_isf, osi=_Osi(fd_name="/dev/x"), arch=arch)
    for cmd in tty:
        for value in {cmd, cmd - (1 << 32) if cmd >> 31 else cmd}:  # sign-extended or not
            assert _kernel_dispatch(lp, "sys_ioctl", -25, 4, value, 0) <= 1, hex(cmd)
    lp.plugin.dump_results()
    assert _failures(lp)[1] == {}
    for cmd in other + TYPE_T_NOT_TTY:
        assert _kernel_dispatch(lp, "sys_ioctl", -25, 4, cmd, 0) == 1, hex(cmd)
    lp.finalize()
    assert set(_failures(lp)[1]["/dev/x"]["events"]["ioctl"]) == set(other + TYPE_T_NOT_TTY)


# --- syscalls the kernel implements with another one -------------------------- #

@pytest.mark.parametrize("kernel, nested", [("4.10", True), ("6.13", False)])
@pytest.mark.parametrize("outer, inner", [
    (("sys_access", 0xBEEF, 0), ("sys_faccessat", -100, 0xBEEF, 0)),
    (("sys_readlink", 0xBEEF, 0, 0), ("sys_readlinkat", -100, 0xBEEF, 0, 0)),
    (("sys_creat", 0xBEEF, 0o644), ("sys_open", 0xBEEF, 0o1101, 0o644)),
])
def test_nested_syscall_counts_once(tmp_path, igloo_ko_isf, kernel, nested, outer, inner):
    """In 4.10 sys_access() calls sys_faccessat(), and both reach the hooks."""
    lp = _load(tmp_path, igloo_ko_isf, mem=_Mem("/dev/gone"), arch="armel",
               args={"conf": {"core": {"kernel": f"/igloo_static/kernels/{kernel}/zImage.armel"}}})
    for name, *args in ([inner, outer] if nested else [outer]):
        _kernel_dispatch(lp, name, -2, *args, string="/dev/gone")
    lp.finalize()
    entry = _failures(lp)[1]["/dev/gone"]
    assert entry["impact"]["hits"] == 1
    assert ("write" in entry["suggest"]) == (outer[0] == "sys_creat")


# --- missing directories ----------------------------------------------------- #

def _suggested(lp):
    lp.finalize()
    return {path for path, entry in _failures(lp)[1].items() if "suggest" in entry}


@pytest.mark.parametrize("arch, flag, other", [
    ("mipsel", 0o200000, 0o100000), ("intel64", 0o200000, 0o40000), ("riscv64", 0o200000, 0o40000),
    ("armel", 0o40000, 0o200000), ("aarch64", 0o40000, 0o200000), ("powerpc64", 0o40000, 0o400000)])
def test_opened_as_a_directory(tmp_path, igloo_ko_isf, arch, flag, other):
    """opendir() passes O_DIRECTORY, whose value depends on the arch (here with O_DIRECT's)."""
    mem = _Mem()
    lp = _load(tmp_path, igloo_ko_isf, mem=mem, arch=arch)
    for path, flags in (("/dev/snd", flag), ("/dev/disk", other)):
        mem.s = path
        _open_enoent(lp, flags)
    assert _suggested(lp) == {"/dev/disk"}
    assert _failures(lp)[1]["/dev/snd"]["events"]["open"]     # still reported


def test_a_path_with_others_below_it_is_a_directory(tmp_path, igloo_ko_isf):
    mem = _Mem()
    lp = _load(tmp_path, igloo_ko_isf, mem=mem)
    for path in ("/dev/net", "/dev/net/tun", "/dev/netx", "/sys/kernel/a/", "/proc/vendor/b/c", "/proc/vendor"):
        mem.s = path
        _open_enoent(lp, proto="sys_stat")
    assert _suggested(lp) == {"/dev/net/tun", "/dev/netx", "/proc/vendor/b/c"}


@pytest.mark.parametrize("directory, file", [
    ("/sys/class/leds", "/sys/class/gpio/export"),
    ("/sys/class/net/wlan0", "/sys/class/net/bonding_masters"),
    ("/sys/bus/usb/devices/1-1", "/sys/bus/usb/drivers_probe"),
    ("/sys/devices/virtual/ieee80211", "/sys/devices/system/cpu/online"),
    ("/sys/devices/virtual/misc/watchdog", "/sys/devices/virtual/misc/watchdog/timeout"),
    ("/sys/module/wl/parameters", "/sys/module/wl/version"),
    ("/sys/block/mmcblk0", "/sys/firmware/fdt"),
])
def test_known_sysfs_directories(tmp_path, igloo_ko_isf, directory, file):
    for path, want in ((directory, set()), (file, {file})):
        lp = _load(tmp_path, igloo_ko_isf, mem=_Mem(path))
        _open_enoent(lp, proto="sys_stat")
        assert _suggested(lp) == want


# --- failures with no useful model ------------------------------------------- #

def _access(lp, mem, name, proto="sys_access"):
    """A relative access() from a process inside /proc/sys, like BusyBox sysctl."""
    mem.s = name
    lp.dispatch_syscall(proto, None, _proto(proto), _syscall(), 0xBEEF, 0, on_return=True)


def _sysctl(lp, mem, setting, exists):
    """BusyBox's sysctl_dots_to_slashes(), then the open of the result."""
    name, last = list(setting), -1
    again = True
    while again:
        again = False
        for i in range(len(name), last, -1):
            if i < len(name) and name[i] != ".":
                continue
            prefix = "".join(name[:i])
            if prefix in exists:
                if i < len(name):
                    name[i] = "/"
                    last, again = i, True
                break
            _access(lp, mem, prefix)
    path = "".join(name)
    if path not in exists:                  # 1.19: is it a directory to list?
        _access(lp, mem, path, proto="sys_stat64")
    path = path.split("=")[0]
    if path not in exists:
        mem.s = path
        _open_enoent(lp, flags=0o1)


NET = {"net/ipv4/conf/default", "net/ipv4/conf/default/arp_ignore", "net", "net/ipv4", "net/ipv4/ip_forward", "net/ipv4/conf", "net/ipv4/conf/eth0", "kernel"}


def _sysctl_run(tmp_path, isf, *settings):
    mem = _Mem()
    lp = _load(tmp_path, isf, mem=mem, osi=_Osi("sysctl", fd_name="/proc/sys"))
    for setting in settings:
        _sysctl(lp, mem, setting, NET)
    lp.finalize()
    return {k[len("/proc/sys/"):]: v.get("suggest") for k, v in _failures(lp)[1].items()}


def test_sysctl_that_exists_reports_nothing(tmp_path, igloo_ko_isf):
    assert _sysctl_run(tmp_path, igloo_ko_isf, "net.ipv4.ip_forward=1", "net.ipv4.ip_forward",
                       "net.ipv4.conf.default.arp_ignore=1") == {}


def test_missing_sysctl_is_still_reported(tmp_path, igloo_ko_isf):
    discard = {"model": "discard"}
    assert _sysctl_run(tmp_path, igloo_ko_isf, "net.ipv4.invented=1", "kernel.other=1.2") == {
        "net/ipv4/invented": {"write": discard}, "kernel/other": {"write": discard}}


def test_missing_sysctl_directory_is_reported_without_a_model(tmp_path, igloo_ko_isf):
    # A file at net/netfilter would stop the sysctls in it from ever working
    assert _sysctl_run(tmp_path, igloo_ko_isf, "net.netfilter.nf_conntrack_max=9") == {
        "net/netfilter": None, "net/netfilter.nf_conntrack_max": None}


@pytest.mark.parametrize("path, suggested", [
    ("/proc/sys/net/ipv4/conf/eth0.1/forwarding", True),
    ("/proc/sys/net/ipv6/neigh/br0.10/retrans_time_ms", True),
    ("/proc/sys/kernel/invented", True),
    ("/sys/devices/platform/10000000.wmac/eeprom", True),
    ("/sys/bus/usb/devices/1-1:1.0/authorized", True),
    ("/dev/invented.0", True),
    ("/dev/nullx", True),
    ("/dev/a=b", True),
    ("/proc/device.d/x", True),
    ("/proc/selfish", True),
    ("/proc/sys/net.ipv4", False),
    ("/proc/sys/net/ipv4.ip_forward", False),
    ("/proc/sys/net/ipv4/conf/eth0.1/forwarding.x", False),
    ("/proc/sys/net/ipv4/conf/eth0.1", False),
    ("/proc/sys/net/ipv4/tcp_ecn=0", False),
    ("/proc/sys/fs/binfmt_misc/python3.11", False),
    ("/sys/devices/invented/net/*/name", False),
    ("/dev/mtd?", False),
    ("/dev/mtd[0-9]", False),
    ("/proc/12/exe", False),
    ("/proc/self/attr/current", False),
    ("/dev/null", False),
    ("/dev/zero", False),
    ("/dev/full", False),
    ("/dev/tty", False),
])
def test_every_opened_path_is_reported_but_not_always_suggested(
        tmp_path, igloo_ko_isf, path, suggested):
    lp = _load(tmp_path, igloo_ko_isf, mem=_Mem(path), osi=_Osi(fd_name=path))
    _open_enoent(lp)
    if path.startswith("/dev/"):
        assert _kernel_dispatch(lp, "sys_ioctl", -25, 4, 0x6700, 0) == 1
    lp.finalize()
    _, data = _failures(lp)
    assert len(data) == 1
    assert ("suggest" in next(iter(data.values()))) == suggested


def test_only_sysctls_own_probe_is_left_out(tmp_path, igloo_ko_isf):
    """The same name from stat() or as an absolute path is not that probe."""
    mem = _Mem()
    lp = _load(tmp_path, igloo_ko_isf, mem=mem, osi=_Osi(fd_name="/proc/sys"))
    _access(lp, mem, "kernel.a")
    _access(lp, mem, "kernel/invented")
    _access(lp, mem, "kernel.b", proto="sys_stat")
    _access(lp, mem, "/proc/sys/kernel.c")
    lp.finalize()
    assert set(_failures(lp)[1]) == {
        "/proc/sys/kernel/invented", "/proc/sys/kernel.b", "/proc/sys/kernel.c"}


# --- in-kernel path filtering ------------------------------------------------ #

def _isf_variant(igloo_ko_isf, tmp_path, not_startswith):
    """The pinned ISF with the STR_NOT_STARTSWITH filter type present (as on
    v0.0.109 and later) or removed (as on an older driver)."""
    import json
    import lzma
    opener = lzma.open if str(igloo_ko_isf).endswith(".xz") else open
    with opener(igloo_ko_isf, "rt") as f:
        isf = json.load(f)
    consts = isf["enums"]["value_filter_type"]["constants"]
    if not_startswith:
        consts.setdefault("SYSCALLS_HC_FILTER_STR_NOT_STARTSWITH", max(consts.values()) + 1)
    else:
        consts.pop("SYSCALLS_HC_FILTER_STR_NOT_STARTSWITH", None)
    out = tmp_path / f"igloo.ko.{'newer' if not_startswith else 'older'}.json"
    out.write_text(json.dumps(isf))
    return str(out)


@pytest.fixture
def isf_with_not_startswith(igloo_ko_isf, tmp_path):
    return _isf_variant(igloo_ko_isf, tmp_path, True)


@pytest.fixture
def isf_without_not_startswith(igloo_ko_isf, tmp_path):
    return _isf_variant(igloo_ko_isf, tmp_path, False)


# (path as passed by the guest, dfd's path for openat, path the tracker records)
PATH_CASES = [
    ("/dev/watchdog", None, "/dev/watchdog"),
    ("/proc/1234/net/foo", None, "/proc/PID/net/foo"),
    ("/sys/class/gpio/export", None, "/sys/class/gpio/export"),
    ("/tmp/lc/nx1", None, None),
    ("/etc/config/x", None, None),
    ("/devices/x", None, None),          # prefix without the slash
    ("//dev/null2", None, None),         # not normalized, as before
    ("/dev/pipe:[3]", None, None),       # path_interesting() still drops it
    ("tty0", "/dev", "/dev/tty0"),       # relative: resolved on the host
    ("nx", "/tmp", None),
    ("", None, None),
]


def _hooks_per_syscall(lp, name):
    return sum(1 for h in lp.manager.syscall_hooks if h["name"] == name)


def test_path_hooks_fall_back_to_unfiltered_on_an_older_driver(tmp_path, isf_without_not_startswith):
    lp = _load(tmp_path, isf_without_not_startswith)
    assert _hooks_per_syscall(lp, "stat64") == 1
    assert _hooks_per_syscall(lp, "openat") == 1


def test_kernel_path_filter_can_be_turned_off(tmp_path, isf_with_not_startswith):
    lp = _load(tmp_path, isf_with_not_startswith, args={"kernel_path_filter": False})
    assert _hooks_per_syscall(lp, "stat64") == 1


@pytest.mark.parametrize("path,dfd_path,recorded", PATH_CASES)
def test_kernel_path_filter_delivers_what_the_tracker_records(
        tmp_path, isf_with_not_startswith, path, dfd_path, recorded):
    """With the in-kernel filters each -ENOENT reaches at most one hook; every
    path the tracker records still arrives, and the result file is the same as
    with one unfiltered hook."""
    results = {}
    for name, args in (("filtered", {}), ("unfiltered", {"kernel_path_filter": False})):
        d = tmp_path / name
        d.mkdir()
        lp = _load(d, isf_with_not_startswith, args=args, mem=_Mem(path),
                   osi=_Osi(fd_name=dfd_path))
        assert _hooks_per_syscall(lp, "stat64") == (4 if name == "filtered" else 1)
        n0 = _kernel_dispatch(lp, "sys_stat64", -2, 0xBEEF, 0, string=path)
        n1 = _kernel_dispatch(lp, "sys_openat", -2, 3, 0xBEEF, 0, string=path)
        assert n0 <= 1 and n1 <= 1
        if recorded:
            assert n0 == n1 == 1
        lp.finalize()
        results[name] = _failures(lp)[1]
    assert results["filtered"] == results["unfiltered"]
    assert list(results["filtered"]) == ([recorded] if recorded else [])


# --- answers from models Penguin chose (pseudofiles_defaults.yaml) ------------ #

def _defaults(tmp_path):
    return yaml.safe_load((Path(tmp_path) / "pseudofiles_defaults.yaml").read_text())


def _fake_clock(monkeypatch, lp, monotonic):
    monkeypatch.setitem(type(lp.plugin).dump_default_answers.__globals__, "time",
                        SimpleNamespace(time=lambda: 0.0, monotonic=monotonic))


def test_default_answers_are_counted_with_sampled_callers(tmp_path, igloo_ko_isf, monkeypatch):
    lookups = []

    class Osi(_Osi):
        def get_proc(self, pid=None):
            lookups.append(1)
            return (yield from super().get_proc(pid))

    lp = _load(tmp_path, igloo_ko_isf, osi=Osi("spinner", 9))
    assert _defaults(tmp_path) == {}            # ran, nothing answered yet
    t = lp.plugin
    _fake_clock(monkeypatch, lp, lambda: 0.0)   # writing is free
    drive(t.count_default_answer("/dev/quiet", "ioctl", 0x1234, "expert"))
    for _ in range(1000):
        drive(t.count_default_answer("/dev/hot", "read"))
    assert len(lookups) == 1 + 10               # 1, 2, 4, ... 512
    assert _defaults(tmp_path)["/dev/hot"]["read"]["count"] == 512  # if killed now

    lp.finalize()
    data = _defaults(tmp_path)
    assert list(data) == ["/dev/hot", "/dev/quiet"]
    hot = data["/dev/hot"]["read"]
    assert hot["count"] == 1000 and hot["callers"] == ["spinner:9"]
    assert hot["provenance"] == "default" and hot["last"] >= hot["first"]
    assert data["/dev/quiet"]["ioctl"][0x1234]["provenance"] == "expert"
    # the failures view is a separate file and doesn't change
    assert _failures(lp)[1] == {}


@pytest.mark.parametrize("arch, tty", [
    ("mipseb", [0x5401, TIOCGWINSZ, TIOCSWINSZ, TIOCMGET_MIPS]),
    ("powerpc", [0x5413, TCGETS_PPC, TCFLSH_PPC]),
    ("armel", [0x5401])])
def test_default_answers_leave_out_terminal_ioctls(tmp_path, igloo_ko_isf, arch, tty):
    lp = _load(tmp_path, igloo_ko_isf, arch=arch)
    kept = list(NOT_TTY.values()) + ([TIOCGWINSZ] if arch == "armel" else [])
    for cmd in tty + kept:
        drive(lp.plugin.count_default_answer("/dev/stub", "ioctl", cmd, "default"))
        lp.plugin.record_default_hit("/dev/stub", "ioctl", {"cmd": cmd})
    lp.finalize()
    assert set(_defaults(tmp_path)["/dev/stub"]["ioctl"]) == set(kept)
    details = _failures(lp)[1]["/dev/stub"]["events"]["default_ioctl"]["details"]
    assert [d["cmd"] for d in details] == kept


def test_answers_from_a_harmful_default_model_are_shown_without_a_suggestion(tmp_path, igloo_ko_isf):
    """If Penguin's own model is at such a path, its hits are what to look at."""
    lp = _load(tmp_path, igloo_ko_isf, mem=_Mem("/dev/null"))
    _open_enoent(lp)
    drive(lp.plugin.count_default_answer("/dev/null", "read"))
    for path in ("/dev/null", "/proc/sys/net.ipv4"):
        lp.plugin.record_default_hit(path, "read")
    lp.finalize()
    _, data = _failures(lp)
    assert set(data) == {"/dev/null", "/proc/sys/net.ipv4"}
    assert not any("suggest" in entry for entry in data.values())
    assert _defaults(tmp_path)["/dev/null"]["read"]["count"] == 1


def test_default_answers_file_is_not_rewritten_for_every_node(tmp_path, igloo_ko_isf, monkeypatch):
    """The guest waits for each write, so many nodes must not mean many writes."""
    lp = _load(tmp_path, igloo_ko_isf)
    t, clock, writes = lp.plugin, [100.0], []

    def slow_dump():
        writes.append(clock[0])
        clock[0] += 0.5

    _fake_clock(monkeypatch, lp, lambda: clock[0])
    monkeypatch.setattr(t, "dump_default_answers", slow_dump)
    for i in range(100):
        drive(t.count_default_answer(f"/dev/n{i}", "read", None, "expert"))
        clock[0] += 0.1
    assert len(writes) == 1
    clock[0] += 10
    drive(t.count_default_answer("/dev/later", "read", None, "expert"))
    assert len(writes) == 2

    monkeypatch.undo()
    lp.finalize()
    assert len(_defaults(tmp_path)) == 101      # nothing is lost at the end


def test_default_answers_file_is_whole_if_a_write_is_cut_short(tmp_path, igloo_ko_isf, monkeypatch):
    lp = _load(tmp_path, igloo_ko_isf)
    drive(lp.plugin.count_default_answer("/dev/a", "read"))

    def killed(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(yaml, "dump", killed)
    with pytest.raises(KeyboardInterrupt):
        lp.plugin.dump_default_answers()
    assert list(_defaults(tmp_path)) == ["/dev/a"]


# --- writing only what changed ------------------------------------------------ #

# (path, event kind, caller) in the order a guest might cause them. Names come
# from the guest, so some are awkward for YAML.
_AWKWARD_STEPS = [
    ("/dev/a", "open", ("cat", 1)),
    ("/proc/sys/net.ipv4", "open", ("sysctl", 2)),
    ("/dev/a", "open", ("sh", 3)),                       # changed, and moves up
    ("/dev/a", "ioctl", ("sh", 3)),
    ("/dev/watchdog", "default", None),
    ("/dev/" + "x" * 300, "open", ("cat", 1)),           # too long for a simple key
    ("/dev/a b" * 20, "open", ("cat", 1)),               # folded when a value
    ("/dev/tab\there", "open", ("tab\t", 4)),
    ("/dev/cr\r", "open", ("cat", 1)),
    ("/dev/undecodable\udc80", "open", ("\udc80", 5)),
    ("/dev/\u6f22: #x", "open", ("- '\"", 6)),
    ("/dev/watchdog", "ioctl", ("wd", 7)),
    ("/proc/sys/net.ipv4", "open", ("sysctl", 8)),
]


def _step(plugin, path, kind, caller):
    if kind == "ioctl":
        plugin.log_ioctl_failure(path, 0x1234, caller=caller)
    elif kind == "default":
        plugin.centralized_log(path, "default_ioctl", event_details={"cmd": 0x80045700})
    else:
        plugin.centralized_log(path, "open", caller=caller, intents={"read"})


def test_file_is_the_same_as_dumping_everything(tmp_path, igloo_ko_isf):
    """After every step the file is, byte for byte, one dump of all entries."""
    p = _load(tmp_path, igloo_ko_isf).plugin
    header = (tmp_path / FAILURES).read_bytes()
    assert header.endswith(b"{}\n")
    header = header[:-len(b"{}\n")]
    for n, step in enumerate(_AWKWARD_STEPS):
        _step(p, *step)
        if n == 7:      # a crash reported later changes entries without a new access
            (tmp_path / "crashes.yaml").write_text(
                yaml.safe_dump([{"proc": "cat", "pid": 1, "signal": 11}]))
            assert b"crashing_callers: 1" not in (tmp_path / FAILURES).read_bytes()
        p.dump_results()
        assert (b"crashing_callers: 1" in (tmp_path / FAILURES).read_bytes()) == (n >= 7)
        whole = yaml.dump(p._render_failures(), sort_keys=False)
        whole = whole.replace(
            "suggest:\n", "suggest:  # TODO: heuristic starting point -- verify before relying on it\n")
        assert (tmp_path / FAILURES).read_bytes() == header + whole.encode(), step


def test_a_new_path_does_not_dump_the_others_again(tmp_path, igloo_ko_isf, monkeypatch):
    p = _load(tmp_path, igloo_ko_isf).plugin
    module_yaml = type(p).dump_results.__globals__["yaml"]
    real, dumped = module_yaml.dump, []

    def dump(data, *a, **kw):
        dumped.append(list(data))
        return real(data, *a, **kw)
    monkeypatch.setattr(module_yaml, "dump", dump)
    for i in range(50):
        p.centralized_log(f"/dev/d{i}", "open", caller=("cat", 1))
    assert dumped == [[f"/dev/d{i}"] for i in range(50)]
    # ...and the file is written at once each time, so a killed run keeps it.
    assert list(_failures(SimpleNamespace(plugin=p))[1]) == [f"/dev/d{i}" for i in range(50)]
