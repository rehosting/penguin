"""
Pseudofile Tracker Plugin
=========================

This plugin tracks guest attempts to access missing pseudofiles and monitors
the configured pseudofile models.

Purpose
-------

- Monitors syscalls for -ENOENT and -ENOTTY to track missing pseudofile accesses.
- Logs access attempts to missing files in `pseudofiles_failures.yaml`, ranked
  by impact and annotated with a suggested starting model per path.
- Exports the currently configured pseudofile models to `pseudofiles_modeled.yaml`.
- Counts the answers of models nobody wrote for this target in
  `pseudofiles_defaults.yaml` (see `count_default_answer`).

Output format
-------------

Entries in `pseudofiles_failures.yaml` are ranked by impact
(crashing_callers >> distinct_callers > hits):

```yaml
/dev/watchdog:
  impact: {hits: 243, distinct_callers: 2, crashing_callers: 1, crashing_callers_by_name: 0}
  callers: [init:1, watchdogd:412]
  events:
    ioctl:
      2147768064: {count: 240}
    open: {count: 3}
  suggest:
    read: {model: zero}
    ioctl: {'*': {model: return_const, val: 0}}
```

`suggest` is a valid `pseudofiles:` value: paste it into your config as
`pseudofiles: {<path>: <suggest block>}` and refine from there.

An entry without `suggest` is a real failure for which no model would help, such
as a shell pattern that matched nothing (`/sys/class/net/wl*`), a process's own
file, a dotted sysctl key (see `model_would_not_help`), or a directory: a model is
always a file. Model the files that the guest wants in the directory instead.

Usage
-----

Simply add this plugin to your configuration:
```yaml
core:
  plugins:
    - pseudofile_tracker
"""

import logging
import os
import posixpath
import re
import time
from os.path import join as pjoin
from typing import Optional, Union, List

from pydantic import Field
from penguin import Plugin, plugins, yaml, PluginArgs
from penguin.utils import get_penguin_kernel_version
from apis.syscalls import ValueFilter

outfile_missing = "pseudofiles_failures.yaml"
outfile_models = "pseudofiles_modeled.yaml"
outfile_defaults = "pseudofiles_defaults.yaml"
crashes_file = "crashes.yaml"  # written by the crashes plugin (may be absent)

AT_FDCWD = -100

O_ACCMODE = 0o3
O_WRONLY = 0o1
O_RDWR = 0o2

# Impact-score weights: an exactly-matched crashing caller outranks any
# realistic number of distinct callers, which in turn outrank any raw hit
# count. Name-only crash matches (pid recycled or comm changed between the
# access and the fault) are weighted far lower so a single crash of a common
# name (sh, init, busybox) can't reorder the whole file.
SCORE_CRASHING_CALLER = 1_000_000
SCORE_CRASHING_BY_NAME = 10_000
SCORE_DISTINCT_CALLER = 1_000

failures_header = """\
# Guest accesses to unmodeled /dev, /proc, and /sys paths, ranked by impact
# (crashing_callers >> crashing_callers_by_name >> distinct_callers > hits).
#
# An entry's `suggest` block, if it has one, is a heuristic starting model and is a valid
# `pseudofiles:` value -- paste it into your config as:
#   pseudofiles:
#     <path>:
#       <suggest block>
# then refine: swap a `zero` read for `const_buf` with real contents when a
# parser consumes the file, and confirm ioctl return values against the real
# driver's semantics.
"""

defaults_header = """\
# Answers the guest got from pseudofile models that Penguin chose, most hits
# first. Nobody checked these against this target, so a path with many hits, or
# one a misbehaving process reads, is the first place to look for a wrong answer.
#
# provenance: default   stub for a path found by static analysis
#             expert    built-in list applied to every target
#             implicit  the config has no model for this op (poll says "ready")
# Terminal ioctls (isatty() and the like) are not counted.
# first/last are seconds since the run started. callers are sampled (hits 1, 2,
# 4, 8, ...), so a rare caller can be missing. If the run was killed, the last
# few samples can be missing too.
"""

mem = plugins.mem
syscalls = plugins.syscalls
osi = plugins.osi


# path_interesting() keeps absolute paths only under these prefixes, so the
# kernel can drop every other absolute path before it reaches the host.
KERNEL_PATH_PREFIXES = ("/dev/", "/proc/", "/sys/")


def path_interesting(path: str) -> bool:
    """Determines if a path is likely to be a good candidate for pseudofiles."""
    if "/pipe:[" in path:
        return False
    if "\\" in path:
        return False
    if path.startswith("/dev/") or path.startswith("/proc/") or path.startswith("/sys/"):
        return True
    return False


# MIPS and PowerPC number many terminal ioctls with type 't' (0x74) instead of
# 'T' (0x54). PPP uses 't' too (PPPIOCGFLAGS is _IOR('t', 90, int)), as do some
# other drivers, so these are whole command numbers, not a range. They are every
# 0x74 command in the arch's uapi asm/ioctls.h (same in 4.10 and 6.13, 32 and 64 bit).
MIPS_TTY_CMDS = frozenset({
    0x7400, 0x7401,                  # TIOCGETD, TIOCSETD
    0x7408, 0x7409, 0x740A,          # TIOCGETP, TIOCSETP, TIOCSETN
    0x740D, 0x740E,                  # TIOCEXCL, TIOCNXCL
    0x7416,                          # TIOCGSID
    0x741A, 0x741B, 0x741C, 0x741D,  # TIOCMSET, TIOCMBIS, TIOCMBIC, TIOCMGET
    0x7472, 0x7474, 0x7475,          # TIOCOUTQ, TIOCGLTC, TIOCSLTC
    0x80087467, 0x40087468,          # TIOCSWINSZ, TIOCGWINSZ
    0x80047476, 0x40047477,          # TIOCSPGRP, TIOCGPGRP
    0x80047478,                      # TIOCCONS
})
POWERPC_TTY_CMDS = frozenset({
    0x40067408, 0x80067409, 0x8006740A,  # TIOCGETP, TIOCSETP, TIOCSETN
    0x80067411, 0x40067412,              # TIOCSETC, TIOCGETC
    0x402C7413,                          # TCGETS
    0x802C7414, 0x802C7415, 0x802C7416,  # TCSETS, TCSETSW, TCSETSF
    0x40147417,                          # TCGETA
    0x80147418, 0x80147419, 0x8014741C,  # TCSETA, TCSETAW, TCSETAF
    0x2000741D, 0x2000741E, 0x2000741F,  # TCSBRK, TCXONC, TCFLSH
    0x80087467, 0x40087468,              # TIOCSWINSZ, TIOCGWINSZ
    0x2000746E, 0x2000746F,              # TIOCSTART, TIOCSTOP
    0x40047473,                          # TIOCOUTQ
    0x40067474, 0x80067475,              # TIOCGLTC, TIOCSLTC
    0x80047476, 0x40047477,              # TIOCSPGRP, TIOCGPGRP
})


# TCGETS2, TCSETS2, TCSETSW2, TCSETSF2: newer libcs use them where older ones use
# TCGETS and TCSETS*. They have type 'T' but hold a size and a direction as well.
# Whole numbers again: TUNSETIFF and the sound timer's ioctls have type 'T' too.
# PowerPC has no such commands.
MIPS_TERMIOS2_CMDS = frozenset({0x4030542A, 0x8030542B, 0x8030542C, 0x8030542D})
TERMIOS2_CMDS = frozenset({0x802C542A, 0x402C542B, 0x402C542C, 0x402C542D})


def arch_tty_cmds(arch: str) -> frozenset:
    """Terminal ioctls outside 0x5400-0x54ff on a config arch name."""
    if arch.startswith("mips"):
        return MIPS_TTY_CMDS | MIPS_TERMIOS2_CMDS
    if arch.startswith("powerpc"):
        return POWERPC_TTY_CMDS
    return TERMIOS2_CMDS


# The arch_tty_cmds() programs try on every stdio stream: TIOCGWINSZ (ls, and
# isatty() in some libcs), and PowerPC's TCGETS and MIPS's TCGETS2 (isatty() in
# the others). Not the other arches' TCGETS2: its top bit is set, so a 32-bit
# kernel takes it for a negative number and a range can't leave it out.
COMMON_TTY_CMDS = frozenset({0x40087468, 0x402C7413, 0x4030542A})


def ignore_cmd(ioctl: int, arch: str = "") -> bool:
    """Ignore TTY ioctls, see ioctls.h for T*, TC*, and TIO* ioctls."""
    # A 64-bit guest's register can hold the 32-bit command sign-extended.
    ioctl &= 0xFFFFFFFF
    return 0x5400 <= ioctl <= 0x54FF or ioctl in arch_tty_cmds(arch)


SYSCTL_ROOT = "/proc/sys/"
# The kernel makes these directories, one per network interface, and interface
# names can contain dots (eth0.1).
SYSCTL_INTERFACE_DIR = re.compile(r"net/(?:ipv4|ipv6|mpls)/(?:conf|neigh)/[^/]+")
# Shell pattern characters, left in a path when the pattern matched nothing
SHELL_PATTERN = re.compile(r"[*?]|\[[^/\]]+\]")
PROCESS_PATH = re.compile(r"/proc/(?:PID|self|thread-self)(?:/|$)")
# The kernel always provides these, and scripts rely on what they do
STANDARD_DEVICES = frozenset({"/dev/null", "/dev/zero", "/dev/full", "/dev/tty"})


# Always directories. Not here: names that can be a file as well, such as
# /sys/class/gpio/export next to /sys/class/gpio/gpio1.
SYSFS_DIRECTORY = re.compile(
    r"/sys/(?:(?:class|bus|block|module|fs|devices)/[^/]+"
    r"|class/net/(?!bonding_masters$)[^/]+"
    r"|bus/[^/]+/(?:devices|drivers)(?:/[^/]+)?"
    r"|module/[^/]+/parameters"
    r"|devices/(?:platform|system|virtual)/[^/]+"
    r"|devices/virtual/[^/]+/[^/]+)")


def o_directory(arch: str) -> int:
    """O_DIRECTORY for a config arch name. What it is elsewhere is O_DIRECT here."""
    return 0o40000 if arch.startswith(("arm", "aarch64", "powerpc")) else 0o200000


def parent_dirs(paths) -> set:
    """Every directory above these paths."""
    parents = set()
    for path in paths:
        while (path := posixpath.dirname(path)) not in parents and path != "/":
            parents.add(path)
    return parents


def is_sysctl_key(path: str) -> bool:
    """
    Whether a /proc/sys path still has sysctl's own syntax in it: a dotted key
    (net.ipv4.ip_forward, net/ipv4.ip_forward) or a setting (ip_forward=1). The
    dots of an interface's directory (net/ipv4/conf/eth0.1/forwarding) are part
    of a real name and don't count. As the last component they do: there is a
    directory there, not a file, and sysctl tries conf/default.arp_ignore too.
    """
    if not path.startswith(SYSCTL_ROOT):
        return False
    name = path[len(SYSCTL_ROOT):]
    return "=" in name or "." in re.sub(SYSCTL_INTERFACE_DIR.pattern + "/", "", name, count=1)


def is_sysctl_probe(syscall: str, filename: str, path: str) -> bool:
    """
    Whether this failure is BusyBox `sysctl` working out where a key's dots are
    slashes. From inside /proc/sys it calls access() on "net.ipv4.ip_forward",
    "net.ipv4", ... and expects most to fail. Old versions also stat() the result
    with the value still on it ("net/ipv4/ip_forward=1"). It then opens the file
    it settled on, so a sysctl that is really missing still fails in open().
    """
    if filename.startswith("/") or not is_sysctl_key(path):
        return False
    return "access" in syscall or ("stat" in syscall and "=" in filename)


def model_would_not_help(path: str, sysctl_keys) -> bool:
    """
    Whether a model at this path can't work or breaks the guest, so none should
    be suggested. `sysctl_keys` are the is_sysctl_key() paths the guest tried.
    """
    if path in STANDARD_DEVICES or PROCESS_PATH.match(path) or SHELL_PATTERN.search(path):
        return True
    if not path.startswith(SYSCTL_ROOT):
        return False
    name = path[len(SYSCTL_ROOT):]
    return (
        # A file with this name makes BusyBox sysctl stop at the wrong prefix
        is_sysctl_key(path)
        # sysctl tried this as the directory of a longer key (net/netfilter in
        # net.netfilter.nf_conntrack_max)
        or any(key.startswith(path + ".") for key in sysctl_keys)
        # A directory the kernel makes when the interface appears
        or SYSCTL_INTERFACE_DIR.fullmatch(name) is not None
        # A mounted filesystem: the sysctl plugin refuses models in it
        or name.startswith("fs/binfmt_misc/")
    )


def ignore_ioctl_path(path: str) -> bool:
    """Filter out ioctl paths that are irrelevant to rehosting."""
    if path.startswith("/firmadyne/libnvram"):
        return True
    if path.startswith("/proc/"):
        return True
    if path.startswith("socket:"):
        return True
    if "/pipe:[" in path:
        return True
    return False


def get_total_counts(d) -> int:
    """Get the sum of all "count" values in a nested dictionary."""
    return (
        (d["count"] if "count" in d else sum(map(get_total_counts, d.values())))
        if isinstance(d, dict) else 0
    )


def sort_file_failures(d):
    """Recursively sorts the file failures dictionary by total event count."""
    return (
        dict(
            sorted(
                ((k, sort_file_failures(v)) for k, v in d.items()),
                key=lambda pair: get_total_counts(pair[1]),
                reverse=True,
            )
        )
        if isinstance(d, dict) else d
    )


def open_access_intents(flags: int) -> set:
    """Map open(2) flags to the access intents implied by O_ACCMODE."""
    acc = flags & O_ACCMODE
    if acc == O_WRONLY:
        return {"write"}
    if acc == O_RDWR:
        return {"read", "write"}
    return {"read"}


def load_crashes(path: str):
    """
    Parse the crashes plugin's crashes.yaml into join keys.

    Returns (pairs, names): the set of (proc, pid) tuples and the set of proc
    names that crashed. Tolerates a missing/empty file (this plugin may run
    without crash tracking) and both the `{crashes: [...]}` dict and a bare
    list of records.
    """
    pairs, names = set(), set()
    try:
        with open(path) as f:
            data = yaml.safe_load(f)
    except FileNotFoundError:
        return pairs, names
    if isinstance(data, dict):
        data = data.get("crashes")
    if not isinstance(data, list):
        return pairs, names
    for crash in data:
        if not isinstance(crash, dict) or "proc" not in crash:
            continue
        names.add(crash["proc"])
        if isinstance(crash.get("pid"), int):
            pairs.add((crash["proc"], crash["pid"]))
    return pairs, names


def count_crashing_callers(callers: set, crash_pairs: set, crash_names: set):
    """
    Distinct callers of a path that later crashed, as (exact, by_name):
    callers whose (proc, pid) matches a crash record, and callers matching a
    crashed proc name only (pid recycled between the access and the fault).
    Reported and weighted separately -- a name-only match is a much weaker
    signal.
    """
    exact = by_name = 0
    for name, pid in callers:
        if (name, pid) in crash_pairs:
            exact += 1
        elif name in crash_names:
            by_name += 1
    return exact, by_name


def impact_score(impact: dict) -> int:
    return (
        impact["crashing_callers"] * SCORE_CRASHING_CALLER
        + impact["crashing_callers_by_name"] * SCORE_CRASHING_BY_NAME
        + impact["distinct_callers"] * SCORE_DISTINCT_CALLER
        + impact["hits"]
    )


def suggest_models(events: dict, intents: set) -> dict:
    """
    Heuristic starting model for a failing path, shaped as a valid
    `pseudofiles:` value so it pastes straight into a config.

    - open/stat ENOENT with read intent (or unknown intent) -> read: zero.
      The failure happens at open time, before any read size is observable,
      so small vs. large reads can't be distinguished here; `zero` (a
      one-byte "0" then EOF) is the safe default and the file header points
      users at const_buf when real contents matter.
    - open ENOENT with write intent -> write: discard.
    - ioctl ENOTTY -> catch-all return_const 0.
    """
    suggest = {}
    if "open" in events:
        if not intents or "read" in intents:
            suggest["read"] = {"model": "zero"}
        if "write" in intents:
            suggest["write"] = {"model": "discard"}
    if "ioctl" in events:
        suggest["ioctl"] = {"*": {"model": "return_const", "val": 0}}
    return suggest


class PseudofileTracker(Plugin):
    """
    Passively tracks missing file access and outputs telemetry logs.
    """

    class Args(PluginArgs):
        logging: Optional[Union[str, List[str]]] = Field(
            default=None,
            description="Which telemetry to log: 'all', 'missing', and/or 'modeled'. Defaults to 'all' when unset.",
        )
        kernel_path_filter: bool = Field(
            default=True,
            description=(
                "Filter -ENOENT path syscalls in the kernel: only paths under /dev/, /proc/ or "
                "/sys/, and relative paths (resolved here), reach the host. The output is the "
                "same as without it. Needs an igloo driver with the STR_NOT_STARTSWITH filter; "
                "with an older driver every -ENOENT goes to the host as before."
            ),
        )

    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.config = self.get_arg("conf")

        if self.get_arg_bool("verbose"):
            self.logger.setLevel(logging.DEBUG)

        self.logging_enabled = self.get_arg("logging")
        if self.logging_enabled is None:
            self.logging_enabled = "all"

        self.log_missing = "all" in self.logging_enabled or "missing" in self.logging_enabled
        self.log_modeled = "all" in self.logging_enabled or "modeled" in self.logging_enabled

        self.ENOENT = 2
        self.arch = ((self.config or {}).get("core") or {}).get("arch") or ""
        self.file_failures = {}
        self._entry_text = {}  # path -> (repr of its entry, that entry as YAML)
        self.start_time = time.time()
        self.default_answers = {}  # (path, op, cmd or None) -> record
        self._next_defaults_dump = 0.0
        self.sysctl_keys = set()  # every is_sysctl_key() path, reported or not
        self.o_directory = o_directory(self.arch)

        # 1. Output the Models File
        if self.log_modeled and self.config and "pseudofiles" in self.config:
            with open(pjoin(self.outdir, outfile_models), "w") as f:
                yaml.dump(self.config["pseudofiles"], f, sort_keys=False)
                self.logger.debug(f"Dumped pseudofile config models to {outfile_models}")

        # 2. Subscribe to Failure Events
        if self.log_missing:
            self.dump_results()  # Clear/initialize the failures log
            self.dump_default_answers()
            self._register_syscall_handlers()

    def _resolve_absolute_path(self, dfd, filename):
        """Resolves relative filenames to absolute paths using OSI."""
        if filename.startswith("/"):
            return filename

        try:
            if not hasattr(plugins, "osi"):
                return filename

            base_dir = yield from osi.get_fd_name(dfd)
            if base_dir:
                return posixpath.normpath(posixpath.join(base_dir, filename))

        except Exception as e:
            self.logger.debug(f"Failed to resolve relative path '{filename}' with dfd {dfd}: {e}")

        return filename

    def _path_filters(self) -> list:
        """
        Filters for the path argument, one per hook to register on each path
        syscall (None: one unfiltered hook).

        An absolute path reaches path_interesting() unchanged, so the kernel
        can drop absolute paths outside KERNEL_PATH_PREFIXES. A relative path
        must be resolved against its dfd here first, so every path that does
        not start with "/" is sent as well. The filters are disjoint, so each
        -ENOENT reaches at most one hook, and every one the tracker would
        record still arrives.
        """
        if not self.get_arg_bool("kernel_path_filter", default=True):
            return [None]
        if not ValueFilter.string_not_startswith_supported():
            self.logger.debug("igloo driver has no STR_NOT_STARTSWITH filter: "
                              "every -ENOENT goes to the host")
            return [None]
        return ([ValueFilter.string_startswith(p) for p in KERNEL_PATH_PREFIXES]
                + [ValueFilter.string_not_startswith("/")])

    def _nested_syscalls(self) -> frozenset:
        """
        The path syscalls whose failure another hook here reports as well.
        Before 4.17 the kernel's sys_access() was a call to sys_faccessat(), and
        so on: one access() reached both hooks and was counted twice. The inner
        one also runs for the newer syscall, so it is the one to keep.
        """
        try:
            version = get_penguin_kernel_version(self.config or {"core": {}})
        except ValueError:
            return frozenset()  # unknown: rather twice than not at all
        if version and version < (4, 17):
            return frozenset({"sys_access", "sys_readlink", "sys_creat"})
        return frozenset()

    def _register_syscall_handlers(self):
        path_filters = self._path_filters()
        nested = self._nested_syscalls()

        # ---------------------------------------------------------
        # 1. Path at Arg 0 (e.g. sys_open, sys_stat)
        # ---------------------------------------------------------
        arg0_syscalls = [
            "sys_open", "sys_stat", "sys_lstat", "sys_access",
            "sys_stat64", "sys_lstat64", "sys_newstat", "sys_newlstat",
            "sys_readlink", "sys_old_stat", "sys_old_lstat", "sys_creat"
        ]
        for sc in arg0_syscalls:
            if sc in nested:
                continue
            for path_filter in path_filters:
                syscalls.syscall(
                    sc, on_return=True,
                    arg_filters=[path_filter] if path_filter else None,
                    retval_filter=ValueFilter.exact(-self.ENOENT)
                )(self._handle_enoent_arg0)

        # ---------------------------------------------------------
        # 2. Path at Arg 1 (e.g. sys_openat, sys_statx)
        # ---------------------------------------------------------
        arg1_syscalls = [
            "sys_openat", "sys_openat2", "sys_newfstatat",
            "sys_faccessat", "sys_faccessat2", "sys_statx", "sys_readlinkat",
            "sys_fstatat64", "sys_fstatat"
        ]
        for sc in arg1_syscalls:
            for path_filter in path_filters:
                syscalls.syscall(
                    sc, on_return=True,
                    arg_filters=[None, path_filter] if path_filter else None,
                    retval_filter=ValueFilter.exact(-self.ENOENT)
                )(self._handle_enoent_arg1)

        # ---------------------------------------------------------
        # 3. sys_ioctl
        # ---------------------------------------------------------
        # Only "sys_ioctl" is needed because the C proxy's normalize_syscall_name
        # transparently folds "compat_sys_ioctl" into the same hash bucket!
        # TTY ioctls are dropped by ignore_cmd() anyway, and they are most of
        # the -ENOTTYs: libc's isatty() (TCGETS) on every stdio stream that
        # isn't a tty. Keep them in the guest: one hook below 0x5400-0x54ff,
        # one above, split again at the arch's own common ones. Its rare ones
        # are left to ignore_cmd(), to not add a hook for each. (The kernel
        # compares the command as a signed long, so a 32-bit command with the
        # top bit set lands in the "below" hook: still delivered, never dropped.)
        cmd_filters = [ValueFilter.less(0x5400)]
        above = 0x54FF
        for cmd in sorted(arch_tty_cmds(self.arch) & COMMON_TTY_CMDS):
            cmd_filters.append(ValueFilter.range(above + 1, cmd - 1))
            above = cmd
        cmd_filters.append(ValueFilter.greater(above))
        for cmd_filter in cmd_filters:
            syscalls.syscall(
                "sys_ioctl", on_return=True,
                arg_filters=[None, cmd_filter],
                retval_filter=ValueFilter.exact(-25)  # -ENOTTY
            )(self._handle_ioctl_enotty)

    # --- Handlers ---

    def _handle_enoent_arg0(self, regs, proto, syscall, filename_ptr, *args):
        """Triggered when arg0 syscalls fail with -ENOENT."""
        fd = self.panda.from_unsigned_guest(syscall.retval)
        if fd == -self.ENOENT:
            filename = yield from mem.read_str(filename_ptr)
            if filename:
                path = yield from self._resolve_absolute_path(AT_FDCWD, filename)
                yield from self._log_open_failure(proto, path, args, filename)

    def _handle_enoent_arg1(self, regs, proto, syscall, dfd_raw, filename_ptr, *args):
        """Triggered when arg1 syscalls fail with -ENOENT."""
        fd = self.panda.from_unsigned_guest(syscall.retval)
        if fd == -self.ENOENT:
            # Cast dfd safely to a signed integer for AT_FDCWD
            dfd = self.panda.from_unsigned_guest(dfd_raw)
            filename = yield from mem.read_str(filename_ptr)
            if filename:
                path = yield from self._resolve_absolute_path(dfd, filename)
                yield from self._log_open_failure(proto, path, args, filename)

    def _handle_ioctl_enotty(self, regs, proto, syscall, fd_arg, cmd, arg):
        """Triggered when ioctl returns -ENOTTY (-25)."""
        ret = self.panda.from_unsigned_guest(syscall.retval)
        if ret == -25:
            path = yield from osi.get_fd_name(fd_arg)
            if not path or not path_interesting(path):
                return
            if ignore_ioctl_path(path) or ignore_cmd(cmd, self.arch):
                return
            caller = yield from self._get_caller()
            self.log_ioctl_failure(path, cmd, caller=caller)

    def _log_open_failure(self, proto, path, args, filename):
        """Filter, attribute, and record an -ENOENT path failure."""
        path = self._normalize_path(path)
        if path is None:
            return
        if is_sysctl_key(path):
            self.sysctl_keys.add(path)
            if is_sysctl_probe(proto.name, filename, path):
                return
        caller = yield from self._get_caller()
        if proto.name in ("sys_open", "sys_openat") and args and args[0] & self.o_directory:
            self._record_for(path)["directory"] = True
        self.centralized_log(path, "open", caller=caller,
                             intents=self._open_intents(proto, args))

    def _open_intents(self, proto, args) -> set:
        """Access intents from the failing syscall, when it exposes them."""
        if proto.name in ("sys_open", "sys_openat") and args:
            return open_access_intents(args[0])
        if proto.name == "sys_creat":
            return {"write"}
        # stat/access/readlink and openat2 carry no O_ACCMODE flags
        return set()

    def _get_caller(self):
        """Identify the current process as (name, pid) (one portal round-trip)."""
        try:
            proc = yield from osi.get_proc()
            if proc is not None:
                return (proc.name, proc.pid)
        except Exception as e:
            self.logger.debug(f"Failed to resolve calling process: {e}")
        return None

    def _is_tty_ioctl(self, op, cmd) -> bool:
        """Whether an access to a model is a terminal ioctl (see ignore_cmd)."""
        return op == "ioctl" and cmd is not None and ignore_cmd(cmd, self.arch)

    def record_default_hit(self, path, op, details=None):
        """Record that a synthesized default model actively served an access.

        Folds the hit into the same failures view as genuine -ENOENT/-ENOTTY
        failures (events default_read/default_write/default_ioctl), so an
        active default surfaces as "needs a real model". Called by the
        Pseudofiles plugin, already deduplicated per (op, cmd) at the model.
        """
        if not self.log_missing or self._is_tty_ioctl(op, (details or {}).get("cmd")):
            return
        path = self._normalize_path(path)
        if path is None:
            return
        event = f"default_{op}"
        self.centralized_log(path, event, event_details=details or None)
        self.logger.debug(f"Default model served {op} on {path} {details or ''}")
        self.dump_results()

    def count_default_answer(self, path, op, cmd=None, provenance="default"):
        """Portal generator: count one answer from a model Penguin chose.

        Runs on every such access, with the guest stopped. So it only asks the
        guest who is calling, and only writes the file, when the count reaches a
        power of two, and it spends at most about 5% of the time on writing:
        firmware that touches many nodes would otherwise rewrite a large file
        for each one. Terminal ioctls are left out, as they are of the failures.
        """
        if not self.log_missing or self._is_tty_ioctl(op, cmd):
            return
        now = round(time.time() - self.start_time, 3)
        rec = self.default_answers.setdefault((path, op, cmd), {
            "provenance": provenance, "count": 0, "first": now, "last": now,
            "callers": set()})
        rec["count"] += 1
        rec["last"] = now
        if rec["count"] & (rec["count"] - 1):
            return
        caller = yield from self._get_caller()
        if caller:
            rec["callers"].add(caller)
        start = time.monotonic()
        if start >= self._next_defaults_dump:
            self.dump_default_answers()
            end = time.monotonic()
            self._next_defaults_dump = end + 20 * (end - start)

    def dump_default_answers(self):
        """Write pseudofiles_defaults.yaml, most-used paths first."""
        if not self.outdir:
            return
        out = {}
        for (path, op, cmd), rec in list(self.default_answers.items()):
            entry = {**rec, "callers": [f"{n}:{p}" for n, p in sorted(rec["callers"])]}
            ops = out.setdefault(path, {})
            if cmd is None:
                ops[op] = entry
            else:
                ops.setdefault(op, {})[cmd] = entry
        out = dict(sorted(out.items(), key=lambda kv: get_total_counts(kv[1]), reverse=True))
        # Replace the file in one step, so a killed run leaves a whole one.
        dest = pjoin(self.outdir, outfile_defaults)
        with open(dest + ".tmp", "w") as f:
            f.write(defaults_header)
            f.write(yaml.dump(out, sort_keys=False))
        os.replace(dest + ".tmp", dest)

    # --- Telemetry & Logging Methods ---

    def _normalize_path(self, path):
        """Filter to pseudofile candidates; collapse PID paths to prevent log explosion."""
        if not path_interesting(path):
            return None
        return re.sub(r"/proc/\d+", "/proc/PID", path)

    def _record_for(self, path):
        return self.file_failures.setdefault(
            path, {"events": {}, "callers": set(), "intents": set(), "directory": False}
        )

    def centralized_log(self, path, event, caller=None, intents=None, event_details=None):
        record = self._record_for(path)

        first = event not in record["events"]
        ev = record["events"].setdefault(event, {"count": 0})
        ev["count"] += 1

        if caller:
            record["callers"].add(caller)
        if intents:
            record["intents"].update(intents)

        if event_details is not None:
            ev.setdefault("details", []).append(event_details)

        if first and self.log_missing:
            # Flush eagerly so results survive runs that never reach uninit
            # (SIGKILL, emulator crash) -- see rehosting/penguin#175.
            self.dump_results()

    def log_ioctl_failure(self, path, cmd, caller=None):
        record = self._record_for(path)
        ioctls = record["events"].setdefault("ioctl", {})

        first = cmd not in ioctls
        ioctls.setdefault(cmd, {"count": 0})["count"] += 1

        if caller:
            record["callers"].add(caller)

        if first:
            # Output intermediate results when a new missing IOCTL is detected
            if self.log_missing:
                self.dump_results()
            self.logger.debug(f"New ioctl failure observed: {cmd:x} on {path}")

    def _render_failures(self):
        """Shape internal state into the impact-ranked on-disk format."""
        # Re-read on every flush so crashes that happen after an access are
        # reflected in later dumps (and in the final one at uninit).
        crash_pairs, crash_names = load_crashes(pjoin(self.outdir, crashes_file))

        parents = parent_dirs(self.file_failures)
        rendered = {}
        for path, record in self.file_failures.items():
            events = sort_file_failures(record["events"])
            crashing, crashing_by_name = count_crashing_callers(
                record["callers"], crash_pairs, crash_names
            )
            impact = {
                "hits": get_total_counts(events),
                "distinct_callers": len(record["callers"]),
                "crashing_callers": crashing,
                "crashing_callers_by_name": crashing_by_name,
            }
            entry = {"impact": impact}
            if record["callers"]:
                entry["callers"] = [
                    f"{name}:{pid}" for name, pid in sorted(record["callers"])
                ]
            entry["events"] = events
            suggest = suggest_models(record["events"], record["intents"])
            directory = (record["directory"] or path in parents or path.endswith("/")
                         or SYSFS_DIRECTORY.fullmatch(path))
            if suggest and not directory and not model_would_not_help(path, self.sysctl_keys):
                entry["suggest"] = suggest
            rendered[path] = entry

        return dict(
            sorted(
                rendered.items(),
                key=lambda pair: impact_score(pair[1]["impact"]),
                reverse=True,
            )
        )

    def _failures_yaml(self, failures):
        """
        What yaml.dump(failures, sort_keys=False) returns, but only entries that
        changed since the last call are dumped again.

        We write the file for every new failure, with the guest stopped, and
        dumping all of it each time took most of the CPU time of a boot that
        tries a few hundred paths. (PyYAML's C dumper is not an option: it
        formats some unusual names differently, and fails on undecodable ones.)
        """
        if not failures:
            return yaml.dump(failures)
        parts = []
        for path, entry in failures.items():
            state = repr(entry)
            known = self._entry_text.get(path)
            if known is None or known[0] != state:
                known = self._entry_text[path] = (state, yaml.dump({path: entry}, sort_keys=False))
            parts.append(known[1])
        return "".join(parts)

    def dump_results(self):
        """Flushes the impact-ranked failures telemetry to disk."""
        if not self.outdir:
            return
        text = self._failures_yaml(self._render_failures())
        # PyYAML can't emit comments, so annotate the suggest keys post-hoc.
        text = re.sub(
            r"^(\s+suggest:)$",
            r"\1  # TODO: heuristic starting point -- verify before relying on it",
            text,
            flags=re.MULTILINE,
        )
        with open(pjoin(self.outdir, outfile_missing), "w") as f:
            f.write(failures_header)
            f.write(text)

    def uninit(self):
        """Plugin teardown logic ensures final metrics are written."""
        if self.log_missing:
            self.dump_results()
            self.dump_default_answers()
