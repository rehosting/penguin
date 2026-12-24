"""
Mount Tracker Plugin
====================

This module provides a passive tracker for mount attempts within a guest environment.
It is intended for use with the Penguin analysis framework and is implemented as a plugin.

Purpose
-------

- Tracks when the guest tries to mount filesystems.
- Records unsupported filesystem types (e.g., when mount returns EINVAL) to inform kernel support decisions.
- Logs attempts to mount missing devices.
- Can optionally fake mount successes for specific targets or all mounts, aiding in analysis and mitigation.
- Can optionally skip mounts on specific targets, so they never happen.
- Warns when the firmware mounts over a directory holding modeled pseudofiles or ``static_files``,
  which hides them from the firmware.

Usage
-----

The plugin can be configured with the following arguments:
- `outdir`: Output directory for logs.
- `fake_mounts`: List of mount targets to report as successful when the mount fails.
- `skip_mounts`: List of mount targets that are never mounted. The firmware is told the mount succeeded, and so
  is a later unmount. Every kind of mount on the target is skipped, including bind mounts and remounts.
- `all_succeed`: If set, all mount attempts are faked as successful. This also hides failures the firmware
  needs to know about, such as a bind mount it relies on. Prefer `fake_mounts`.
- `verbose`: Enables debug logging.

Example
-------

All mount attempts are logged to `mounts.csv` in the specified output directory. The file has no header.
The columns are source, target, filesystem type, the kernel's return value, and what the firmware saw:

- ``real``: the kernel's own result.
- ``faked``: the mount failed, and the firmware was told it succeeded.
- ``skipped``: the mount was not attempted, and the firmware was told it succeeded.
- ``exec``: seen on a `/bin/mount` command line, not at the system call. The return value is always -1.

Mounts that hide configured files are listed in `mounts_hidden.yaml`, which is only written if there are any.
A mount stays listed after the firmware unmounts it, which makes the files visible again. Files the firmware
copied into the new mount first are still listed, because only the mount itself is looked at.
Targets are compared as the firmware wrote them, so relative paths, symlinked paths and mounts made inside a
chroot are not resolved. Only the `mount` system call is seen, not `fsopen`/`move_mount`.

"""

import csv
from collections import Counter
from os.path import join as pjoin, normpath
from typing import List

import yaml
from pydantic import Field
from penguin import plugins, Plugin, PluginArgs

mount_log = "mounts.csv"
hidden_log = "mounts_hidden.yaml"

# mount(2) flags for calls that change an existing mount instead of adding one:
# MS_REMOUNT, and MS_UNBINDABLE, MS_PRIVATE, MS_SLAVE, MS_SHARED. The kernel
# checks them in the order MS_REMOUNT, MS_BIND, the rest.
MS_REMOUNT = 1 << 5
MS_BIND = 1 << 12
MS_PROPAGATION = (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20)

# Old mount tools put this in the top half of the flags; the kernel strips it.
MS_MGC_VAL = 0xC0ED0000
MS_MGC_MSK = 0xFFFF0000

# Mounting one of these at its usual place shows the same modeled files again.
SAME_FILES = {("/proc", "proc"), ("/sys", "sysfs"), ("/dev", "devtmpfs"), ("/dev/pts", "devpts")}

# Generated configs add this empty file. Most firmware mounts its own /var or
# /var/run over it, which is not worth a warning.
GENERATED_FILES = {"/var/run/nvramd.pid"}

# Paths named in one warning; mounts_hidden.yaml has them all.
MAX_WARN_PATHS = 10


def norm(path: str) -> str:
    """
    Clean up `.`, `..`, repeated and trailing slashes. `normpath` alone keeps
    exactly two leading slashes, as in the `//dev` a script gets from `$ROOT/dev`.
    """
    path = normpath(path)
    return "/" + path.lstrip("/") if path.startswith("/") else path


class MountTracker(Plugin):
    """
    MountTracker Plugin
    ===================

    Tracks and logs mount attempts in the guest.

    Attributes
    ----------
    outdir : str
        Output directory for logs.
    mounts : set of tuple
        Set of (source, target, fs_type, retval, result) tuples already logged.
    fake_mounts : set of str
        Mount targets to fake as successful.
    skip_mounts : set of str
        Mount targets that are never mounted.
    all_succeed : bool
        If True, all mount attempts are faked as successful.

    Behavior
    --------
    - Subscribes to exec events to detect `/bin/mount` invocations.
    - Hooks the mount syscall return to log and optionally fake mount results.
    - Hooks the mount and umount syscall entries to skip mounts, only if `skip_mounts` is set.
    """

    class Args(PluginArgs):
        fake_mounts: List[str] = Field(
            default=[], description="Mount targets to fake as successful."
        )
        skip_mounts: List[str] = Field(
            default=[],
            description="Mount targets that are never mounted. The firmware "
            "is told the mount succeeded.",
        )
        all_succeed: bool = Field(
            default=False, description="If true, fake all mount attempts as successful."
        )
        verbose: bool = Field(
            default=False, description="Enable debug logging."
        )

    def __init__(self):
        """
        Initialize the MountTracker plugin.

        Reads configuration arguments, subscribes to exec events and mount syscall returns, sets up logging and internal state.

        Returns
        -------
        None
        """
        self.outdir = self.get_arg("outdir")
        # Use the Execs plugin interface for exec events
        plugins.subscribe(plugins.Execs, "exec_event", self.find_mount)
        self.mounts = set()
        self.fake_mounts = {norm(t) for t in self.get_arg("fake_mounts") or []}
        self.all_succeed = self.get_arg("all_succeed") or False
        if self.get_arg_bool("verbose"):
            self.logger.setLevel("DEBUG")

        self.skip_mounts = {norm(t) for t in self.get_arg("skip_mounts") or []}
        self.skipped = Counter()  # skipped mounts the firmware has not unmounted yet
        self.configured_paths = self._configured_paths()
        self.hidden = {}

        if self.skip_mounts:
            plugins.syscalls.syscall("on_sys_mount_enter")(self.pre_mount)
            plugins.syscalls.syscall("on_sys_umount_enter")(self.pre_umount)
        plugins.syscalls.syscall("on_sys_mount_return")(self.post_mount)

    def _configured_paths(self) -> list:
        """
        Paths from the config that a mount over their directory would hide.
        Directories don't count: generated configs add empty ones such as
        /tmp/var, and nearly all firmware mounts a tmpfs over those.
        """
        conf = self.get_arg("conf") or {}
        paths = set(conf.get("pseudofiles") or {})
        for path, action in (conf.get("static_files") or {}).items():
            if action.get("type") not in ("delete", "dir"):
                paths.add(path)
        return sorted(p for p in paths - GENERATED_FILES if not p.startswith("/igloo/"))

    def pre_mount(self, regs, proto, syscall, source, target, fs_type, flags, data):
        """
        Coroutine callback for the mount syscall entry. Skips mounts on the
        `skip_mounts` targets and reports success to the guest.
        """
        target_str = yield from plugins.mem.read_str(target)
        if not target_str or norm(target_str) not in self.skip_mounts:
            return
        source_str = yield from plugins.mem.read_str(source)
        fs_type_str = yield from plugins.mem.read_str(fs_type)
        syscall.skip_syscall = True
        syscall.retval = 0
        if self.adds_mount(flags):
            self.skipped[norm(target_str)] += 1
        self.log_mount(0, {
            "source": source_str,
            "target": target_str,
            "fs_type": fs_type_str,
        }, "skipped")

    def pre_umount(self, regs, proto, syscall, target, flags):
        """
        Coroutine callback for the umount syscall entry. Unmounting a skipped
        mount succeeds too. Left to the kernel, it would fail, or remove
        whatever was mounted there before, such as Penguin's own /dev.
        """
        target_str = yield from plugins.mem.read_str(target)
        if not target_str or not self.skipped[norm(target_str)]:
            return
        self.skipped[norm(target_str)] -= 1
        syscall.skip_syscall = True
        syscall.retval = 0
        self.logger.debug(f"Skipped umount of {target_str}, whose mount was skipped")

    @staticmethod
    def adds_mount(flags: int) -> bool:
        """
        Whether mount(2) flags add a mount, instead of changing an existing one.
        """
        if flags & MS_MGC_MSK == MS_MGC_VAL:
            flags &= ~MS_MGC_MSK
        if flags & MS_REMOUNT:
            return False
        return bool(flags & MS_BIND) or not flags & MS_PROPAGATION

    @staticmethod
    def shows_same_files(source: str, target: str, fs_type: str, flags: int, options: str) -> bool:
        """
        Whether a new mount on `target` still shows the files that were there:
        a second /proc, a directory bound to itself, or an overlay on top of it.
        """
        if flags & MS_BIND:
            return norm(source) == target
        if fs_type in ("overlay", "overlayfs"):
            for opt in options.split(","):
                key, _, value = opt.partition("=")
                if key in ("lowerdir", "upperdir") and target in map(norm, value.split(":")):
                    return True
        return (target, fs_type) in SAME_FILES

    def check_hidden(self, results: dict, flags: int, options: str) -> None:
        """
        Warn, once per target, if a mount that just succeeded hides configured
        files.
        """
        target = results["target"]
        if not self.adds_mount(flags) or not target.startswith("/"):
            return
        target = norm(target)
        # A mount on / does not change what already running processes see.
        if target == "/" or target in self.hidden:
            return
        if self.shows_same_files(results["source"], target, results["fs_type"], flags, options):
            return
        paths = [p for p in self.configured_paths if p.startswith(target + "/")]
        if not paths:
            return
        self.hidden[target] = {
            "source": results["source"],
            "fs_type": results["fs_type"],
            "paths": paths,
        }
        shown = ", ".join(paths[:MAX_WARN_PATHS])
        if len(paths) > MAX_WARN_PATHS:
            shown += f" and {len(paths) - MAX_WARN_PATHS} more"
        self.logger.warning(
            f"Firmware mounted {results['fs_type'] or results['source']} over {target}, "
            f"hiding {len(paths)} configured file(s): {shown}. See {hidden_log}. "
            "If the firmware needs them, consider the mount plugin's skip_mounts.")
        with open(pjoin(self.outdir, hidden_log), "w") as f:
            yaml.safe_dump(self.hidden, f, sort_keys=False)

    def post_mount(self, regs, proto, syscall, source, target, fs_type, flags, data):
        """
        Coroutine callback for the mount syscall return.

        Reads the mount arguments from memory, logs the attempt, and optionally fakes the result.

        Parameters
        ----------
        regs : object
            Register state
        proto : object
            Protocol context (opaque, framework-specific)
        syscall : object
            Syscall context, with `.retval` for return value
        source : int
            Pointer to source device string
        target : int
            Pointer to mount target string
        fs_type : int
            Pointer to filesystem type string
        flags : int
            Mount flags
        data : int
            Pointer to mount data

        Returns
        -------
        None
        """
        source_str = yield from plugins.mem.read_str(source)
        target_str = yield from plugins.mem.read_str(target)
        if target_str and norm(target_str) in self.skip_mounts:
            return  # pre_mount handled it; this hook runs for skipped calls too
        fs_type_str = yield from plugins.mem.read_str(fs_type)
        results = {
            "source": source_str,
            "target": target_str,
            "fs_type": fs_type_str,
        }

        retval = syscall.retval
        fake = False
        if retval == -16:  # EBUSY
            # Already mounted - we could perhaps use this info to drop the mount from our init script?
            # Just pretend it was a success
            fake = True

        elif retval < 0:
            if target_str and norm(target_str) in self.fake_mounts:
                self.logger.debug(f"Fake mount: {results['target']}")
                fake = True

        if self.all_succeed and retval < 0:
            # Always pretend it was a success?
            fake = True

        self.log_mount(retval, results, "faked" if fake else "real")
        if fake:
            syscall.retval = 0
        elif retval == 0:
            options = ""
            if fs_type_str.startswith("overlay"):  # others may pass binary data
                options = yield from plugins.mem.read_str(data)
            self.check_hidden(results, flags, options)

    def find_mount(self, event: dict) -> None:
        """
        Detects `/bin/mount` invocations from exec events and logs them.

        Parameters
        ----------
        event : dict
            Exec event dictionary, expected to have 'procname' and 'argv' keys.

        Returns
        -------
        None
        """
        fname = event.get('procname', None)
        argv = event.get('argv', [])
        if fname == "/bin/mount":
            argc = len(argv)
            if argc >= 5 and argv[0] == "mount" and argv[1] == "-t":
                results = {
                    "source": argv[3],
                    "target": argv[4],
                    "fs_type": argv[2],
                }
                self.log_mount(-1, results, "exec")

    def log_mount(self, retval: int, results: dict, result: str) -> None:
        """
        Logs a mount attempt to the output CSV file if not already logged.

        Parameters
        ----------
        retval : int
            Return value of the mount syscall or -1 for exec events.
        results : dict
            Dictionary with keys 'source', 'target', 'fs_type'.
        result : str
            What the firmware saw: 'real', 'faked', 'skipped' or 'exec'.

        Returns
        -------
        None
        """
        src = results["source"]
        tgt = results["target"]
        fs = results["fs_type"]

        if (src, tgt, fs, retval, result) not in self.mounts:
            self.mounts.add((src, tgt, fs, retval, result))
            with open(pjoin(self.outdir, mount_log), "a", newline="") as f:
                csv.writer(f, lineterminator="\n").writerow([src, tgt, fs, retval, result])
            self.logger.debug(
                f"Mount returns {retval} ({result}) for: mount -t {fs} {src} {tgt}")
