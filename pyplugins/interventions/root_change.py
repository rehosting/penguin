"""
Root Change Plugin
==================

Keeps ``/igloo`` in place when the firmware changes its root filesystem.

Some firmware starts on one root, builds another (an overlay in RAM, a second
partition) and moves to it with ``pivot_root``, or has its first process
``chroot`` into it. Penguin's ``/igloo`` stays behind on the old root. At best the
new root holds a copy of it without the mounted parts, so configured NVRAM values
look unset; at worst it holds nothing, and ``lib_inject`` can't be loaded.

Just before the change, this plugin mounts ``/igloo`` in the new root as well.

A ``chroot`` by any other process is left alone: that is a daemon locking itself
in, and its directory is the firmware's to clean up.
"""

from penguin import Plugin, plugins

SH = "/igloo/utils/sh"

# $1: the caller, $2: the new root as the caller names it.
# The firmware has often moved /proc to the new root already, so this mounts its
# own. "PID/root/." and "PID/cwd/." there lead through the caller's directories.
SCRIPT = """
B=/igloo/utils/busybox
P=/igloo/.root_change
$B mkdir -p $P && $B mount -t proc proc $P || exit 1
if [ "$($B readlink $P/$1/ns/mnt)" != "$($B readlink $P/self/ns/mnt)" ]; then
  # The caller has its own mounts: run this again among those
  $B nsenter --mount=$P/$1/ns/mnt /igloo/utils/sh -c "$SCRIPT" root_change "$1" "$2"
  status=$?
  $B umount $P
  exit $status
fi
case "$2" in
  /*) cd "$P/$1/root$2" ;;
  *) cd "$P/$1/cwd/$2" ;;
esac
found=$?
[ $found = 0 ] && new=$($B pwd -P)
cd /
$B umount $P
[ $found = 0 ] || exit 0                        # the firmware's call fails too
[ "$new" = / ] && exit 0
# Already there, with the values? (A bind mount of / has /igloo, but not what is mounted in it.)
[ "$new/igloo/libnvram_tmpfs" -ef /igloo/libnvram_tmpfs ] && exit 0
$B mkdir -p "$new/igloo" && $B mount --rbind /igloo "$new/igloo"
"""


class RootChange(Plugin):
    def __init__(self):
        plugins.syscalls.syscall("on_sys_pivot_root_enter")(self.pivot_root)
        plugins.syscalls.syscall("on_sys_chroot_enter")(self.chroot)

    def pivot_root(self, regs, proto, syscall, new_root, put_old):
        yield from self.follow("pivot_root", new_root)

    def chroot(self, regs, proto, syscall, filename):
        proc = yield from plugins.osi.get_proc()
        if proc and proc.pid == 1:
            yield from self.follow("chroot", filename, proc)

    def follow(self, call, path, proc=None):
        proc = proc or (yield from plugins.osi.get_proc())
        path = yield from plugins.mem.read_str(path)
        if not proc or not path:
            return
        status = yield from plugins.fs.exec_program(
            exe_path=SH, argv=[SH, "-c", SCRIPT, "root_change", str(proc.pid), path],
            envp={"PATH": "/igloo/utils", "SCRIPT": SCRIPT}, wait=True)
        if status:
            self.logger.warning(
                f"{call}({path!r}): could not mount /igloo in the new root (status {status}). "
                "Configured NVRAM values and lib_inject may be missing from here on")
        else:
            self.logger.info(f"{call}({path!r}): /igloo is available in the new root")
