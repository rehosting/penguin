"""
Find potential init scripts and binaries in the extracted filesystem.
"""

import os
import re
import stat

from penguin import getColoredLogger
from penguin.init_plugin import InitPlugin, cached_analysis

logger = getColoredLogger("penguin.init.init_finder")

_EXEC_BITS = stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH

# "start" as a whole word in the name: rc.start, rc_start, start, start.sh.
# Not restart, startup or other words that merely contain it.
_START_WORD = re.compile(r"(^|[\W_])start([\W_]|$)")
# Helpers that have "start" as a word but are never an init.
_START_HELPERS = ("start-stop-daemon",)


def _start_only(rel: str) -> bool:
    """True if a candidate's name matched only through the word "start"."""
    name = rel.split("/")[-1]
    return "init" not in name and "rcS" not in name


def _resolve_in_root(fsroot: str, rel: str) -> str | None:
    """
    Resolve ``rel`` (a path inside the extracted filesystem) to a host path the
    way the guest kernel would, with ``fsroot`` as "/". Every component is
    resolved here, so a symlink anywhere on the path (a directory link such as
    ``bin -> /usr/bin`` included) is followed inside ``fsroot``, never on the
    host: an absolute target starts again at ``fsroot``, and ".." stops at
    ``fsroot`` as it stops at "/" in the guest. The returned path contains no
    symlinks. Returns None for a missing path or a symlink loop.
    """
    resolved: list[str] = []
    todo = [c for c in rel.split("/") if c]
    links = 0
    while todo:
        comp = todo.pop(0)
        if comp == ".":
            continue
        if comp == "..":
            if resolved:
                resolved.pop()
            continue
        full = os.path.join(fsroot, *resolved, comp)
        if os.path.islink(full):
            links += 1
            if links > 40:          # the kernel's limit (ELOOP)
                return None
            target = os.readlink(full)
            if target.startswith("/"):
                resolved = []
            todo = [c for c in target.split("/") if c] + todo
            continue
        if not os.path.lexists(full):
            return None
        resolved.append(comp)
    return os.path.join(fsroot, *resolved)


def _is_executable_in_root(fsroot: str, rel: str) -> bool:
    """True if ``rel`` is (or links, within ``fsroot``, to) an executable file."""
    full = _resolve_in_root(fsroot, rel)
    if full is None or not os.path.isfile(full):
        return False
    return bool(os.stat(full).st_mode & _EXEC_BITS)


class InitFinder(InitPlugin):
    '''
    Find potential init scripts and binaries in an extracted filesystem.
    '''
    @cached_analysis
    def inits(self) -> list[str]:
        '''
        Search the filesystem for binaries that might be init scripts.

        :return: Sorted list of init script paths.
        '''
        filesystem_root_path = str(self.ctx.extracted_fs)
        inits = []

        # Find potential init scripts among the indexed files. Cheap name
        # prefilter (superset of _is_init_script's name conditions) so we only
        # stat the few candidates.
        for entry in self.ctx.file_index.entries:
            if not any(x in entry.name for x in ("init", "start", "rcS")):
                continue
            if self._is_init_script(entry.path, filesystem_root_path):
                inits.append(entry.rel)

        # Sort inits by length, shortest to longest.
        inits.sort(key=lambda x: len(x))

        # Deprecated: kernel_inits. Filesystem extraction could try analyzing kernel binary
        # to find init argument built into the kernel. We do not currently do this or have a
        # way to pass this information through
        '''
        # Examine `init.txt` in the output directory, if it exists.
        kernel_inits = []
        try:
            with open(os.path.join(output_dir, "init.txt"), "r") as f:
                kernel_inits = [x.strip() for x in f.readlines()]
            os.remove(os.path.join(output_dir, "init.txt"))
        except FileNotFoundError:
            # No `init.txt`, it's okay.
            pass

        if kernel_inits:
            # Combine `kernel_inits` with `inits`, prioritizing `kernel_inits`.
            common_inits = [x for x in kernel_inits if x in inits]
            only_fs_inits = [x for x in inits if x not in common_inits]
            common_inits.sort(key=lambda x: len(x))
            only_fs_inits.sort(key=lambda x: len(x))
            inits = common_inits + only_fs_inits
        '''

        # Names that matched only through the word "start" (rc.start, start.sh,
        # /bin/start) are a fallback: a short start helper must not outrank a
        # real init such as /usr/sbin/sysinit, so they go after every
        # init/rcS-named candidate (the sort is stable, so each group stays
        # shortest first).
        inits.sort(key=_start_only)

        # Now rank our init options, using the same ranking as Firmadyne/Firmae where
        # a few specific inits are prioritized, then fallback to others

        target_inits = ["preinit", "init", "rcS"]
        # If any of these are in our init list, move them to the front
        # but maintain this order (i.e., preinit goes before /init so loop backwards)
        for potential in target_inits[::-1]:
            try:
                idx = [x.split("/")[-1] for x in inits].index(potential)
            except ValueError:
                # No match
                continue
            # Move to front
            match = inits.pop(idx)
            inits.insert(0, match)

        # Remove entries longer than 32 characters.
        inits = [i for i in inits if len(i) <= 32]

        # Final pass to ensure all inits are executable, resolving symlinks
        # inside the extracted filesystem rather than on the host.
        inits = [i for i in inits if _is_executable_in_root(filesystem_root_path, i)]

        return inits

    def static_result(self) -> list[str]:
        return self.inits

    @staticmethod
    def _is_init_script(filepath: str, fsroot: str) -> bool:
        '''
        Determine if a file is a potential init script.

        :param filepath: Path to file.
        :param fsroot: Filesystem root.
        :return: True if file is a potential init script.
        '''
        if filepath.startswith("./igloo"):
            return False

        if not os.path.isfile(filepath) and not os.path.islink(filepath):
            return False

        name = os.path.basename(filepath)
        if any([x in name for x in ["init", "start"]]) and not any(
            [x in name for x in ["inittab", "telinit", "initd"]]
        ):
            # If 'start' is in the name, it must be the word "start" (rc.start,
            # start.sh), not part of "restart" or "startup".
            if "start" in name and (not _START_WORD.search(name) or name in _START_HELPERS):
                return False

            # Handle symlinks: make sure the link target exists, resolving
            # inside the firmware root (not on the host).
            if os.path.islink(filepath):
                if _resolve_in_root(fsroot, os.path.relpath(filepath, fsroot)) is None:
                    logger.warning(
                        f"Potential init '{filepath}' is a symlink to '{os.readlink(filepath)}' which does not exist in the filesystem"
                    )
                    return False

            # If 'init' is in the name, ensure it's not named `.init`.
            if "init" in name and name.endswith(".init"):
                return False

            # Check if the file is executable.
            if _is_executable_in_root(fsroot, os.path.relpath(filepath, fsroot)):
                return True

        elif "rcS" in name:
            if _is_executable_in_root(fsroot, os.path.relpath(filepath, fsroot)):
                return True

        return False
