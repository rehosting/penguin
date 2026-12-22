"""
penguin.static_analyses
=======================

Filesystem-analysis helpers shared by penguin core and the init plugins in
pyplugins/init/ (the analysis classes themselves live there).
"""

import os
import re
import stat

from collections import Counter
from subprocess import check_output, PIPE, SubprocessError

from penguin import getColoredLogger
from penguin.utils import get_available_kernel_versions
from penguin.defaults import DEFAULT_KERNEL

logger = getColoredLogger("penguin.static_analyses")


class FileSystemHelper:
    @staticmethod
    def find_regex(
        target_regex: re.Pattern,
        extract_root: str,
        ignore: list | tuple | None = None
    ) -> dict:
        """
        Search the filesystem for matches to a regex pattern using ripgrep.

        :param target_regex: Compiled regex pattern to match.
        :param extract_root: Root directory to search.
        :param ignore: Optional list/tuple of matches to ignore.
        :return: Dict of {match: {"count": int, "files": [str]}}
        """
        results = {}
        if not ignore:
            ignore = tuple()
        elif isinstance(ignore, list):
            ignore = tuple(ignore)

        pattern_str = target_regex.pattern
        extract_path_str = str(extract_root)

        try:
            # Get list of files containing matches
            # Hidden files and .ignore files are part of the firmware too.
            file_list_output = check_output(
                ["rg", "--files-with-matches", "--null", "-a", "--hidden",
                 "--no-ignore", "-e", pattern_str, extract_path_str],
                stderr=PIPE,
            )

            # Process each file with Python's regex to extract actual matches
            if file_list_output:
                # rg's order varies between runs; names need not be UTF-8.
                for filepath in sorted(os.fsdecode(file_list_output).split("\0")):
                    if not os.path.isfile(filepath) or os.path.islink(filepath):
                        continue

                    # open the file and read the content
                    try:
                        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
                            content = f.read()
                    except Exception as e:
                        logger.warning(f"failed to read file {filepath}: {e}")
                        continue
                    # apply regex pattern to find matches
                    matches = target_regex.findall(content)
                    for match in matches:
                        if match in ignore:
                            continue
                        if match not in results:
                            results[match] = {"count": 0, "files": set()}
                        results[match]["count"] += 1
                        results[match]["files"].add(filepath)
        except (SubprocessError, FileNotFoundError) as e:
            if getattr(e, "returncode", None) == 1:
                return {}
            else:
                logger.warning(f"Failed to run ripgrep: {e} - falling back to pure Python regex")
                return FileSystemHelper._find_regex_python(target_regex, extract_root, ignore)

        return results

    @staticmethod
    def _find_regex_python(
        target_regex: re.Pattern,
        extract_root: str,
        ignore: list | None = None
    ) -> dict:
        """
        Fallback implementation using Python's built-in regex.

        :param target_regex: Compiled regex pattern to match.
        :param extract_root: Root directory to search.
        :param ignore: Optional list of matches to ignore.
        :return: Dict of {match: {"count": int, "files": [str]}}
        """
        results = {}
        if not ignore:
            ignore = []

        # iterate through each file in the extracted root directory
        for root, dirs, files in os.walk(extract_root):
            # Deterministic traversal independent of filesystem ordering.
            dirs.sort()
            for filename in sorted(files):
                filepath = os.path.join(root, filename)

                # skip our files in the "./igloo" path
                if filepath.startswith(os.path.join(extract_root, "igloo")):
                    continue

                # skip non-regular files if `only_files` is true
                if not os.path.isfile(filepath) or os.path.islink(filepath):
                    continue

                # open the file and read the content
                try:
                    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
                        content = f.read()
                except Exception as e:
                    logger.warning(f"failed to read file {filepath}: {e}")
                    continue

                # apply regex pattern to find matches
                matches = target_regex.findall(content)
                for match in matches:
                    if match in ignore:
                        continue
                    if match not in results:
                        results[match] = {"count": 0, "files": set()}
                    results[match]["count"] += 1
                    results[match]["files"].add(filepath)

        return results


def resolve_in_root(fsroot: str, rel: str) -> str | None:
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


def isfile_in_root(fsroot: str, rel: str) -> bool:
    """os.path.isfile() for a path inside the extracted filesystem."""
    full = resolve_in_root(fsroot, rel)
    return full is not None and os.path.isfile(full)


def islink_in_root(fsroot: str, rel: str) -> bool:
    """os.path.islink() for a path inside the extracted filesystem: whether the
    path itself is a link, dangling or not. Links in its directory are followed."""
    parent, name = os.path.split(rel)
    full = resolve_in_root(fsroot, parent)
    return full is not None and os.path.islink(os.path.join(full, name))


def is_kernel_version(name: str) -> bool:
    """
    Check if a string matches a kernel version pattern.

    :param name: Version string.
    :return: True if matches kernel version pattern.
    """
    return re.match(r"^\d+\.\d+\.\d+(-[\w\.]+)?$", name) is not None


def select_best_kernel(kernel_versions: set[str]) -> str:
    """
    Select the most recent kernel version and match to available kernels.

    :param kernel_versions: Iterable of kernel version strings.
    :return: Best matching kernel version string.
    """
    if not kernel_versions:
        return DEFAULT_KERNEL

    # Parse kernel versions into tuples for comparison
    def parse_version(ver):
        base = ver.split("-", 1)[0]
        return tuple(int(t) for t in base.split(".") if t.isdigit())

    # Sort kernel_versions by parsed version, descending
    sorted_versions = sorted(kernel_versions, key=parse_version, reverse=True)
    most_recent = sorted_versions[0]

    # Now use the logic from the previous select_best_kernel
    base_version = most_recent.split("-", 1)[0]
    guest_tokens = base_version.split(".")
    guest_version = tuple(int(t) for t in guest_tokens if t.isdigit())
    guest_major = guest_version[0] if guest_version else None

    available_versions = get_available_kernel_versions()

    major_matches = [v for v in available_versions if v[0] == guest_major]

    # Releases since 3.0. The last ones of each series are 3.19, 4.20 and 5.19,
    # so 3.18 is 12 releases from 4.10 and not, as its digits suggest, 9.
    first_release = {3: 0, 4: 20, 5: 41, 6: 61}

    def release_number(v):
        major, minor = (*v, 0)[:2]
        return first_release.get(major, 61 + 20 * (major - 6)) + minor

    def version_distance(v):
        return abs(release_number(v) - release_number(guest_version))

    if major_matches:
        best = min(major_matches, key=version_distance)
    else:
        best = min(available_versions, key=version_distance)

    best_str = ".".join(str(x) for x in best)
    return best_str


# Bigger than any real kernel module. A larger file named .ko is not read.
MAX_MODULE_SIZE = 64 * 1024 * 1024

_MODULE_NAME = re.compile(r"\.ko(\.(gz|xz|zst|bz2))?$")
_VERMAGIC = re.compile(rb"vermagic=(\d{1,3}\.\d{1,3}\.\d{1,3})(?!\d)([^\s\0]*)")


def _version_dirs(extract_dir: str) -> set[str]:
    """Subdirectories of lib/modules that are named as kernel versions."""
    try:
        return {
            name for name in os.listdir(os.path.join(extract_dir, "lib/modules"))
            if is_kernel_version(name)
            and os.path.isdir(resolve_in_root(extract_dir, f"lib/modules/{name}") or "")
        }
    except OSError:
        return set()


def _module_version(path: str) -> str | None:
    """
    The kernel version a module file was built for, or None: the one in its
    ``vermagic=`` string or, if that can't be read (a compressed module), the
    ``lib/modules/<version>`` directory it is in. A vermagic suffix that
    :func:`is_kernel_version` doesn't accept (``4.4.60+``) is dropped.
    """
    try:
        info = os.lstat(path)
        # Not a link (its target may be on the host), FIFO or device.
        if not stat.S_ISREG(info.st_mode):
            return None
        data = b""
        if info.st_size <= MAX_MODULE_SIZE:
            with open(path, "rb") as f:
                data = f.read()
    except OSError:
        return None
    if data.startswith(b"\x7fELF") and (match := _VERMAGIC.search(data)):
        base, suffix = (g.decode("ascii", "replace") for g in match.groups())
        return base + suffix if is_kernel_version(base + suffix) else base
    parts = path.split(os.sep)[:-1]
    for lib, modules, version in zip(parts, parts[1:], parts[2:]):
        if (lib, modules) == ("lib", "modules") and is_kernel_version(version):
            return version
    return None


def _count_module_versions(top: str) -> Counter:
    """How many of the kernel modules below ``top`` were built for each version."""
    versions = Counter()
    for root, _, files in os.walk(top):
        versions.update(_module_version(os.path.join(root, f))
                        for f in files if _MODULE_NAME.search(f))
    del versions[None]
    return versions


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(t) for t in version.split("-", 1)[0].split("."))


def find_kernel_versions(extract_dir: str, search_modules: bool = True) -> dict[str, list[str] | str]:
    """
    Find the kernel versions a filesystem was built for and select the
    best-matching available kernel. Shared by the KernelVersionFinder init
    plugin and runtime kernel resolution (penguin.utils).

    ``/lib/modules/<version>`` directories are used if there are any. If not,
    the version that most kernel modules were built for is: first the modules
    in ``/lib/modules``, then those anywhere in the tree.

    :param extract_dir: Directory containing an extracted filesystem.
    :param search_modules: Look at the modules if ``/lib/modules`` names no
        version.
    :return: Dict with ``potential_kernels`` (versions found in the
        filesystem), ``source`` (where: ``lib/modules``, ``kernel modules`` or
        ``none``), ``firmware_kernel`` (the one of them the firmware is taken
        to use, or None) and ``selected_kernel`` (the kernel the guest will run).
    """
    source = "none"
    potential_kernels = set()
    firmware_kernel = None

    # An absolute link (lib -> /usr/lib) would lead to the host's own modules.
    modules_dir = os.path.join(extract_dir, "lib/modules")
    root = os.path.realpath(extract_dir)
    in_tree = os.path.commonpath([root, os.path.realpath(modules_dir)]) == root

    if in_tree:
        potential_kernels = _version_dirs(extract_dir)
    if potential_kernels:
        source = "lib/modules"
        firmware_kernel = max(potential_kernels, key=lambda v: (_version_key(v), v))
    elif search_modules:
        counts = (in_tree and _count_module_versions(modules_dir)) or _count_module_versions(extract_dir)
        if counts:
            source = "kernel modules"
            potential_kernels = set(counts)
            firmware_kernel = max(counts, key=lambda v: (counts[v], _version_key(v), v))
        if len(counts) > 1:
            logger.warning(
                f"The firmware has modules for several kernels: {dict(sorted(counts.items()))}. "
                f"Using {firmware_kernel}, which most of them are for; set core.kernel to "
                "choose another."
            )

    selected_kernel = select_best_kernel({firmware_kernel} if firmware_kernel else set())
    if firmware_kernel and _version_key(firmware_kernel)[:2] > _version_key(selected_kernel)[:2]:
        logger.warning(
            f"The firmware has modules for kernel {firmware_kernel}, but the guest will run "
            f"{selected_kernel}, the closest one available. Programs that need "
            "features of the newer kernel can fail."
        )
    return {
        "potential_kernels": sorted(potential_kernels),
        "source": source,
        "firmware_kernel": firmware_kernel,
        "selected_kernel": selected_kernel,
    }
