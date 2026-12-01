"""
penguin.utils
=============

Utility functions and classes for the Penguin emulation environment.

This module provides helpers for file hashing, weighted lists, atomic counters,
filesystem and kernel management, plugin analysis loading, and mitigation provider discovery.

"""

import hashlib
import heapq
import importlib
import json
import os
import subprocess
import penguin
from penguin import arch_registry
from threading import Lock
from typing import List, Tuple, Any, Optional, Dict

from .analyses import PenguinAnalysis
from .defaults import default_plugin_path, static_dir as STATIC_DIR

logger = penguin.getColoredLogger("utils.get_kernel")


class WeightedItem:
    def __init__(self, item: Any, weight: float) -> None:
        """
        :param item: The item to store.
        :type item: Any
        :param weight: The weight associated with the item.
        :type weight: float
        """
        self.item: Any = item
        self.weight: float = weight

    def __lt__(self, other: "WeightedItem") -> bool:
        """
        Compare WeightedItems by their weight.

        :param other: Another WeightedItem.
        :type other: WeightedItem
        :return: True if self is less than other.
        :rtype: bool
        """
        return -self.weight < -other.weight


class WeightedList:
    def __init__(self) -> None:
        """
        Initialize an empty WeightedList.
        """
        self.items: List[WeightedItem] = []
        self.lock: Lock = Lock()

    def insert(self, weight: float, item: Any) -> None:
        """
        Insert an item with a given weight.

        :param weight: The weight for the item.
        :type weight: float
        :param item: The item to insert.
        :type item: Any
        """
        with self.lock:
            heapq.heappush(self.items, WeightedItem(item, weight))

    def pop(self) -> Tuple[Optional[float], Optional[Any]]:
        """
        Pop the item with the highest weight.

        :return: Tuple of (weight, item) or (None, None) if empty.
        :rtype: tuple[Optional[float], Optional[Any]]
        """
        with self.lock:
            if self.items:
                weighted_item = heapq.heappop(self.items)
                return weighted_item.weight, weighted_item.item
            else:
                return None, None


class AtomicCounter:
    def __init__(self, initial: int = 0) -> None:
        """
        Atomic integer counter.

        :param initial: Initial value.
        :type initial: int
        """
        self.value: int = initial
        self._lock: Lock = Lock()

    def increment(self) -> int:
        """
        Atomically increment the counter.

        :return: The new value.
        :rtype: int
        """
        with self._lock:
            self.value += 1
            return self.value

    def decrement(self) -> int:
        """
        Atomically decrement the counter.

        :return: The new value.
        :rtype: int
        """
        with self._lock:
            self.value -= 1
            return self.value

    def get(self) -> int:
        """
        Get the current value atomically.

        :return: The current value.
        :rtype: int
        """
        with self._lock:
            return self.value


def get_file_hash(filepath: str) -> str:
    """
    Compute the MD5 hash of a file.

    :param filepath: Path to the file.
    :type filepath: str
    :return: Hex digest string.
    :rtype: str
    """
    hasher = hashlib.md5()
    with open(filepath, "rb") as afile:
        buf = afile.read()
        hasher.update(buf)
    return hasher.hexdigest()


def read_output_files(stdout_file: str, stderr_file: str) -> Tuple[str, str]:
    """
    Read the contents of stdout and stderr files.

    :param stdout_file: Path to stdout file.
    :type stdout_file: str
    :param stderr_file: Path to stderr file.
    :type stderr_file: str
    :return: Tuple of (stdout_data, stderr_data).
    :rtype: tuple[str, str]
    """
    stdout_data, stderr_data = "", ""
    if os.path.isfile(stdout_file):
        with open(stdout_file, "r") as file:
            stdout_data = file.read()
    if os.path.isfile(stderr_file):
        with open(stderr_file, "r") as file:
            stderr_data = file.read()
    return stdout_data, stderr_data


def REAL_run_command_with_output(
    cmd: List[str], stdout_file: str, stderr_file: str
) -> Tuple[Optional[str], Optional[str]]:
    """
    Run a command and write output to files.

    :param cmd: Command as a list of arguments.
    :type cmd: list[str]
    :param stdout_file: Path to stdout file.
    :type stdout_file: str
    :param stderr_file: Path to stderr file.
    :type stderr_file: str
    :return: Tuple of (error_msg, stderr) or (None, None) on success.
    :rtype: tuple[Optional[str], Optional[str]]
    """
    with open(stdout_file, "w") as stdout, open(stderr_file, "w") as stderr:
        try:
            # Start the process
            process = subprocess.Popen(cmd, stdout=stdout, stderr=stderr)
            # Wait for the process to complete
            process.wait()
        except Exception as e:
            import traceback

            # Extract traceback details and report
            exc_type, exc_value, exc_traceback = traceback.sys.exc_info()
            traceback_details = traceback.format_exception(
                exc_type, exc_value, exc_traceback
            )
            error_msg = f"An error occurred: {str(e)}\n"
            error_msg += "".join(traceback_details)
            return error_msg, ""

        # Check the process exit code
        if (
            process.returncode != 0 and process.returncode != 120
        ):  # Assuming 120 is an acceptable error code
            out, err = read_output_files(stdout_file, stderr_file)
            return (
                f"Error running {cmd}: Got return code {process.returncode}: {out}",
                err,
            )

        return None, None


def run_command_with_output(cmd: List[str], ignore1: Any, ignore2: Any) -> Tuple[Any, Any]:
    """
    Run a command and capture stdout/stderr.

    :param cmd: Command as a list of arguments.
    :type cmd: list[str]
    :param ignore1: Ignored.
    :param ignore2: Ignored.
    :return: Tuple of (None, None) on success, or (-1, "", error_msg) on exception.
    :rtype: tuple[Any, Any]
    """
    try:
        # Start the subprocess and capture stdout and stderr directly
        process = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )

        # Wait for the process to complete and capture the output
        stdout, stderr = process.communicate()

        # return process.returncode, stdout, stderr
        return None, None
    except Exception as e:
        # Capture any exceptions that occur
        return -1, "", f"An exception occurred: {str(e)}"


def get_arch_subdir(config: Dict[str, Any]) -> str:
    """
    Get the architecture subdirectory name for the given config.

    :param config: Configuration dictionary.
    :type config: dict[str, Any]
    :return: Architecture subdirectory string.
    :rtype: str
    """
    return arch_registry.arch_subdir(config["core"]["arch"])


def get_arch_dir(config: Dict[str, Any]) -> str:
    """
    Get the full architecture directory path.

    :param config: Configuration dictionary.
    :type config: dict[str, Any]
    :return: Directory path string.
    :rtype: str
    """
    return f"{STATIC_DIR}/{get_arch_subdir(config)}"


def get_driver_kmod_path(config: Dict[str, Any]) -> str:
    """
    Get the path to the driver kernel module.

    :param config: Configuration dictionary.
    :type config: dict[str, Any]
    :return: Path string.
    :rtype: str
    """
    kernel_path = os.path.dirname(config["core"]["kernel"])
    arch_dir = arch_registry.kmod_subdir(config["core"]["arch"])
    return f"{kernel_path}/igloo.ko.{arch_dir}"


def resolve_arch_asset(arch: str, base_dir: str, prefix: str = "", suffix: str = "") -> str:
    """
    Resolve the on-disk name of an asset that is named by the *config* arch
    (e.g. ``guesthopper.<arch>``, ``sysroots/<arch>``), preferring the canonical
    name and falling back to the first alias whose file/dir actually exists.

    This lets the canonical name flip to ``x86_64`` while still working against
    assets/build artifacts that are still named with an alias (``intel64``)
    until the producing build/sibling repo catches up.

    :param arch: A config arch name or alias.
    :param base_dir: Directory the asset lives in.
    :param prefix: Filename prefix before the arch token (e.g. "guesthopper.").
    :param suffix: Filename suffix after the arch token.
    :return: The arch token (canonical or alias) to use; canonical if none exist.
    """
    s = arch_registry.spec(arch)
    for candidate in (s.canonical, *s.aliases):
        if os.path.exists(os.path.join(base_dir, f"{prefix}{candidate}{suffix}")):
            return candidate
    return s.canonical


#: The project-relative filesystem path whose cache key is left BYTE-COMPATIBLE with
#: earlier releases. ``penguin init`` writes ``base/fs.tar.gz`` and penguin_config fills
#: ``core.fs`` with ``./base/fs.tar.gz``, so nearly every project's filesystem lives
#: here; leaving this one path alone means the fix below does not invalidate their
#: already-built images.
#:
#: This is safe precisely because a project can hold at most ONE archive at this path,
#: so the legacy key can never be the key SHARED by two different filesystems -- which
#: is the substitution being fixed. Any second archive in a project necessarily has some
#: other path, and gets that path folded in.
LEGACY_KEY_FS_PATH = "base/fs.tar.gz"


def hash_image_inputs(proj_dir: str, conf: Dict[str, Any]) -> str:
    """
    Create a hash of all the inputs of the image creation process.

    For the base filesystem this is its modification time, plus -- unless it sits at
    the default ``base/fs.tar.gz`` -- the path it was named by and its size.

    It used to be the mtime ALONE, which left the key blind to WHICH filesystem was
    being built: two different archives that shared an mtime produced the same key, so
    the image built from the first was silently reused for the second and the run booted
    a filesystem the config did not ask for. Archives sharing an mtime is not exotic --
    one extraction, copy or checkout pass stamps everything it writes with the same
    timestamp -- and nothing downstream can notice, because the config, the logs and the
    output directory all still name the archive that was requested.

    The default path keeps its old key so that existing projects do not all rebuild;
    see ``LEGACY_KEY_FS_PATH`` for why that cannot reintroduce the substitution. Path and
    size come from stat data the mtime already required, so this adds no I/O.

    Not covered: an archive replaced in place, under the same name, with the same size
    and timestamp. Hashing the contents would close that, at the cost of reading an
    archive that can be tens of gigabytes on every invocation -- a poor trade for the
    residual risk.

    We specifically do NOT include the busybox binary in this hash despite
    its potential effect on the image because we expect them to be fairly
    standard at least over the very small number of lines.

    :param proj_dir: Project directory.
    :type proj_dir: str
    :param conf: Configuration dictionary.
    :type conf: dict[str, Any]
    :return: Hex digest string.
    :rtype: str
    """
    from penguin.defaults import default_preinit_script, static_dir
    hsh = hashlib.sha256()
    hsh.update(default_preinit_script.encode())
    fs = os.path.join(proj_dir, conf["core"]["fs"])
    arch_dir = get_arch_dir(conf)
    for FILE in ["busybox", "hyp_file_op", "send_portalcall", get_driver_kmod_path(conf)]:
        path = os.path.join(arch_dir, FILE)
        hsh.update(get_file_hash(path).encode())
    modification_timestamp = os.path.getmtime(fs)
    hsh.update(f"{modification_timestamp}".encode())
    # Say WHICH filesystem this is, not just when it was written. Skipped for the
    # default path so those projects keep the key -- and the built image -- they already
    # have; only one archive per project can be there, so it cannot be a shared key.
    fs_rel = os.path.normpath(os.path.relpath(fs, proj_dir))
    if fs_rel != LEGACY_KEY_FS_PATH:
        fs_stat = os.stat(fs)
        hsh.update(fs_rel.encode())
        hsh.update(f"{fs_stat.st_size}".encode())
        # Nanosecond mtime as well, since this path is being rekeyed anyway: it catches
        # a same-size rewrite that lands inside the same whole second.
        hsh.update(f"{fs_stat.st_mtime_ns}".encode())
    # add the fstype - if it changes we need to rebuild. The default (ext4)
    # keeps the key it always had.
    _fmt = (conf.get("core") or {}).get("rootfs_format")
    hsh.update((_fmt if _fmt and _fmt != "qcow_ext4" else "ext4").encode())
    # The debugging-tool closure is baked into the base image (gen_image.
    # tar_add_tool_closure), so a closure change must rebuild it. Hash the tiny
    # manifest.json rather than the ~100MB tarball: its in-store exe paths are
    # content-addressed, so it changes whenever any part of the closure does.
    manifest = os.path.join(static_dir, "closures", get_arch_subdir(conf), "manifest.json")
    if os.path.isfile(manifest):
        hsh.update(get_file_hash(manifest).encode())
    else:
        hsh.update(b"no-closure")
    return hsh.hexdigest()


def boot_fingerprint(proj_dir: str, conf: Dict[str, Any]) -> str:
    """
    Coarse fingerprint of the *boot-frozen* inputs that a VM snapshot is bound
    to. A snapshot captures guest state produced by these inputs, so a restore
    is only coherent if they still match.

    This is intentionally broader than :func:`hash_image_inputs` (which omits the
    kernel and the boot/append args) and intentionally *coarse*: it freezes whole
    device-ish config sections rather than tracking which individual NVRAM keys
    or pseudofiles the guest actually touched. That can refuse a restore that
    would in fact have been fine; per-access precision can be layered on later.

    Mutable-on-restore config (analysis/logging/breakpoint plugins, and the
    response logic of already-wired pseudofiles) is deliberately excluded.

    :param proj_dir: Project directory.
    :param conf: Configuration dictionary.
    :return: Hex digest string.
    """
    core = conf.get("core", {})
    # Content hash of the boot-frozen image inputs (fs tarball + the arch
    # binaries injected into the guest). Deliberately content-based, NOT the
    # mtime-based hash_image_inputs: a snapshot must restore after `pack
    # --with-snapshot` relocates the project, where the fs tarball's mtime
    # changes but its bytes do not.
    img = hashlib.sha256()
    fs = os.path.join(proj_dir, core.get("fs", "") or "")
    if os.path.isfile(fs):
        img.update(get_file_hash(fs).encode())
    arch_dir = get_arch_dir(conf)
    for f in ["busybox", "hyp_file_op", "send_portalcall", get_driver_kmod_path(conf)]:
        p = os.path.join(arch_dir, f)
        if os.path.isfile(p):
            img.update(get_file_hash(p).encode())
    frozen = {
        # disk + arch binaries + fs, by content (survives relocation)
        "image": img.hexdigest(),
        # machine the guest runs on
        "kernel": core.get("kernel"),
        "arch": core.get("arch"),
        "machine": core.get("machine"),
        "mem": core.get("mem"),
        # boot args shape the booted state
        "env": conf.get("env"),
        # device-ish inputs baked into the booted guest
        "nvram": conf.get("nvram"),
        "netdevs": conf.get("netdevs"),
        # the *set* of pseudofile nodes (enumeration is baked in); the response
        # logic is mutable and excluded by hashing only the keys.
        "pseudofile_nodes": sorted((conf.get("pseudofiles") or {}).keys()),
    }
    if core.get("guest_image") == "none":
        # A board booted from its own flash: the flash is the disk, and the
        # verbatim cmdline and the injected module shape the booted state.
        flash = os.path.join(proj_dir, (core.get("flash") or {}).get("path", ""))
        frozen["flash"] = get_file_hash(flash) if os.path.isfile(flash) else None
        frozen["kernel_cmdline"] = core.get("kernel_cmdline")
        frozen["kmod_inject"] = core.get("kmod_inject")
        if (core.get("flash") or {}).get("boot"):
            frozen["flash_boot"] = True     # absent when off: older fingerprints hold
    blob = json.dumps(frozen, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


def _load_penguin_analysis_from(plugin_file: str) -> PenguinAnalysis:
    """
    Given a path to a python file, load it and find the first class
    that subclasses PenguinAnalysis. Instantiate it with run_dir and
    return it.

    :param plugin_file: Path to the plugin file.
    :type plugin_file: str
    :return: Instance of PenguinAnalysis subclass.
    :rtype: PenguinAnalysis
    :raises ValueError: If no subclass is found.
    """

    # Absolute path to the plugin
    file_path = os.path.join(default_plugin_path, plugin_file)
    module_name = os.path.splitext(os.path.basename(plugin_file))[
        0
    ]  # e.g., 'core' for 'core.py'
    spec = importlib.util.spec_from_file_location(module_name, file_path)

    # If it was relative to our module, we'd use this
    # spec = importlib.util.spec_from_file_location(default_plugin_path, plugin_file)

    if spec is None:
        raise ValueError(f"Unable to resolve plugin {plugin_file}")

    plugin = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(plugin)

    # For each class in the plugin, check if it subclasses PenguinAnalysis
    # If so, add it to our list of classes
    for class_name in dir(plugin):
        if not hasattr(plugin, class_name):
            continue
        cls = getattr(plugin, class_name)
        try:
            if not issubclass(cls, PenguinAnalysis) or cls is PenguinAnalysis:
                continue
        except TypeError:
            continue  # cls isn't actually a class
        return cls()  # Instantiate the class and return it

    raise ValueError(f"Unable to find a PenguinAnalysis subclass in {plugin_file}")


def get_mount_type(path: str) -> Optional[str]:
    """
    Get the filesystem type of the mount at the given path.

    :param path: Path to check.
    :type path: str
    :return: Filesystem type string or None.
    :rtype: str or None
    """
    try:
        stat_output = subprocess.check_output(["stat", "-f", "-c", "%T", path])
        return stat_output.decode("utf-8").strip().lower()
    except subprocess.CalledProcessError:
        return None


def construct_empty_fs(path: str) -> None:
    """
    Construct an empty filesystem archive at the given path.

    :param path: Path to create the archive.
    :type path: str
    """
    subprocess.check_output(f"tar -czf {path} -T /dev/null", shell=True)


def get_mitigation_providers(config: dict) -> Dict[str, Any]:
    """
    Given a config, pull out all the enabled mitigation providers,
    load them and return a dict of {ANALYSIS_TYPE: analysis class object}

    Skip plugins that are disabled in config.
    Raise an error if version of a plugin mismatches the config version.

    :param config: Configuration dictionary.
    :type config: dict
    :return: Dictionary mapping ANALYSIS_TYPE to analysis class object.
    :rtype: dict[str, Any]
    :raises ValueError: On version mismatch.
    """
    mitigation_providers = {}  # ANALYSIS_TYPE -> analysis class object
    for plugin_name, details in config["plugins"].items():
        if "enabled" in details and not details["enabled"]:
            # Disabled plugin - skip
            continue
        try:
            analysis = _load_penguin_analysis_from(plugin_name + ".py")
        except ValueError:
            continue
        mitigation_providers[analysis.ANALYSIS_TYPE] = analysis
        # plugin versions are now optional
        if "version" in details and details["version"] != analysis.VERSION:
            raise ValueError(
                f"Config specifies plugin {plugin_name} at version {details['version']} but we got {analysis.VERSION}"
            )

        # print(f"Loaded {plugin_name} at version {details['version']}")
    return mitigation_providers


def get_kernel(conf: dict, proj_dir: str) -> str:
    """
    Get the kernel path for the given configuration and project directory.

    :param conf: Configuration dictionary.
    :type conf: dict
    :param proj_dir: Project directory.
    :type proj_dir: str
    :return: Path to the kernel file.
    :rtype: str
    :raises ValueError: If kernel cannot be found or multiple kernels found.
    """
    kernel = conf["core"].get("kernel", None)
    if kernel:
        # Check if the kernel exists as an absolute path or relative to current execution dir
        if os.path.exists(kernel) and os.path.isfile(kernel):
            return kernel

        # Check if the kernel exists relative to the project directory
        proj_kernel = os.path.join(proj_dir, kernel)
        if os.path.exists(proj_kernel) and os.path.isfile(proj_kernel):
            return proj_kernel

    from penguin.q_config import load_q_config
    from glob import glob
    q_config = load_q_config(conf)
    kernel_fmt = q_config.get("kernel_fmt", "vmlinux")
    kernel_whole = q_config.get('kernel_whole', f"vmlinux.{q_config['arch']}")
    options = [
        f"/igloo_static/kernels/*/{kernel_fmt}.{q_config['arch']}",
        f"/igloo_static/kernels/*/{kernel_whole}",
    ]
    kernels = []
    for opt in options:
        kernels = glob(opt)
        if len(kernels) == 1:
            return kernels[0]
        elif len(kernels) != 0:
            # kernel can be a substring of the version
            # but must match exactly one
            if kernel is not None:
                options = [i for i in kernels if kernel in i]
                if len(options) == 1:
                    return options[0]
                elif len(options) == 0:
                    logger.warning(f"Kernel input '{kernel}' did not match any of the options.")
                else:
                    logger.warning(f"Kernel '{kernel}' matched {len(options)} options: {options}. It must match exactly one.")
                # If kernel path was set but doesn't exist, treat as unset
                kernel = None

            # For old configurations without kernel specified, try using KernelVersionFinder
            if kernel is None:
                try:
                    logger.info("Multiple kernels found, trying to suggest one using static analysis")
                    from .static_analyses import find_kernel_versions
                    fs_path = os.path.join(proj_dir, conf["core"].get("fs"))
                    if fs_path and os.path.exists(fs_path):
                        # Extract filesystem to temporary location and analyze
                        import tempfile
                        import tarfile
                        with tempfile.TemporaryDirectory() as temp_dir:
                            with tarfile.open(fs_path, 'r:*') as tar:
                                tar.extractall(temp_dir)
                            result = find_kernel_versions(temp_dir)
                            if result and result.get("selected_kernel"):
                                suggested_version = result["selected_kernel"]
                                # Find matching kernel from available options
                                for k in kernels:
                                    if suggested_version in k:
                                        logger.info(f"Suggested kernel: {k} based on static analysis")
                                        return k
                    else:
                        logger.error(f"Could not open {fs_path} to analyze for kernel version")
                except Exception as e:
                    logger.error(f"Error during KernelVersionFinder analysis: {e}")

            raise ValueError(f"Multiple kernels found for {q_config['arch']}: {kernels}")
    if len(kernels) == 0:
        raise ValueError(f"Kernel not found for {q_config['arch']}")


def get_available_kernel_versions() -> List[Tuple[int, ...]]:
    """
    Scan /igloo_static/kernels and return a list of available kernel versions
    as tuples of integers, e.g., [(5, 15, 0), (6, 1, 55)]

    :return: List of kernel version tuples.
    :rtype: list[tuple[int, ...]]
    """
    kernels_dir = os.path.join(STATIC_DIR, "kernels")
    if not os.path.isdir(kernels_dir):
        return []

    versions = []
    for entry in sorted(os.listdir(kernels_dir)):
        entry_path = os.path.join(kernels_dir, entry)
        if os.path.isdir(entry_path):
            try:
                version_tuple = get_penguin_kernel_version({"core": {"kernel": entry_path}})
                versions.append(version_tuple)
            except ValueError:
                continue  # Skip directories that don't represent valid versions

    return versions


def get_penguin_kernel_version(conf: dict) -> Tuple[int, ...]:
    """
    Extract kernel version tuple from conf['core']['kernel'].

    Expected path format:
        /igloo_static/kernels/<VERSION>/<kernel_filename>

    <VERSION> may have a suffix (e.g., 6.1.55-custom); the suffix after the first
    '-' is ignored. Only leading dot-separated numeric components are returned.

    :param conf: Configuration dictionary.
    :type conf: dict
    :return: Tuple of integers representing the version, e.g., (6, 1, 55)
    :rtype: tuple[int, ...]
    :raises ValueError: If the version cannot be determined.
    """
    kernel_path = conf["core"].get("kernel")
    if not kernel_path:
        raise ValueError("Missing conf['core']['kernel']")

    parts = [p for p in kernel_path.split("/") if p]
    try:
        k_idx = parts.index("kernels")
        version_part = parts[k_idx + 1]
    except (ValueError, IndexError):
        raise ValueError(f"Kernel path does not contain a version segment: {kernel_path}")

    # Drop suffix after '-' if present (e.g., 6.1.55-custom -> 6.1.55)
    base_version = version_part.split("-", 1)[0]

    nums = []
    for token in base_version.split("."):
        if token.isdigit():
            nums.append(int(token))
        else:
            break

    if not nums:
        raise ValueError(f"Unable to parse numeric version from: {version_part}")

    return tuple(nums)
