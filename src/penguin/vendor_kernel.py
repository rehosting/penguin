"""
penguin.vendor_kernel
=====================

The kernel and device trees that a firmware image came with, as an optional
second input of ``penguin init`` next to the root filesystem.

They are evidence for analyses, never booted: Penguin runs its own kernel, set
by ``core.kernel``. Nothing reads them by default. ``fw2tar --kernel`` finds
them and writes ``<name>.kernel.tar.gz``, which describes itself in
``kernel.json``; this module checks that archive and keeps its content in
``base/kernel/`` of the project. An analysis that wants it calls
:func:`load_vendor_kernel`.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

from penguin import getColoredLogger

logger = getColoredLogger("penguin.vendor_kernel")

FORMAT = "fw2tar-kernel"
#: The newest format version this Penguin reads. Fields that are added without
#: a new version are ignored here and may be missing.
FORMAT_VERSION = 1

INDEX = "kernel.json"
#: Where the content came from; written here, not by fw2tar.
SOURCE = "source.json"
KERNEL_DIR = Path("base", "kernel")

# The archive is made from firmware, which can be hostile.
MAX_INDEX = 16 << 20
MAX_TOTAL = 2 << 30
MAX_MEMBERS = 2000
_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]{0,99}")

FW2TAR_TIMEOUT = 1800


class VendorKernelError(ValueError):
    """The file is no usable kernel archive."""


def _member_name(name: str) -> str:
    parts = name.split("/")
    if len(parts) > 3 or not all(_PART.fullmatch(part) for part in parts):
        raise VendorKernelError(f"unexpected file name in the archive: {name!r}")
    return name


def _check_index(data: bytes) -> dict:
    try:
        index = json.loads(data)
    except (ValueError, RecursionError) as e:
        raise VendorKernelError(f"{INDEX} is damaged: {e}") from None
    if not isinstance(index, dict) or index.get("format") != FORMAT:
        raise VendorKernelError(f"{INDEX} is not in the {FORMAT} format")
    version = index.get("version")
    if type(version) is not int or version < 1:
        raise VendorKernelError(f"{INDEX} has no valid version")
    if version > FORMAT_VERSION:
        raise VendorKernelError(
            f"it has format version {version} and this Penguin reads up to "
            f"{FORMAT_VERSION}; update Penguin, or use the fw2tar that came with it")
    for key in ("kernels", "device_trees"):
        entries = index.get(key, [])
        if not isinstance(entries, list) or not all(
                isinstance(entry, dict) and isinstance(entry.get("file"), str)
                for entry in entries):
            raise VendorKernelError(f"{INDEX} has no valid list of {key}")
    return index


def read_index(archive: str | Path) -> dict:
    """The checked ``kernel.json`` of an archive, which is its first member."""
    try:
        with tarfile.open(archive, "r:gz") as tar:
            first = tar.next()
            if first is None or first.name != INDEX or not first.isreg():
                raise VendorKernelError(f"it does not start with {INDEX}")
            if first.size > MAX_INDEX:
                raise VendorKernelError(f"{INDEX} is too large")
            return _check_index(tar.extractfile(first).read())
    except (tarfile.TarError, EOFError, OSError) as e:
        raise VendorKernelError(f"cannot read it: {e}") from None


def _unpack(archive: Path, dest: Path) -> dict:
    """Unpack plain files only, and compare them with the hashes in the index."""
    index = read_index(archive)
    hashes = {}
    total = 0
    try:
        with tarfile.open(archive, "r:gz") as tar:
            for count, member in enumerate(tar):
                if member.isdir():
                    continue
                name = _member_name(member.name)
                total += member.size
                if not member.isreg() or name in hashes or name == SOURCE:
                    raise VendorKernelError(f"unexpected entry in the archive: {name!r}")
                if total > MAX_TOTAL or count >= MAX_MEMBERS:
                    raise VendorKernelError("it is too large")
                path = dest / name
                path.parent.mkdir(parents=True, exist_ok=True)
                digest = hashlib.sha256()
                with tar.extractfile(member) as source, open(path, "xb") as out:
                    while chunk := source.read(1 << 20):
                        digest.update(chunk)
                        out.write(chunk)
                hashes[name] = digest.hexdigest()
    except (tarfile.TarError, EOFError, OSError) as e:
        raise VendorKernelError(f"cannot read it: {e}") from None
    for entry in [*index.get("kernels", []), *index.get("device_trees", [])]:
        name = entry["file"]
        if name not in hashes or entry.get("sha256") != hashes[name]:
            raise VendorKernelError(f"{name} is missing or does not have the hash in {INDEX}")
    return index


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def find_next_to(rootfs: str | Path) -> Path | None:
    """
    The kernel archive that fw2tar wrote together with ``rootfs``, if any:
    ``fw.kernel.tar.gz`` next to ``fw.rootfs.tar.gz``. Both have to say that
    they are from the same firmware file, since names get reused.
    """
    rootfs = Path(rootfs)
    suffix = ".rootfs.tar.gz"
    if not rootfs.name.endswith(suffix):
        return None
    archive = rootfs.with_name(rootfs.name[:-len(suffix)] + ".kernel.tar.gz")
    if not archive.is_file():
        return None
    try:
        manifest = json.loads(
            rootfs.with_name(rootfs.name + ".manifest.json").read_bytes())
        wanted = manifest.get("input_hash")
    except (OSError, ValueError, AttributeError):
        wanted = None
    try:
        found = read_index(archive).get("input_hash")
    except VendorKernelError as e:
        logger.warning(f"Not using {archive}: {e}")
        return None
    if not wanted or found != wanted:
        logger.warning(
            f"Not using {archive}: nothing shows that it is from the same firmware as "
            f"{rootfs.name}. If it is, pass it with --vendor-kernel.")
        return None
    return archive


def _is_archive(path: Path) -> bool:
    """Whether ``path`` is meant to be a kernel archive, even a damaged one."""
    try:
        with tarfile.open(path, "r:gz") as tar:
            first = tar.next()
            return first is not None and first.name == INDEX
    except (tarfile.TarError, EOFError, OSError):
        return False


def _find_with_fw2tar(source: Path, scratch: Path) -> Path:
    """Let fw2tar look for a kernel in ``source``, which can be anything."""
    fw2tar = shutil.which("fw2tar")
    help_text = subprocess.run([fw2tar, "--help"], capture_output=True, text=True).stdout \
        if fw2tar else ""
    if "--kernel" not in help_text:
        raise VendorKernelError(
            "it is not an archive from 'fw2tar --kernel', and there is no fw2tar here "
            "that can look for a kernel in it")
    logger.info(f"Looking for a kernel in {source}")
    base = scratch / "found"
    try:
        # Its status is about the root filesystem, which does not matter here.
        subprocess.run(
            [fw2tar, "--kernel", "--scratch-dir", str(scratch), "--output", str(base),
             str(source.resolve())],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=FW2TAR_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise VendorKernelError("the search for a kernel in it took too long") from None
    archive = base.with_name(base.name + ".kernel.tar.gz")
    if not archive.is_file():
        raise VendorKernelError("fw2tar found neither a kernel nor a device tree in it")
    return archive


def add_to_project(source: str | Path, proj_dir: str | Path) -> dict:
    """
    Keep a vendor kernel in ``base/kernel/`` of a project, replacing one that is
    there.

    :param source: An archive from ``fw2tar --kernel``, or a file to look for a
        kernel in.
    :return: The content of ``kernel.json``.
    :raises VendorKernelError: if it cannot be used; the project is unchanged.
    """
    source = Path(source)
    dest = Path(proj_dir, KERNEL_DIR)
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(dir=dest.parent, prefix=".kernel-") as scratch:
            scratch = Path(scratch)
            archive = source if _is_archive(source) else _find_with_fw2tar(source, scratch)
            new = scratch / "kernel"
            new.mkdir()
            index = _unpack(archive, new)
            with open(new / SOURCE, "w") as f:
                json.dump({"name": source.name, "sha256": _sha256(source)}, f, indent=2)
            # Like the rest of a project: usable by whoever runs the container.
            for path in [new, *new.rglob("*")]:
                os.chmod(path, 0o777 if path.is_dir() else 0o666)
            if dest.exists():
                shutil.rmtree(dest)
            new.rename(dest)
    except VendorKernelError as e:
        raise VendorKernelError(f"Cannot use {source} as the vendor kernel: {e}") from None
    return index


def load_vendor_kernel(proj_dir: str | Path) -> dict | None:
    """
    ``kernel.json`` of the vendor kernel in a project, or None if it has none.
    The files it names are relative to ``base/kernel/``. A field that is null or
    missing is not known.
    """
    path = Path(proj_dir, KERNEL_DIR, INDEX)
    if not path.is_file():
        return None
    return _check_index(path.read_bytes())


def describe(index: dict) -> str:
    """One line about what an index holds."""
    kernels = index.get("kernels", [])
    trees = f"{len(index.get('device_trees', []))} device tree(s)"
    for kernel in kernels:
        if kernel.get("id") is not None and kernel["id"] == index.get("chosen"):
            return f"Linux {kernel.get('version')} for {kernel.get('arch')}, {trees}"
    return f"{len(kernels)} kernel(s), none of them clearly the one in use, {trees}"
