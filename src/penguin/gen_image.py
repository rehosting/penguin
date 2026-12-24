"""
penguin.gen_image
=================

Filesystem image generation utilities for the Penguin emulation environment.

This module provides functions for generating disk images, adding required files,
and handling image creation via CLI or programmatically.
"""

import logging
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from subprocess import check_output
from random import randint
from penguin.defaults import default_preinit_script, static_dir
from penguin.utils import get_arch_dir, get_arch_subdir, get_driver_kmod_path
import tarfile
import time
import io

import click

from penguin import getColoredLogger
from penguin.penguin_config import load_config

"""
gen_image can be run as a separate script if this is loaded at the module
level. This makes it easier to profile.
"""

"""
This class wrapped what used to be a libguestfs interface

At this point it allows us to pretend that the temporary directory we have
is another file system
"""
logger = getColoredLogger("penguin.gen_image")


def get_mount_type(path: str) -> str | None:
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


PREINIT_PATH = "/igloo/boot/preinit"


def scope_preinit_script(script: str, scope_on: bool) -> str:
    """
    Mark ``/igloo/boot/preinit`` as Penguin infrastructure for shell coverage.

    Busybox decides whether to send shell-coverage hypercalls from
    ``getenv("IGLOO_NO_SHELL_COV")``, read once per process. ash's ``export``
    only changes the shell's own variable table, not the process environment,
    so an ``export`` inside preinit silences preinit's children but never
    preinit itself: its lines used to reach shell_cov.csv, all under the
    ``[broken /proc/self/fd symlink]`` placeholder because ``/proc`` is not
    mounted yet at that point (#920).

    So when scoping is on, preinit re-executes itself with the marker in its
    environment as its very first command. That command runs before
    ``igloo.ko`` is loaded, so its own coverage hypercall goes nowhere; the
    re-executed preinit sees the marker and stays silent. The marker is in the
    real environment from then on, so it is still inherited by everything
    preinit starts, as before.

    With scoping off the script is returned unchanged and every shell reports.
    """
    if not scope_on:
        return script
    shebang, _, rest = script.partition("\n")
    interp = shebang[2:].strip() if shebang.startswith("#!") else "/igloo/boot/sh"
    marker = (
        'if [ -z "$IGLOO_NO_SHELL_COV" ]; then '
        f"export IGLOO_NO_SHELL_COV=1; exec {interp} {PREINIT_PATH}; fi"
    )
    return f"{shebang}\n{marker}\n{rest}"


def tar_add_min_files(tf_path: str, config: dict) -> None:
    """
    Add minimal required files to a tar archive for the image.

    :param tf_path: Path to the tar file.
    :type tf_path: str
    :param config: Configuration dictionary.
    :type config: dict
    """
    arch_dir = get_arch_dir(config)
    with tarfile.open(tf_path, "a") as tf:
        # Add igloo/ directory
        igloo_dir = tarfile.TarInfo(name="igloo/")
        igloo_dir.type = tarfile.DIRTYPE
        igloo_dir.mode = 0o755
        igloo_dir.mtime = int(time.time())
        igloo_dir.uname = "root"
        igloo_dir.gname = "root"
        tf.addfile(igloo_dir)
        # Add igloo/boot/ directory
        igloo_boot_dir = tarfile.TarInfo(name="igloo/boot/")
        igloo_boot_dir.type = tarfile.DIRTYPE
        igloo_boot_dir.mode = 0o755
        igloo_boot_dir.mtime = int(time.time())
        igloo_boot_dir.uname = "root"
        igloo_boot_dir.gname = "root"
        tf.addfile(igloo_boot_dir)
        # /igloo/boot/preinit
        # Drive busybox shell-coverage scoping off the same core.analysis_scope
        # switch as the driver syscall gate: when scoping is on, export the infra
        # marker so Penguin's boot machinery / source.d helpers stay silent
        # (init.sh clears it at the firmware handoff). With analysis_scope: none
        # the marker is omitted and every shell reports.
        scope_val = config.get("core", {}).get("analysis_scope", "firmware")
        scope_on = not (
            scope_val is False
            or (isinstance(scope_val, str) and scope_val.strip().lower() == "none")
        )
        preinit_script = scope_preinit_script(default_preinit_script, scope_on)
        init_bytes = preinit_script.encode()
        ti = tarfile.TarInfo(name="igloo/boot/preinit")
        ti.size = len(init_bytes)
        ti.mode = 0o755
        ti.mtime = int(time.time())
        ti.uname = "root"
        ti.gname = "root"
        tf.addfile(ti, fileobj=io.BytesIO(init_bytes))
        # /igloo/boot/busybox
        busybox_path = os.path.join(arch_dir, "busybox")
        tf.add(busybox_path, arcname="igloo/boot/busybox", filter=lambda ti: (setattr(ti, 'mode', 0o755) or ti))
        # /igloo/boot/hyp_file_op
        shr = os.path.join(arch_dir, "hyp_file_op")
        tf.add(shr, arcname="igloo/boot/hyp_file_op", filter=lambda ti: (setattr(ti, 'mode', 0o755) or ti))
        # /igloo/boot/send_portalcall
        spc = os.path.join(arch_dir, "send_portalcall")
        tf.add(spc, arcname="igloo/boot/send_portalcall", filter=lambda ti: (setattr(ti, 'mode', 0o755) or ti))
        # /igloo/boot/sh (symlink)
        symlink_info = tarfile.TarInfo(name="igloo/boot/sh")
        symlink_info.type = tarfile.SYMTYPE
        symlink_info.linkname = "/igloo/boot/busybox"
        symlink_info.mode = 0o777
        symlink_info.mtime = int(time.time())
        symlink_info.uname = "root"
        symlink_info.gname = "root"
        tf.addfile(symlink_info)
        # /igloo/boot/igloo.ko
        driver = get_driver_kmod_path(config)
        tf.add(driver, arcname="igloo/boot/igloo.ko", filter=lambda ti: (setattr(ti, 'mode', 0o755) or ti))


def tar_add_tool_closure(tf_path: str, config: dict) -> None:
    """
    Bake the per-arch debugging-tool runtime closure into the base image.

    The closure (pristine nixpkgs glibc python3/strace/gdbserver/ltrace/iptables)
    is large (~150-300MB, ~8.4k files). It is image-level, content-stable data,
    so we bake it into the cached base qcow2 once instead of re-shipping it into
    every guest via live_image on every boot. Its store paths land at
    /igloo/nix/store/...; the per-tool /igloo/utils/<tool> wrappers (still staged
    per-run by live_image) bind-mount /igloo/nix onto /nix and exec the in-store
    binary, so the wrappers work unchanged against the baked store.

    The base qcow2 is cache-keyed by hash_image_inputs, which folds in the
    closure manifest hash, so a closure change rebuilds the image while configs
    and explore iterations reuse it. Absent closure (older images / arches
    without one) is skipped gracefully.

    :param tf_path: Path to the (uncompressed) tar archive to append into.
    :param config: Configuration dictionary.
    """
    closure_dir = os.path.join(static_dir, "closures", get_arch_subdir(config))
    closure_tar = os.path.join(closure_dir, "closure.tar.gz")
    if not os.path.isfile(closure_tar):
        logger.warning(
            "No tool closure at %s; debugging tools "
            "(python3/strace/gdbserver/ltrace/iptables) will be unavailable",
            closure_dir)
        return

    logger.info("Baking tool closure %s into the base image", closure_tar)
    with tarfile.open(tf_path, "a") as dst:
        # Parent dirs the closure store lives under, plus the empty /nix
        # mountpoint the per-tool wrappers bind /igloo/nix onto.
        for dname in ("igloo/nix/", "igloo/nix/store/", "nix/"):
            di = tarfile.TarInfo(name=dname)
            di.type = tarfile.DIRTYPE
            di.mode = 0o755
            di.mtime = int(time.time())
            di.uname = "root"
            di.gname = "root"
            dst.addfile(di)

        with tarfile.open(closure_tar, "r:*") as src:
            for m in src:
                # Skip the closure's own bare nix/ and nix/store/ dir entries;
                # we added them above (avoid duplicate dir entries).
                if m.name.rstrip("/") in ("nix", "nix/store", "."):
                    continue
                # Extract content (by member offset) before re-rooting the name.
                fileobj = src.extractfile(m) if m.isreg() else None
                m.name = "igloo/" + m.name
                # Hardlink targets must be re-rooted too; relative symlink
                # targets are intra-store and must be left untouched.
                if m.islnk():
                    m.linkname = "igloo/" + m.linkname
                # Preserve the closure's own mode/uid/gid (store paths are
                # root-owned); do not force perms like the boot binaries.
                dst.addfile(m, fileobj)


def make_image(fs: str, out: str, artifacts: str | None, config: dict) -> None:
    """
    Generate a new disk image from the given filesystem and configuration.

    :param fs: Path to input filesystem tarball.
    :type fs: str
    :param out: Path to output qcow image.
    :type out: str
    :param artifacts: Path to artifacts directory.
    :type artifacts: str or None
    :param config: Configuration dictionary.
    :type config: dict
    """
    logger.debug("Generating new image from config...")
    IN_TARBALL = Path(fs)
    ARTIFACTS = Path(artifacts or "/tmp")
    QCOW = Path(out)
    ARTIFACTS.mkdir(exist_ok=True)

    # Unique suffix to avoid conflicts
    suffix = randint(0, 1000000)
    delete_tar = True
    MODIFIED_TARBALL = Path(ARTIFACTS, f"fs_out_{suffix}.tar")
    with tempfile.TemporaryDirectory() as TMP_DIR:
        uncompressed_tar = Path(TMP_DIR, f"uncompressed_{suffix}.tar")
        check_output(f"pigz -dc '{str(IN_TARBALL)}' > '{uncompressed_tar}'", shell=True)
        # Add files directly to the tar
        tar_add_min_files(uncompressed_tar, config)
        # Bake the debugging-tool closure into the base image (cached, reused
        # across configs) so live_image no longer re-ships ~300MB every boot.
        tar_add_tool_closure(uncompressed_tar, config)

        # core.rootfs_format=jffs2: repack the SAME assembled tree (firmware +
        # igloo overlay + preinit + tools) into a JFFS2 image, for a faithful
        # NAND board to mount as its own rootfs instead of ext4-in-qcow on
        # /dev/vda. The board picks the image up via core.qemu_env (e.g.
        # AT91_NAND_IMAGE). Unset/'qcow_ext4' (default) falls through to the
        # ext4/qcow path below, unchanged. Extensible to ubifs/squashfs.
        _fmt = (config.get("core") or {}).get("rootfs_format")
        if _fmt == "jffs2":
            import shlex
            _opts = (config.get("core") or {}).get("rootfs_format_opts") or {}
            _root = Path(TMP_DIR, "jffs2_root")
            _root.mkdir(exist_ok=True)
            check_output(["tar", "-xf", str(uncompressed_tar), "-C", str(_root)])
            _cmd = ["mkfs.jffs2", "-r", str(_root), "-o", str(QCOW),
                    "-e", str(_opts.get("eraseblock", "0x4000")),
                    "-p", "-n"]  # pad; no cleanmarkers (NAND)
            _cmd.append("-b" if str(_opts.get("endian", "le")).lower() == "be"
                        else "-l")
            if _opts.get("pagesize"):
                _cmd += ["-s", str(_opts["pagesize"])]
            if _opts.get("extra"):
                _cmd += shlex.split(str(_opts["extra"]))
            logger.info("Repacking rootfs as JFFS2: %s", " ".join(_cmd))
            check_output(_cmd, stderr=subprocess.STDOUT)
            return

        check_output(f"pigz -c '{uncompressed_tar}' > '{MODIFIED_TARBALL}'", shell=True)
        TARBALL = MODIFIED_TARBALL
        # 1GB of padding. XXX is this a good amount - does it slow things down if it's too much?
        # Our disk images are sparse, so this doesn't actually take up any space?
        PADDING_MB = 4096  # Was 1024
        BLOCK_SIZE = 4096

        # Calculate image and filesystem size
        UNPACKED_SIZE = int(check_output(f'zcat "{TARBALL}" | wc -c', shell=True))
        UNPACKED_SIZE = UNPACKED_SIZE + 1024 * 1024 * PADDING_MB
        REQUIRED_BLOCKS = int((UNPACKED_SIZE + BLOCK_SIZE - 1) / BLOCK_SIZE + 4096)  # Was +1024
        FILESYSTEM_SIZE = int(REQUIRED_BLOCKS * BLOCK_SIZE)

        # Calculate the number of inodes - err on the side of too big since we'll add more to the FS later
        INODE_SIZE = 8192  # For every 8KB of disk space, we'll allocate an inode
        NUMBER_OF_INODES = int(FILESYSTEM_SIZE / INODE_SIZE)
        NUMBER_OF_INODES = (
            NUMBER_OF_INODES + 1000
        )  # Padding for more files getting added later

        def _make_img(work_dir, qcow, delete_tar):
            IMAGE = Path(work_dir, "image.raw")
            # Create raw image file
            check_output(["truncate", "-s", str(FILESYSTEM_SIZE), IMAGE])
            # Format as ext4 and populate directly from the tarball
            check_output([
                "mke2fs", "-t", "ext4",
                "-N", str(NUMBER_OF_INODES),
                "-d", str(uncompressed_tar),
                str(IMAGE)
            ], stderr=subprocess.STDOUT)

            # Convert to qcow2
            check_output(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", str(IMAGE), str(qcow)])
            if delete_tar:
                check_output(["rm", str(TARBALL)])

        # if our QCOW path is a lustrefs we need to operate within the workdir and copy the qcow out
        if get_mount_type(QCOW.parent) == "lustre":
            # Need to convert to qcow within the workdir
            _make_img(TMP_DIR, Path(TMP_DIR, "image.qcow"), delete_tar)
            check_output(["mv", Path(TMP_DIR, "image.qcow"), str(QCOW)])
        else:
            _make_img(TMP_DIR, QCOW, delete_tar)


def fakeroot_gen_image(fs: str, out: str, artifacts: str, proj_dir: str, config: str) -> str:
    """
    Run image generation under fakeroot.

    :param fs: Path to input filesystem tarball.
    :type fs: str
    :param out: Path to output qcow image.
    :type out: str
    :param artifacts: Path to artifacts directory.
    :type artifacts: str
    :param proj_dir: Path to project directory.
    :type proj_dir: str
    :param config: Path to config file.
    :type config: str
    :return: Path to generated image.
    :rtype: str
    :raises Exception: If image generation fails.
    """
    o = Path(out)
    cmd = [
        "fakeroot",
        "gen_image",
        "--fs",
        str(fs),
        "--out",
        str(o),
        "--artifacts",
        str(artifacts),
        "--proj",
        str(proj_dir),
        "--config",
        str(config),
    ]
    if logger.level == logging.DEBUG:
        cmd.extend(["--verbose"])
    p = subprocess.Popen(cmd, stdout=sys.stdout, stderr=sys.stderr)
    p.wait()

    if p.returncode != 0:
        raise Exception(f"Image generation failed with code {p.returncode}")
    if o.exists():
        return str(o)
    raise Exception("No image generated")


@click.command()
@click.option("--fs", required=True, help="Path to a filesystem as a tar gz")
@click.option("--out", required=True, help="Path to a qcow to be created")
@click.option("--artifacts", default=None, help="Path to a directory for artifacts")
@click.option("--proj", required=True, help="Path to a project directory")
@click.option("--config", default=None, help="Path to config file")
@click.option("-v", "--verbose", count=True)
def makeImage(fs: str, out: str, artifacts: str | None, proj: str, config: str, verbose: int) -> None:
    """
    CLI entrypoint for image generation.

    :param fs: Path to input filesystem tarball.
    :type fs: str
    :param out: Path to output qcow image.
    :type out: str
    :param artifacts: Path to artifacts directory.
    :type artifacts: str or None
    :param proj: Path to project directory.
    :type proj: str
    :param config: Path to config file.
    :type config: str
    :param verbose: Verbosity level.
    :type verbose: int
    """
    if verbose:
        logger.setLevel(logging.DEBUG)

    if not os.path.isfile(config):
        logger.error(f"Config file {config} not found")
        sys.exit(1)

    try:
        c = load_config(proj, config)
        make_image(fs, out, artifacts, c)
    except Exception as e:
        logger.error("Failed to generate image")
        # Show exception
        logger.error(e, exc_info=True, stack_info=True)
        sys.exit(1)


if __name__ == "__main__":
    makeImage()
