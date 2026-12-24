"""
penguin.firmware
================

``penguin init`` on a firmware image: extract the root filesystem, and the
vendor kernel if there is one, with the fw2tar in Penguin's image. The result
is what a separate ``fw2tar --kernel`` run gives, so the rest of ``init`` works
the same on both.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from penguin import getColoredLogger

logger = getColoredLogger("penguin.firmware")

#: Kept in the project: which extractor was used, and what fw2tar said.
EXTRACTION_DIR = Path("base", "extraction")
LOG = "fw2tar.log"
MANIFEST = "manifest.json"

#: Seconds for one extractor. fw2tar's own default of 20 is short for a large image.
EXTRACTOR_TIMEOUT = 120
_NOT_FOUND = 2
_CUT_SHORT = 3


class ExtractionError(ValueError):
    """No root filesystem came out of the firmware."""


def is_rootfs_archive(path: str | Path) -> bool:
    """
    Whether ``init`` takes this as a root filesystem. Going by the name alone keeps
    every project made from an archive the same. Firmware that is itself a
    ``.tar.gz`` has to go through fw2tar first.
    """
    return str(path).endswith(".tar.gz")


def tool_env() -> dict:
    """The environment for the extractors, which have their own Python."""
    return {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}


def fw2tar_finds_kernels(fw2tar: str | None) -> bool:
    if not fw2tar:
        return False
    result = subprocess.run([fw2tar, "--help"], capture_output=True, text=True, env=tool_env())
    return "--kernel" in result.stdout


def extract(firmware: str | Path, dest: str | Path, kernel: bool = True) -> Path:
    """
    Extract ``firmware`` into the directory ``dest``.

    :param kernel: Look for the vendor kernel too, if this fw2tar can.
    :return: The root filesystem archive. fw2tar's manifest and the kernel
        archive are next to it.
    :raises ExtractionError: if there is no complete root filesystem.
    """
    firmware, dest = Path(firmware), Path(dest)
    # The one that keeps owners and modes without being root.
    fw2tar = shutil.which("fakeroot_fw2tar")
    if fw2tar is None:
        raise ExtractionError(
            f"{firmware} is not a .tar.gz archive of a root filesystem, and there is no "
            "fw2tar here to extract one from it")
    base = dest / firmware.stem
    cmd = [fw2tar, "--timeout", str(EXTRACTOR_TIMEOUT), "--output", str(base)]
    if kernel and fw2tar_finds_kernels(fw2tar):
        cmd.append("--kernel")
    cmd.append(str(firmware.resolve()))

    logger.info(f"Extracting the root filesystem from {firmware}")
    with open(dest / LOG, "w") as log:
        process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True, errors="replace", env=tool_env())
        for line in process.stdout:
            sys.stderr.write(line)
            log.write(line)
        status = process.wait()

    archive = base.with_name(base.name + ".rootfs.tar.gz")
    by_hand = ("Run fw2tar on it yourself to try other options, and pass the "
               ".rootfs.tar.gz to 'penguin init'. See 'fw2tar --help'.")
    if status == _CUT_SHORT:
        raise ExtractionError(
            f"The extraction of {firmware} ran out of time, so files are missing. {by_hand}")
    if status == _NOT_FOUND or (status == 0 and not archive.is_file()):
        raise ExtractionError(f"fw2tar found no root filesystem in {firmware}. {by_hand}")
    if status != 0:
        raise ExtractionError(f"fw2tar failed on {firmware} (exit status {status})")
    return archive


def keep_record(firmware: str | Path, archive: Path, proj_dir: str | Path) -> None:
    """Keep in the project how its root filesystem was made."""
    dest = Path(proj_dir, EXTRACTION_DIR)
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(archive.with_name(LOG), dest / LOG)
    manifest = json.loads(archive.with_name(archive.name + ".manifest.json").read_bytes())
    manifest["file"] = Path(firmware).name
    with open(dest / MANIFEST, "w") as f:
        json.dump(manifest, f, indent=2)
    for path in [dest, *dest.iterdir()]:
        os.chmod(path, 0o777 if path.is_dir() else 0o666)
