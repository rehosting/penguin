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

from penguin import getColoredLogger, layout as fs_layout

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


def fw2tar_help(fw2tar: str | None) -> str:
    if not fw2tar:
        return ""
    return subprocess.run(
        [fw2tar, "--help"], capture_output=True, text=True, env=tool_env()).stdout


def fw2tar_finds_kernels(fw2tar: str | None) -> bool:
    return "--kernel" in fw2tar_help(fw2tar)


def extract(firmware: str | Path, dest: str | Path, kernel: bool = True,
            interactive: bool = False, layout: str | None = None) -> Path:
    """
    Extract ``firmware`` into the directory ``dest``.

    :param kernel: Look for the vendor kernel too, if this fw2tar can.
    :param interactive: Ask which filesystem is the root and where the others go.
    :param layout: A file with those answers, or ``suggested`` for fw2tar's own.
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
    can = fw2tar_help(fw2tar)
    if kernel and "--kernel" in can:
        cmd.append("--kernel")
    lists = "--filesystems" in can
    if lists:
        cmd.append("--filesystems")
    elif interactive or layout:
        raise ExtractionError("This fw2tar cannot list the filesystems of an image")
    wanted = None
    if layout and layout != fs_layout.USE_SUGGESTED:
        try:
            wanted = fs_layout.read(layout)
        except fs_layout.LayoutError as e:
            raise ExtractionError(e) from None
        if wanted.get("extractor"):
            # The ids in the layout are from its list.
            cmd += ["--extractors", str(wanted["extractor"])]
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
    if lists:
        try:
            _apply_layout(fw2tar, base, interactive, wanted, layout is not None)
        except fs_layout.LayoutError as e:
            raise ExtractionError(f"Cannot use the layout: {e}") from None
    return archive


def _apply_layout(fw2tar: str, base: Path, interactive: bool, wanted: dict | None, given: bool) -> None:
    filesystems = base.with_name(base.name + ".filesystems")
    if not filesystems.is_dir():
        if interactive or given:
            raise fs_layout.LayoutError("fw2tar wrote no list of the filesystems")
        return
    dest = filesystems.parent
    index = fs_layout.load_index(filesystems)
    shutil.copyfile(filesystems / fs_layout.INDEX, dest / fs_layout.INDEX)

    if interactive:
        def try_out(answer):
            draft = fs_layout.save(answer, dest / "draft.json")
            return fs_layout.check(fw2tar, filesystems, draft, tool_env())
        wanted = fs_layout.ask(index, try_out)
    elif given and wanted is None:
        wanted = fs_layout.suggested(index)

    if wanted is None:
        missing = fs_layout.left_out(index)
        if missing:
            fs_layout.save(fs_layout.suggested(index), dest / fs_layout.SUGGESTED)
            logger.warning(
                "Left out other filesystems that this firmware mounts: "
                f"{fs_layout.printable(', '.join(missing))}. "
                "Add --layout suggested to include them, or --interactive to choose")
        return
    said = fs_layout.build(
        fw2tar, filesystems, fs_layout.save(wanted, dest / fs_layout.LAYOUT), base, tool_env())
    sys.stderr.write(said)
    with open(dest / LOG, "a") as log:
        log.write(said)


def keep_record(firmware: str | Path, archive: Path, proj_dir: str | Path) -> None:
    """Keep in the project how its root filesystem was made."""
    dest = Path(proj_dir, EXTRACTION_DIR)
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(archive.with_name(LOG), dest / LOG)
    for name in (fs_layout.INDEX, fs_layout.LAYOUT, fs_layout.SUGGESTED):
        if archive.with_name(name).is_file():
            shutil.copyfile(archive.with_name(name), dest / name)
    manifest = json.loads(archive.with_name(archive.name + ".manifest.json").read_bytes())
    manifest["file"] = Path(firmware).name
    with open(dest / MANIFEST, "w") as f:
        json.dump(manifest, f, indent=2)
    for path in [dest, *dest.iterdir()]:
        os.chmod(path, 0o777 if path.is_dir() else 0o666)
