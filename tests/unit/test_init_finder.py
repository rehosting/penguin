"""InitFinder's name filter and executable check.

Built against a small extracted-filesystem tree: names with "start" as a word
stay candidates while restart/startup helpers do not, a non-executable file is
dropped, and symlinks are resolved inside the firmware root, not on the host.
"""
import os
from pathlib import Path

from penguin.init_plugin import InitContext
from penguin.plugin_manager import _import_plugin_classes

REPO_ROOT = Path(__file__).resolve().parents[2]
InitFinder = dict(
    _import_plugin_classes(str(REPO_ROOT / "pyplugins/init/init_finder.py"))
)["InitFinder"]


def _finder(root: Path):
    plugin = InitFinder.__new__(InitFinder)
    plugin.ctx = InitContext(
        fs_archive=root / "unused.tar.gz",
        extracted_fs=root,
        proj_dir=root,
        static_dir=root / "static",
        patch_dir=root / "static_patches",
    )
    return plugin


def _file(root: Path, rel: str, mode: int = 0o755) -> None:
    p = root / rel.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("#!/bin/sh\n")
    p.chmod(mode)


def test_start_names_and_executable_check(tmp_path):
    fs = tmp_path / "fs"
    for rel in ("/etc/rc.start", "/bin/start", "/etc/start.sh", "/etc/rc_start",
                "/etc/restart", "/etc/startup", "/sbin/start-stop-daemon"):
        _file(fs, rel)
    _file(fs, "/sbin/init", mode=0o644)          # not executable
    inits = _finder(fs).inits
    assert set(inits) == {"/etc/rc.start", "/bin/start", "/etc/start.sh", "/etc/rc_start"}


def test_absolute_symlink_resolves_inside_the_firmware_root(tmp_path):
    fs = tmp_path / "fs"
    _file(fs, "/bin/busybox")
    _file(fs, "/bin/notexec", mode=0o644)
    (fs / "sbin").mkdir()
    os.symlink("/bin/busybox", fs / "sbin" / "init")
    os.symlink("/bin/notexec", fs / "sbin" / "preinit")
    # A link whose target exists on the host but not in the firmware.
    os.symlink("/bin/sh", fs / "sbin" / "rcS")
    assert _finder(fs).inits == ["/sbin/init"]


def test_preferred_inits_rank_first(tmp_path):
    fs = tmp_path / "fs"
    _file(fs, "/etc/rc.start")
    _file(fs, "/sbin/init")
    assert _finder(fs).inits == ["/sbin/init", "/etc/rc.start"]
