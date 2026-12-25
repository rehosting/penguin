"""uboot.log: each value written to a variable, and each unset variable read."""
from pathlib import Path

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
UBOOT = REPO_ROOT / "pyplugins" / "hyper" / "uboot.py"


def test_log_has_every_value_and_missing_name_once(tmp_path):
    p = load_pyplugin(str(UBOOT), outdir=tmp_path, args={"conf": {"uboot_env": {}}}).plugin
    for value in ("1", "2", "2", "3"):
        p.cmd_fw_setenv("bootcount", value)
    p.cmd_fw_getenv("serverip")
    p.cmd_fw_getenv("serverip")
    p.cmd_fw_setenv("serverip", "10.0.0.1")
    assert (tmp_path / "uboot.log").read_text().splitlines() == [
        "bootcount=1", "bootcount=2", "bootcount=3", "serverip", "serverip=10.0.0.1"]
