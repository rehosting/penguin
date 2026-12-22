"""Host-side tests for `/dev/mtdN` pseudofiles, which mtd.py turns into native
MTD devices (pyplugins/hyperfile/mtd.py `_migrate_pseudofiles`).

The guest sees them through the kernel's own /proc/mtd, in creation order, so
the result must not depend on the order of the entries in the config
(penguin#345), and a model that can't be migrated must say so.
"""
import itertools
from pathlib import Path

import pytest

from penguin.testing import load_pyplugin

MTD = Path(__file__).resolve().parents[2] / "pyplugins" / "hyperfile" / "mtd.py"


def _load(tmp_path, isf, pseudofiles, devices=None, monkeypatch=None):
    lp = load_pyplugin(str(MTD), outdir=tmp_path, real_isf=isf, call_init=False,
                       args={"devices": devices or {}, "pseudofiles": pseudofiles,
                             "proj_dir": str(tmp_path)})
    warnings = []
    lp.plugin.logger.warning = warnings.append
    lp.plugin.__init__()
    return lp.plugin, warnings


def _const(name, val):
    return {"name": name, "read": {"model": "const_buf", "val": val}}


def _created(plugin):
    return [(d["id"], d["name"], d["val"]) for d in plugin.internal_devices]


@pytest.mark.parametrize("order", list(itertools.permutations(range(3))))
def test_result_does_not_depend_on_config_order(tmp_path, igloo_ko_isf, order):
    entries = [("/dev/mtd0", _const("config", "a")),
               ("/dev/mtd1", _const("config", "b")),
               ("/dev/mtd2", _const("flash", "c"))]
    plugin, warnings = _load(tmp_path, igloo_ko_isf, dict(entries[i] for i in order))
    assert _created(plugin) == [(0, "config", b"a"), (1, "config", b"b"), (2, "flash", b"c")]
    assert len(warnings) == 1 and "'config'" in warnings[0]


def test_native_device_wins_over_a_pseudofile_of_the_same_name(tmp_path, igloo_ko_isf):
    devices = {"config": {"id": 4, "model": "const_buf", "val": b"native"}}
    plugin, warnings = _load(tmp_path, igloo_ko_isf,
                             {"/dev/mtd0": _const("config", "legacy")}, devices)
    assert _created(plugin) == [(4, "config", b"native")]
    assert "/dev/mtd0" in warnings[0]
    assert "mtd4 ('config') is mtd0" in warnings[1]
    assert list(devices) == ["config"]      # the user's config isn't edited


@pytest.mark.parametrize("details,warns", [
    ({"read": {"model": "from_file", "filename": "flash.bin"}}, True),
    ({"read": {"model": "zero"}}, False),
    ({"name": "fakemtd"}, False),
    (None, False),
])
def test_unsupported_read_model_is_reported(tmp_path, igloo_ko_isf, details, warns):
    plugin, warnings = _load(tmp_path, igloo_ko_isf, {"/dev/mtd0": details})
    assert plugin.internal_devices[0]["model"] == "zeros"
    assert bool(warnings) is warns
    if warns:
        assert "from_file" in warnings[0] and "/dev/mtd0" in warnings[0]


def test_a_gap_in_the_numbers_is_reported(tmp_path, igloo_ko_isf):
    """The kernel gives out MTD numbers in creation order, so /dev/mtd4 with
    nothing at 1-3 shows up in the guest as mtd1."""
    entries = {"/dev/mtd4": _const("gap", "x"), "/dev/mtd0": _const("first", "y")}
    _plugin, warnings = _load(tmp_path, igloo_ko_isf, entries)
    assert len(warnings) == 1
    assert "mtd4 ('gap') is mtd1" in warnings[0] and "first" not in warnings[0]
