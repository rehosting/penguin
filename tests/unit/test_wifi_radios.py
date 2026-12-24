"""core.wifi_radios: the simulated Wi-Fi radio count on the kernel cmdline."""

import inspect
import logging

import pytest

from penguin import penguin_run
from penguin.penguin_config import structure
from penguin.penguin_run import render_kernel_append, wifi_radios_cmdline
from penguin.utils import boot_fingerprint

LOG = logging.getLogger("test_wifi_radios")


def _cmdline(version, env=None, append="", **core):
    base = render_kernel_append(["console=ttyS0", "rw", "quiet"], env or {}, append)
    return base, wifi_radios_cmdline(base, {"core": core}, version, LOG)


@pytest.mark.parametrize("core,radios", [
    ({}, 0), ({"wifi_radios": None}, 0), ({"wifi_radios": 0}, 0), ({"wifi_radios": 2}, 2),
])
def test_6_13_gets_the_count(core, radios, caplog):
    base, cmdline = _cmdline((6, 13), **core)
    assert cmdline == f"{base} mac80211_hwsim.radios={radios}"
    assert not caplog.records


def test_4_10_is_unchanged(caplog):
    base, cmdline = _cmdline((4, 10))
    assert cmdline == base
    assert not caplog.records


def test_4_10_with_radios_is_unchanged_with_a_warning(caplog):
    base, cmdline = _cmdline((4, 10), wifi_radios=2)
    assert cmdline == base
    assert "core.wifi_radios is 2" in caplog.text and "4.10" in caplog.text


@pytest.mark.parametrize("where", [
    {"env": {"mac80211_hwsim.radios": "1"}},
    {"env": {"mac80211-hwsim.radios": 1}},
    {"append": "nokaslr mac80211_hwsim.radios=1"},
])
@pytest.mark.parametrize("radios", [0, 3])
def test_value_set_by_hand_wins(where, radios, caplog):
    base, cmdline = _cmdline((6, 13), wifi_radios=radios, **where)
    assert cmdline == base
    # Only worth a warning when the setting asked for something else
    assert ("core.wifi_radios is ignored" in caplog.text) == bool(radios)


def test_other_hwsim_parameters_do_not_count():
    _, cmdline = _cmdline((6, 13), append="mac80211_hwsim.channels=2")
    assert cmdline.endswith(" mac80211_hwsim.radios=0")


def test_run_config_adds_it_before_the_size_check():
    src = inspect.getsource(penguin_run.run_config)
    assert src.index("render_kernel_append(") < src.index("wifi_radios_cmdline(")
    assert src.index("wifi_radios_cmdline(") < src.index("check_cmdline_size(")


@pytest.mark.parametrize("value,ok", [(0, True), (100, True), (-1, False), (101, False)])
def test_schema_bounds_match_the_driver(value, ok):
    # mac80211_hwsim refuses to start outside 0..100
    if ok:
        structure.Patch(core={"wifi_radios": value})
    else:
        with pytest.raises(ValueError):
            structure.Patch(core={"wifi_radios": value})


def test_fingerprint_changes_only_when_radios_are_set(tmp_path):
    def fp(**core):
        return boot_fingerprint(str(tmp_path), {"core": {
            "arch": "x86_64", "kernel": "/igloo_static/kernels/6.13/bzImage.x86_64", **core}})
    # The default keeps the fingerprint of snapshots saved before the setting
    assert fp() == fp(wifi_radios=0) == fp(wifi_radios=None)
    assert len({fp(), fp(wifi_radios=1), fp(wifi_radios=2)}) == 3
