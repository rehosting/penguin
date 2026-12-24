"""In-place harness coverage for the Nvram2 intervention plugin
(pyplugins/interventions/nvram2.py), driven host-side with no PANDA/guest.

Most tests load with ``call_init=False`` (the class still imports, so its
class-body ``@plugins.subscribe`` decorators register) and set the handful of
attributes the get/set/clear handlers actually use. The event handlers themselves are plain host
logic: normalize the tmpfs key, append a CSV row, and mutate the set-value state.
"""
import csv
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from penguin import penguin_prep
from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
LIVE_IMAGE = REPO_ROOT / "pyplugins" / "core" / "live_image.py"
NVRAM2 = REPO_ROOT / "pyplugins" / "interventions" / "nvram2.py"

# Guest passes the full tmpfs path; the plugin keeps what is below the store.
STORE = "/igloo/libnvram_tmpfs/"
KEY = STORE + "wan_proto"


def _load(tmp_path, log_mask=3):
    """Load nvram2 without running __init__ and wire the minimal handler state."""
    lp = load_pyplugin(str(NVRAM2), outdir=tmp_path, call_init=False)
    p = lp.plugin
    p.outdir = str(tmp_path)
    p.logging_enabled = True
    p.log_mask = log_mask
    p.state = {}
    p.removed = set()
    p.config_keys = set()
    p.persist = False
    p.persist_path = None
    p.log_row("key", "operation", "value")  # header, as real __init__ does
    return lp, p


def _rows(tmp_path):
    return (tmp_path / "nvram.csv").read_text().splitlines()


def test_get_hit_and_miss_are_logged(tmp_path):
    lp, _p = _load(tmp_path)
    lp.dispatch("igloo_nvram_get_hit", None, KEY)
    lp.dispatch("igloo_nvram_get_miss", None, KEY)
    assert _rows(tmp_path)[1:] == ["wan_proto,hit,", "wan_proto,miss,"]


def test_set_logs_and_updates_state(tmp_path):
    lp, p = _load(tmp_path)
    lp.dispatch("igloo_nvram_set", None, KEY, "dhcp")
    assert _rows(tmp_path)[1:] == ["wan_proto,set,dhcp"]
    assert p.state == {"wan_proto": "dhcp"}


def test_clear_logs_and_pops_state(tmp_path):
    lp, p = _load(tmp_path)
    lp.dispatch("igloo_nvram_set", None, KEY, "dhcp")
    lp.dispatch("igloo_nvram_clear", None, KEY)
    assert _rows(tmp_path)[-1] == "wan_proto,clear,"
    assert p.state == {}


def test_key_without_slash_is_ignored(tmp_path):
    lp, _p = _load(tmp_path)
    lp.dispatch("igloo_nvram_get_hit", None, "bare_key")
    assert _rows(tmp_path) == ["key,operation,value\n".strip()]  # header only


def test_logging_enabled_returns_mask(tmp_path):
    lp, _p = _load(tmp_path, log_mask=3)
    assert lp.dispatch("igloo_nvram_logging_enabled", None) == [3]


def _boot(tmp_path, monkeypatch, nvram, **args):
    """Load nvram2 as a run does, __init__ included.
    Returns the plugin and the nvram values its guest would start with."""
    lp = load_pyplugin(str(NVRAM2), outdir=tmp_path, call_init=False, args={
        "conf": {"nvram": dict(nvram)}, "proj_dir": str(tmp_path),
        "statedir": str(tmp_path), "persist": True, **args})
    lp.plugin.__init__()
    # Saved values are bytes by now; config values are as in the config.
    return lp, {k: v.decode("latin-1") if isinstance(v, bytes) else v
                for k, v in lp.plugin.get_arg("conf")["nvram"].items()}


def test_persisted_sets_reach_the_next_boot(tmp_path, monkeypatch):
    config = {"wan_proto": "static", "lan_ip": "192.168.1.1"}
    lp, seen = _boot(tmp_path, monkeypatch, config)
    assert seen == config
    lp.dispatch("igloo_nvram_set", None, KEY, "dhcp")
    lp.dispatch("igloo_nvram_set", None, "/igloo/libnvram_tmpfs/count", "42")
    lp.dispatch("igloo_nvram_set", None, "/igloo/libnvram_tmpfs/gone", "x")
    lp.dispatch("igloo_nvram_clear", None, "/igloo/libnvram_tmpfs/gone")
    lp.plugin.uninit()

    _lp, seen = _boot(tmp_path, monkeypatch, config)
    assert seen == {"wan_proto": "dhcp", "lan_ip": "192.168.1.1", "count": "42"}

    _lp, seen = _boot(tmp_path, monkeypatch, config, persist=False)
    assert seen == config


def test_persist_without_logging_still_asks_for_sets(tmp_path, monkeypatch):
    lp, _seen = _boot(tmp_path, monkeypatch, {}, logging=False)
    assert lp.dispatch("igloo_nvram_logging_enabled", None) == [2]


def _tmpfs(key):
    return f"/igloo/libnvram_tmpfs/{key}"


def _saved(tmp_path):
    return yaml.safe_load((tmp_path / "nvram_state.yaml").read_text())


def test_removed_config_keys_stay_removed(tmp_path, monkeypatch):
    config = {"wan_proto": "static", "lan_ip": "192.168.1.1", "count": 1}
    lp, _seen = _boot(tmp_path, monkeypatch, config)
    lp.dispatch("igloo_nvram_clear", None, KEY)
    lp.dispatch("igloo_nvram_set", None, _tmpfs("lan_ip"), "10.0.0.1")
    lp.dispatch("igloo_nvram_clear", None, _tmpfs("lan_ip"))
    lp.dispatch("igloo_nvram_clear", None, _tmpfs("not_in_config"))
    lp.plugin.uninit()
    assert _saved(tmp_path) == {"nvram": {}, "removed": ["lan_ip", "wan_proto"]}

    # A boot that touches neither key keeps the removals; a changed config
    # value doesn't undo them.
    lp, seen = _boot(tmp_path, monkeypatch, {**config, "wan_proto": "pppoe"})
    assert seen == {"count": 1}
    lp.plugin.uninit()

    # Setting the key again does.
    lp, seen = _boot(tmp_path, monkeypatch, config)
    assert seen == {"count": 1}
    lp.dispatch("igloo_nvram_set", None, KEY, "dhcp")
    lp.plugin.uninit()
    assert _saved(tmp_path) == {"nvram": {"wan_proto": "dhcp"}, "removed": ["lan_ip"]}

    _lp, seen = _boot(tmp_path, monkeypatch, config)
    assert seen == {"wan_proto": "dhcp", "count": 1}

    _lp, seen = _boot(tmp_path, monkeypatch, config, persist=False)
    assert seen == config


def test_state_file_without_removals(tmp_path, monkeypatch):
    # The only format before removals were saved, and still what a run with
    # nothing removed writes.
    text = "nvram:\n  wan_proto: dhcp\n"
    (tmp_path / "nvram_state.yaml").write_text(text)
    lp, seen = _boot(tmp_path, monkeypatch, {"wan_proto": "static", "lan_ip": "192.168.1.1"})
    assert seen == {"wan_proto": "dhcp", "lan_ip": "192.168.1.1"}
    lp.plugin.uninit()
    assert (tmp_path / "nvram_state.yaml").read_text() == text


def test_hand_edited_state(tmp_path, monkeypatch):
    # Empty sections, unquoted numeric keys, and a key in both sections.
    path = tmp_path / "nvram_state.yaml"
    path.write_text("nvram:\nremoved:\n- 101\n")
    _lp, seen = _boot(tmp_path, monkeypatch, {"101": "a", "lan_ip": "192.168.1.1"})
    assert seen == {"lan_ip": "192.168.1.1"}
    path.write_text("nvram:\n  lan_ip: 10.0.0.1\nremoved:\n- lan_ip\n")
    _lp, seen = _boot(tmp_path, monkeypatch, {"lan_ip": "192.168.1.1"})
    assert seen == {"lan_ip": "10.0.0.1"}
    path.write_text("nvram:\n  lan_ip: 10.0.0.1\nremoved:\n")
    _lp, seen = _boot(tmp_path, monkeypatch, {"lan_ip": "192.168.1.1"})
    assert seen == {"lan_ip": "10.0.0.1"}


def test_snapshot_carries_removals(tmp_path, monkeypatch):
    config = {"wan_proto": "static", "lan_ip": "192.168.1.1"}
    src, _seen = _boot(tmp_path, monkeypatch, config)
    src.dispatch("igloo_nvram_clear", None, KEY)
    src.dispatch("igloo_nvram_set", None, _tmpfs("lan_ip"), "10.0.0.1")
    snap = src.plugin.save_state()

    # The restoring run starts from its own saved state; the snapshot's wins.
    (tmp_path / "nvram_state.yaml").write_text("nvram:\n  wan_proto: dhcp\nremoved:\n- lan_ip\n")
    dst, _seen = _boot(tmp_path, monkeypatch, config)
    dst.plugin.load_state(snap)
    dst.plugin.uninit()
    assert _saved(tmp_path) == {"nvram": {"lan_ip": "10.0.0.1"}, "removed": ["wan_proto"]}

    # A snapshot from before removals were saved.
    dst, _seen = _boot(tmp_path, monkeypatch, config)
    dst.plugin.load_state({"state": {"wan_proto": "dhcp"}})
    assert dst.plugin.state == {"wan_proto": "dhcp", "lan_ip": "10.0.0.1"}
    assert dst.plugin.removed == set()


def test_saved_values_go_back_as_the_same_bytes(tmp_path, monkeypatch):
    """Bytes over 0x7f must not grow each time a value is saved and loaded."""
    monkeypatch.setattr(penguin_prep, "add_lib_inject_all_abis", lambda *a, **k: None)
    (tmp_path / "nvram_state.yaml").write_text("nvram: {n: 5, hand: '\u20ac'}\n")
    raw = bytes(range(1, 256))
    for _ in range(3):
        lp, _seen = _boot(tmp_path, monkeypatch, {"cfg": "caf\u00e9"})
        conf = {"nvram": lp.plugin.get_arg("conf")["nvram"], "static_files": {}}
        penguin_prep.prep_config(conf, None)
        seen = {k.rsplit("/", 1)[1]: f["contents"] for k, f in conf["static_files"].items()
                if f["type"] == "inline_file"}
        # the guest reads the value and sets it again
        value = seen.get("v", raw)
        assert value == raw
        lp.dispatch("igloo_nvram_set", None, _tmpfs("v"), value.decode("latin-1"))
        lp.plugin.uninit()
    assert seen["cfg"] == "caf\u00e9".encode()     # from the config: UTF-8, as before
    assert seen["n"] == b"5"
    assert seen["hand"] == "\u20ac".encode()


@pytest.mark.parametrize("text", ["nvram: {wan_proto: 'dhcp", "- a\n", "nvram: 5\n"])
def test_damaged_state_is_kept(tmp_path, monkeypatch, text):
    """A typo in a hand-edited file must not cost what earlier runs saved."""
    (tmp_path / "nvram_state.yaml").write_text(text)
    lp, seen = _boot(tmp_path, monkeypatch, {"lan_ip": "192.168.1.1"})
    assert seen == {"lan_ip": "192.168.1.1"}
    lp.plugin.uninit()
    assert _saved(tmp_path) == {"nvram": {}}
    assert (tmp_path / "nvram_state.yaml.damaged").read_text() == text


def test_a_failed_save_leaves_the_old_state(tmp_path, monkeypatch):
    lp, _seen = _boot(tmp_path, monkeypatch, {})
    lp.dispatch("igloo_nvram_set", None, KEY, "dhcp")
    lp.plugin.uninit()
    lp.plugin.state["bad"] = object()   # yaml stops in the middle of the file
    lp.plugin.uninit()
    assert _saved(tmp_path) == {"nvram": {"wan_proto": "dhcp"}}


def test_keys_with_a_slash(tmp_path, monkeypatch):
    """Such as Broadcom's pci/1/1/macaddr: not to be saved as macaddr."""
    config = {"pci/1/1/macaddr": "a", "pci/2/1/macaddr": "b", "macaddr": "c"}
    lp, _seen = _boot(tmp_path, monkeypatch, config)
    lp.dispatch("igloo_nvram_get_hit", None, STORE + "pci/1/1/macaddr")
    lp.dispatch("igloo_nvram_set", None, STORE + "pci/1/1/macaddr", "new")
    lp.dispatch("igloo_nvram_clear", None, STORE + "pci/2/1/macaddr")
    lp.plugin.uninit()
    assert _rows(tmp_path)[1:] == ["pci/1/1/macaddr,hit,", "pci/1/1/macaddr,set,new", "pci/2/1/macaddr,clear,"]

    _lp, seen = _boot(tmp_path, monkeypatch, config)
    assert seen == {"pci/1/1/macaddr": "new", "macaddr": "c"}


@pytest.mark.parametrize("value", ["1,2", 'say "hi"', "line 1\nline 2\r\n", "", "caf\xe9"])
def test_each_operation_is_one_csv_row(tmp_path, value):
    lp, _p = _load(tmp_path)
    lp.dispatch("igloo_nvram_set", None, KEY, value)
    with open(tmp_path / "nvram.csv", newline="") as f:
        assert list(csv.reader(f)) == [["key", "operation", "value"], ["wan_proto", "set", value]]


@pytest.mark.skipif(not shutil.which("cp"), reason="needs cp")
def test_boot_script_copies_every_key(tmp_path):
    """The guest's boot script fills the store: also from keys that `*` skips or cp leaves out."""
    script = (REPO_ROOT / "src/resources/source.d/20_populate_nvram.sh").read_text()
    copy = [line for line in script.splitlines() if " cp " in line]
    assert len(copy) == 1
    config, store = tmp_path / "libnvram", tmp_path / "tmpfs"
    keys = ["plain", ".dot", "with space", "pci/1/1/macaddr"]
    for key in keys:
        (config / key).parent.mkdir(parents=True, exist_ok=True)
        (config / key).write_text(key)
    store.mkdir()
    line = (copy[0].replace("/igloo/utils/busybox ", "")
            .replace("/igloo/libnvram_tmpfs", str(store)).replace("/igloo/libnvram", str(config)))
    subprocess.run(["sh", "-c", line], check=True)
    assert sorted(str(p.relative_to(store)) for p in store.rglob("*") if p.is_file()) == sorted(keys)


def test_odd_keys_do_not_stop_the_run(tmp_path, monkeypatch):
    """Each of these used to end the run while the guest's files were staged."""
    nvram = {"": "x", "a/": "x", ".": "x", "../up": "x", "b/../../up": "x", "k" * 256: "x", "lan/ip": "x", "lan": "1",
             "k" * 255: "1", ".dot": "1", "pci/1/1/macaddr": "1", "a..b": "1", "with space": "", "caf\xe9": "1"}
    seen = []
    monkeypatch.setattr(penguin_prep.logger, "warning", seen.append)
    monkeypatch.setattr(penguin_prep, "add_lib_inject_all_abis", lambda *a, **k: None)
    conf = {"core": {"arch": "armel"}, "nvram": nvram, "static_files": {}}
    penguin_prep.prep_config(conf, str(tmp_path))
    staged = {p.removeprefix("/igloo/libnvram/") for p, a in conf["static_files"].items() if a["type"] == "inline_file"}
    assert staged == {k for k, v in nvram.items() if v != "x"}
    assert len(seen) == 7

    lp = load_pyplugin(str(LIVE_IMAGE), outdir=tmp_path, args={"conf": conf, "proj_dir": str(tmp_path)})
    monkeypatch.setattr(lp.plugin, "_stage_tool_closure", lambda *a: None)
    lp.plugin._generate_setup_script()
    store = Path(lp.plugin.staged_dir) / "igloo" / "libnvram"
    assert {str(p.relative_to(store)) for p in store.rglob("*") if p.is_file()} == staged
