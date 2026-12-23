"""HookLogger.list_hooks says whether the guest has placed each hook."""
from pathlib import Path
from types import SimpleNamespace

from penguin.testing import load_pyplugin

PLUGINS = Path(__file__).resolve().parents[2] / "pyplugins"


def test_uprobe_placement(tmp_path, igloo_ko_isf):
    plugin = load_pyplugin(str(PLUGINS / "apis/uprobes.py"), outdir=tmp_path, real_isf=igloo_ko_isf,
                           call_init=False).plugin
    plugin._handle_to_probe_ids = {"a": [7, 8]}
    plugin._failed_handles = {"b"}
    plugin._hook_info = {7: {"offset": 0x40}, 8: {"offset": 0x80}}
    assert plugin.placement("a") == {"state": "placed", "offsets": [0x40, 0x80]}
    assert plugin.placement("b") == {"state": "failed", "offsets": []}
    assert plugin.placement("c") == {"state": "pending", "offsets": []}


def test_a_hook_is_placed_when_all_its_probes_are(tmp_path):
    states = {"a": {"state": "placed", "offsets": [64]}, "b": {"state": "pending", "offsets": []},
              "c": {"state": "failed", "offsets": []}}
    plugin = load_pyplugin(str(PLUGINS / "analysis/hooklogger.py"), outdir=tmp_path, call_init=False, doubles={
        "uprobes": SimpleNamespace(placement=states.get),
        "syscalls": SimpleNamespace(placement=lambda handle: "placed")}).plugin
    hooks = {1: [("uprobe", "a")], 2: [("uprobe", "a"), ("uprobe", "b")], 3: [("uprobe", "a"), ("uprobe", "c")],
             4: [("syscall", "x")], 5: []}
    plugin.hooks_by_id = {i: {"type": "t", "raw_action": "", "name": "sys_x", "handles": h}
                          for i, h in hooks.items()}
    listed = plugin.list_hooks()
    assert [h["state"] for h in listed] == ["placed", "pending", "failed", "placed", "pending"]
    assert listed[0]["offsets"] == [64] and listed[3]["target"] == "sys_x"
