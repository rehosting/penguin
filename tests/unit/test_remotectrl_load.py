"""What RemoteCtrl answers to load_plugin, with the real plugin manager."""
import textwrap
from pathlib import Path

import pytest

from penguin.plugin_manager import IGLOOPluginManager
from penguin.testing import load_pyplugin

REMOTECTRL = Path(__file__).resolve().parents[2] / "pyplugins" / "interventions" / "remotectrl.py"


@pytest.fixture
def load(tmp_path, monkeypatch):
    for name, init in (("good", "pass"), ("broken", "raise RuntimeError('boom')")):
        (tmp_path / f"{name}.py").write_text(textwrap.dedent(f"""
            from penguin import Plugin

            class {name.title()}Class(Plugin):
                def __init__(self):
                    {init}
            """))
    lp = load_pyplugin(str(REMOTECTRL), outdir=tmp_path, call_init=False)
    manager = IGLOOPluginManager()
    manager.initialize(None, {
        "plugins": {"off": {"enabled": False}}, "proj_dir": str(tmp_path),
        "plugin_path": str(tmp_path), "outdir": str(tmp_path / "out")})
    (tmp_path / "out").mkdir()
    monkeypatch.setitem(type(lp.plugin)._handle_load_plugin.__globals__, "plugins", manager)
    return lambda name, **args: lp.plugin._handle_load_plugin({"name": name, "args": args})


def test_loaded_then_already_loaded(load):
    assert load("good") == {"status": "success", "message": "Plugin 'good' loaded successfully"}
    assert load("good") == {"status": "success", "message": "Plugin 'good' is already loaded"}
    answer = load("good", size=3)
    assert answer["status"] == "error" and "already loaded" in answer["message"]


def test_disabled_in_the_config(load):
    answer = load("off")
    assert answer["status"] == "error" and "the config disables it" in answer["message"]


@pytest.mark.parametrize("name, reason", [("broken", "boom"), ("missing", "missing")])
def test_failures(load, name, reason):
    answer = load(name)
    assert answer["status"] == "error" and reason in answer["message"].split("loaded:")[1]
