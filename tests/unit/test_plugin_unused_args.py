"""
Configured arguments that a plugin without an ``Args`` schema never uses are
reported when the plugin loads (IGLOOPluginManager._warn_unused_args). The
plugin still loads: this is a warning, not an error.
"""

import logging

import pytest

from penguin.plugin_manager import IGLOOPluginManager


@pytest.fixture
def load(tmp_path, monkeypatch, caplog):
    """load(source, plugin_args) -> (plugin, warning messages)"""
    monkeypatch.delattr(IGLOOPluginManager, "instance", raising=False)
    mgr = IGLOOPluginManager()
    out = tmp_path / "out"
    out.mkdir()
    plugin_path = tmp_path / "pyplugins"
    plugin_path.mkdir()

    def _load(source, plugin_args, name="myplug"):
        proj = tmp_path / "proj"
        (proj / "plugins").mkdir(parents=True, exist_ok=True)
        (proj / "plugins" / f"{name}.py").write_text(source)
        mgr.initialize(object(), {
            "plugins": {name: plugin_args}, "proj_dir": str(proj),
            "plugin_path": str(plugin_path), "outdir": str(out), "conf": {},
        })
        mgr.logger = logging.getLogger("test_plugin_unused_args")
        with caplog.at_level(logging.WARNING, logger=mgr.logger.name):
            mgr.load_plugin(name)
        return mgr.get_plugin_by_name(name), [
            r.getMessage() for r in caplog.records if r.name == mgr.logger.name]

    yield _load
    monkeypatch.delattr(IGLOOPluginManager, "instance", raising=False)


READS_TIMEOUT = """
from penguin import Plugin
class MyPlug(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.timeout = self.get_arg("timeout") or 10
"""


def test_misspelt_argument_warns_and_plugin_still_loads(load):
    plugin, warnings = load(READS_TIMEOUT, {"timeuot": 3})
    assert plugin.timeout == 10
    assert len(warnings) == 1
    assert "'myplug' does not use argument(s): timeuot." in warnings[0]
    # Names what it does read, without the ones every plugin gets.
    assert "Arguments it reads: timeout." in warnings[0]


def test_used_argument_and_config_keys_do_not_warn(load):
    plugin, warnings = load(READS_TIMEOUT, {
        "timeout": 3, "enabled": True, "depends_on": None,
        "description": "d", "version": "1"})
    assert plugin.timeout == 3
    assert warnings == []


def test_argument_read_after_init_does_not_warn(load):
    _, warnings = load("""
from penguin import Plugin
class MyPlug(Plugin):
    def __init__(self): pass
    def later(self): return self.get_arg("limit")
    def later2(self): return self.args.depth
""", {"limit": 1, "depth": 2})
    assert warnings == []


def test_argument_with_a_computed_name_does_not_warn(load):
    _, warnings = load("""
from penguin import Plugin
class MyPlug(Plugin):
    def __init__(self):
        self.v = [self.get_arg("opt_" + s) for s in ("a", "b")]
""", {"opt_a": 1})
    assert warnings == []


def test_reading_all_arguments_does_not_warn(load):
    plugin, warnings = load("""
from penguin import Plugin
class MyPlug(Plugin):
    def __init__(self):
        self.everything = dict(self.args.args)
""", {"anything": 1})
    assert plugin.everything["anything"] == 1
    assert warnings == []


def test_argument_read_by_an_imported_base_class_does_not_warn(load, tmp_path, monkeypatch):
    (tmp_path / "unused_args_base.py").write_text("""
from penguin import Plugin
class Base(Plugin):
    def later(self): return self.get_arg("from_base")
""")
    monkeypatch.syspath_prepend(str(tmp_path))
    _, warnings = load("""
import unused_args_base
class MyPlug(unused_args_base.Base):
    def __init__(self): pass
""", {"from_base": 1, "typo": 2})
    assert len(warnings) == 1
    assert "argument(s): typo." in warnings[0]


def test_script_plugin(load):
    _, warnings = load('x = args.get("speed")\ny = args.level\n',
                       {"speed": 1, "level": 2, "sped": 3})
    assert len(warnings) == 1
    assert "argument(s): sped." in warnings[0]


def test_declaring_plugin_is_left_to_config_validation(load):
    _, warnings = load("""
from penguin import Plugin, PluginArgs
class MyPlug(Plugin):
    class Args(PluginArgs):
        count: int = 3
    def __init__(self): pass
""", {"count": 4})
    assert warnings == []
