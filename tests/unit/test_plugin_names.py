"""
A plugin has one canonical name, its file's name. Every spelling that finds the
file stands for it: in the config, in ``plugins.<name>`` and in ``load_plugin``.
"""

import logging

import pytest

import penguin
from penguin import penguin_config as pc
from penguin.plugin_manager import AmbiguousPluginName, IGLOOPluginManager

LIMITED = """
from penguin import Plugin
class {cls}(Plugin):
    def __init__(self):
        self.limit = self.get_arg("limit") or 5
"""
USER = """
from penguin import Plugin, plugins
class Fetcher(Plugin):
    def __init__(self):
        self.used = {expr}
"""


class Project:
    def __init__(self, tmp_path, monkeypatch, caplog):
        self.builtin, self.own, self.out = (tmp_path / d for d in ("pyplugins", "proj", "out"))
        for d in (self.builtin / "net", self.own / "plugins", self.out):
            d.mkdir(parents=True)
        self.plugin("net/netwatch.py", "NetWatch")
        self.plugin("net/net_guard.py", "NetGuard")
        self.caplog = caplog
        self.mgr = IGLOOPluginManager()
        monkeypatch.setattr(penguin, "plugins", self.mgr)

    def plugin(self, path, *classes, own=False):
        (self.own if own else self.builtin).joinpath(path).write_text(
            "".join(LIMITED.format(cls=c) for c in classes))

    def load(self, conf, uses="plugins.NetWatch"):
        """Load the config's plugins; ``fetcher`` evaluates ``uses``."""
        (self.builtin / "fetcher.py").write_text(USER.format(expr=uses))
        self.mgr.initialize(object(), {
            "plugins": conf, "proj_dir": str(self.own), "plugin_path": str(self.builtin),
            "outdir": str(self.out), "conf": {}})
        self.mgr.logger = logging.getLogger("test_plugin_names")
        with self.caplog.at_level(logging.WARNING, logger=self.mgr.logger.name):
            self.mgr.load_plugins(conf)
        return self.mgr

    @property
    def warnings(self):
        return [r.getMessage() for r in self.caplog.records if r.name == "test_plugin_names"]


@pytest.fixture
def project(tmp_path, monkeypatch, caplog):
    monkeypatch.delattr(IGLOOPluginManager, "instance", raising=False)
    yield Project(tmp_path, monkeypatch, caplog)
    monkeypatch.delattr(IGLOOPluginManager, "instance", raising=False)


SPELLINGS = [(a, b) for names in (("netwatch", "NetWatch", "NETWATCH", "net/netwatch"),
                                  ("net_guard", "NetGuard", "Net_Guard"))
             for a in names for b in names]


@pytest.mark.parametrize("key,name", SPELLINGS)
@pytest.mark.parametrize("user_first", [True, False])
def test_settings_apply_in_any_spelling_and_order(project, key, name, user_first):
    entries = [("fetcher", {}), (key, {"limit": 99})]
    mgr = project.load(dict(entries if user_first else entries[::-1]), f"plugins[{name!r}]")
    assert mgr.fetcher.used.limit == 99
    assert project.warnings == []


@pytest.mark.parametrize("key,name", SPELLINGS)
def test_each_plugin_is_loaded_once(project, key, name):
    mgr = project.load({key: {}})
    first = mgr[key]
    mgr.load_plugin(name)
    assert mgr[name] is first and mgr.get_plugin_by_name(name) is first and name in mgr


@pytest.mark.parametrize("key,name", SPELLINGS)
def test_disabled_in_any_spelling(project, key, name):
    mgr = project.load({key: {"enabled": False}, "fetcher": {}}, f"plugins[{name!r}]")
    assert mgr.fetcher.used is None and name not in mgr
    assert getattr(mgr, name, None) is None
    mgr.load_plugin(name)
    assert name not in mgr
    [warning] = [w for w in project.warnings if w.startswith("fetcher.py")]
    assert "asks for plugin" in warning and "which the config disables" in warning


def test_disabled_plugin_nobody_uses(project):
    project.load({"NetWatch": {"enabled": False}, "no_such_file": {"enabled": False}})
    assert project.warnings == []
    assert project.mgr.no_such_file is None


def test_two_sections_for_one_plugin(project):
    with pytest.raises(ValueError, match="'netwatch' is configured twice, as 'NetWatch' and as 'netwatch'"):
        project.load({"NetWatch": {"limit": 1}, "netwatch": {"limit": 2}})
    # The same settings twice are no conflict
    assert project.load({"NetWatch": {"limit": 1}, "netwatch": {"limit": 1}}).netwatch.limit == 1


def test_name_that_fits_two_files(project):
    project.plugin("net_watch.py", "Other", own=True)
    for use in ("plugins.NetWatch", "plugins['NetWatch']"):
        with pytest.raises(AmbiguousPluginName, match="'NetWatch' fits more than one file: .*net_watch.py, "):
            project.load({"fetcher": {}}, use)
    # A file's own name is never ambiguous
    mgr = project.load({"net_watch": {"limit": 1}, "netwatch": {"limit": 2}})
    assert (mgr.Other.limit, mgr["netwatch"].limit) == (1, 2)


def test_project_plugin(project):
    project.plugin("plugins/MyTool.py", "MyTool", own=True)
    assert project.load({"my_tool": {"limit": 3}, "fetcher": {}}, "plugins.MyTool").fetcher.used.limit == 3
    assert (project.out / "MyTool.py").exists()


def test_project_plugin_named_like_a_builtin(project):
    project.plugin("plugins/netwatch.py", "Mine", own=True)
    assert "NetWatch" in project.load({"netwatch": {}})
    [warning] = project.warnings
    assert "Using the built-in plugin 'netwatch', not " in warning and "plugins/netwatch.py" in warning


def test_path_names_one_of_two_files(project):
    (project.builtin / "sub").mkdir()
    project.plugin("sub/net_guard.py", "SubGuard")
    assert project.load({"sub/net_guard": {"limit": 8}}).SubGuard.limit == 8


def test_file_with_several_plugins(project):
    project.plugin("env.py", "EnvTracker", "TargetCmp")
    mgr = project.load({"env": {"limit": 4}})
    first = mgr.EnvTracker
    assert (first.limit, mgr.TargetCmp.limit) == (4, 4)
    mgr.load_plugin("Env")
    assert mgr.EnvTracker is first
    with pytest.raises(AmbiguousPluginName, match="several plugins: EnvTracker, TargetCmp"):
        mgr.env
    # One of them has the name of the file
    project.plugin("net_guard.py", "Extra")
    (project.builtin / "net_guard.py").unlink()
    project.plugin("net/net_guard.py", "Extra", "NetGuard")
    mgr = project.load({"net_guard": {}})
    assert mgr.net_guard is mgr.NetGuard and type(mgr.net_guard).__name__ == "NetGuard"


def test_class_with_another_name_than_its_file(project):
    project.plugin("kmods.py", "KmodTracker")
    mgr = project.load({"kmods": {"limit": 6}, "KmodTracker": {"limit": 7}})
    assert mgr.KmodTracker is mgr.kmods is mgr.Kmods and mgr.kmods.limit == 6
    [warning] = project.warnings
    assert "'KmodTracker' in the config has no effect" in warning and "configured as 'kmods'" in warning


def layer(project, plugins):
    raw = {"plugins": plugins}
    return pc._canonical_plugin_names(raw, str(project.own), str(project.builtin))["plugins"]


def test_config_layers_use_canonical_names(project):
    assert layer(project, {"NetWatch": {"limit": 1}, "nowhere": {}, "net/net_guard": None}) == {
        "netwatch": {"limit": 1}, "nowhere": {}, "net_guard": None}
    with pytest.raises(ValueError, match="configured twice"):
        layer(project, {"NetWatch": {}, "netwatch": {"limit": 1}})


@pytest.fixture
def load_config(project):
    def load(plugins, patch):
        (project.own / "config.yaml").write_text(pc.yaml.dump({
            "core": {"arch": "armel", "version": 2, "plugin_path": str(project.builtin)},
            "patches": ["p.yaml"], "static_files": {}, "env": {}, "plugins": plugins}))
        (project.own / "p.yaml").write_text(pc.yaml.dump({"plugins": patch}))
        return pc.load_config(str(project.own), str(project.own / "config.yaml"), validate=False,
                              resolved_kernel="/kernels/6.13/zImage.armel")["plugins"]
    return load


def test_patch_and_config_with_different_spellings(load_config):
    plugins = load_config({"netwatch": {"limit": 1, "other": 2}}, {"NetWatch": {"limit": 3}})
    assert list(plugins) == ["netwatch"]
    assert (plugins["netwatch"]["limit"], plugins["netwatch"]["other"]) == (3, 2)


def test_dropin_plugin_keeps_its_configured_settings(project, load_config):
    (project.own / "plugins.d").mkdir()
    project.plugin("plugins.d/MyTool.py", "MyTool", own=True)
    assert load_config({"my_tool": {"limit": 3}}, {})["MyTool"]["limit"] == 3
    (project.own / "plugins.d" / "MyTool.yaml").write_text("limit: 4\n")
    assert load_config({"my_tool": {"limit": 3}}, {})["MyTool"] == {"limit": 4}
