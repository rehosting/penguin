"""PluginManager.provide: one plugin answering to another plugin's name."""
import pytest


class _P:
    def __init__(self, name):
        self.name = name


class _Subscriber:
    def __init__(self):
        self.got = []

    def on_bind(self, *args):
        self.got.append(args)


def _manager():
    from penguin.plugin_manager import IGLOOPluginManager
    if hasattr(IGLOOPluginManager, "instance"):
        del IGLOOPluginManager.instance
    m = IGLOOPluginManager()
    m.initialize(None, {"plugins": {}})
    return m


def test_provided_name_reaches_the_plugin_and_its_events():
    m = _manager()
    bridge = _P("IglooBridge")
    m.provide("VPN", bridge)
    assert m.get_plugin_by_name("VPN") is bridge
    assert m.get_plugin_by_name("vpn") is bridge
    assert m.VPN is bridge

    m.register(bridge, "on_bind")
    sub = _Subscriber()
    m.subscribe(m.VPN, "on_bind", sub.on_bind)
    m.publish(bridge, "on_bind", "tcp", "0.0.0.0", 80, 1080, "10.0.0.2", "httpd")
    assert sub.got == [("tcp", "0.0.0.0", 80, 1080, "10.0.0.2", "httpd")]


def test_provide_refuses_a_name_another_plugin_has():
    m = _manager()
    a, b = _P("A"), _P("B")
    m.provide("VPN", a)
    m.provide("VPN", a)             # idempotent
    with pytest.raises(ValueError):
        m.provide("VPN", b)
