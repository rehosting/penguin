"""Host port choice shared by vpn and igloo_bridge, and when the bridge
forwards binds in place of vpn."""
import socket

import pytest

from penguin import host_ports
from penguin.penguin_config import bridge_forwards_binds, bridge_stands_in_for_vpn


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_free_unprivileged_port_maps_to_itself():
    p = _free_port()
    assert host_ports.choose_host_port(p, has_perms=False) == (p, "")


def test_privileged_port_without_perms_moves_by_strides():
    port, reason = host_ports.choose_host_port(80, has_perms=False, taken={1080})
    assert port >= 1024 and port != 1080
    assert "privileged" in reason


def test_taken_port_moves():
    p = _free_port()
    port, reason = host_ports.choose_host_port(p, has_perms=False, taken={p})
    assert port != p and reason == f"{p} is already in use"


def test_fixed_port_must_be_free():
    p = _free_port()
    assert host_ports.choose_host_port(80, False, fixed=p) == (p, "via fixed mapping")
    with pytest.raises(RuntimeError):
        host_ports.choose_host_port(80, False, taken={p}, fixed=p)


def test_reach_message_matches_vpn_format():
    msg = host_ports.reach_message("httpd", "tcp", "0.0.0.0", 80, 1080,
                                   "10.0.0.2", None, "why")
    assert msg.split() == ["httpd", "binds", "tcp", "0.0.0.0:80", "reach",
                           "it", "at", "10.0.0.2:1080", "why"]


@pytest.mark.parametrize("cfg,forwards,stands_in", [
    ({}, False, False),                                           # no bridge
    ({"igloo_bridge": {}}, True, True),                           # vpn absent
    ({"igloo_bridge": {}, "vpn": {"enabled": False}}, True, True),
    ({"igloo_bridge": {}, "vpn": {}}, False, False),              # vpn runs
    ({"igloo_bridge": {"auto": False}}, False, False),            # opted out
    ({"igloo_bridge": {"auto": True}, "vpn": {}}, True, False),   # both
    ({"igloo_bridge": {"enabled": False}}, False, False),
])
def test_when_the_bridge_forwards_binds(cfg, forwards, stands_in):
    assert bridge_forwards_binds(cfg) is forwards
    assert bridge_stands_in_for_vpn(cfg) is stands_in
