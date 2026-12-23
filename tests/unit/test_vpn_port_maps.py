"""Host ports of the VPN plugin: fixed maps keep theirs, a port that can't be
opened is not reported as reachable, and binds announced at the same time all
get their bridges. No guest and no host VPN: on_bind and bridge() run for real,
only the hand-over to the host VPN is left out."""
import importlib.util
import io
import logging
import socket
import sys
import threading
import types
from pathlib import Path

import pytest

VPN = Path(__file__).resolve().parents[2] / "pyplugins" / "actuation" / "vpn.py"


def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("0.0.0.0", 0))
        return s.getsockname()[1]


@pytest.fixture
def vpn(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "jc", types.ModuleType("jc"))  # not a test dependency
    spec = importlib.util.spec_from_file_location("vpn_plugin_port_maps", str(VPN))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    v = mod.VPN.__new__(mod.VPN)
    v.__dict__.update(
        outdir=str(tmp_path), exposed_ip="192.168.100.2", container_name=None, has_perms=True,
        seen_ips=set(), wild_ips=set(), mapped_ports=set(), active_listeners=set(),
        bridges_made={}, fixed_maps={}, _restore_data=None, port_map_lock=threading.Lock(),
        lock=threading.Lock(), logger=logging.getLogger("vpn-port-maps"), published=[], mod=mod)
    monkeypatch.setattr(v, "_do_bridge", lambda *a: None, raising=False)
    monkeypatch.setattr(mod, "plugins", types.SimpleNamespace(
        publish=lambda _self, _event, *args: v.published.append(args)))
    return v


def reached(vpn):
    """{(protocol, guest ip, guest port): host port} as other plugins were told."""
    return {(e[0], e[1], e[2]): e[3] for e in vpn.published}


# --- fixed maps ---

def test_a_mapped_address_of_a_wildcard_service_gets_its_port(vpn):
    # The documented example, TCP:80:192.168.0.1:80, with a server on 0.0.0.0:80.
    port = free_port()
    vpn._load_fixed_maps(f"TCP:{port}:192.168.0.1:{port}")
    vpn.on_bind("tcp", 4, "0.0.0.0", port, "httpd")
    assert reached(vpn)["tcp", "192.168.0.1", port] == port
    assert reached(vpn)["tcp", "0.0.0.0", port] != port


def test_a_mapped_port_is_not_given_to_another_service(vpn):
    host, guest = free_port(), free_port()
    vpn._load_fixed_maps(f"tcp:{host}:0.0.0.0:{guest}")
    vpn.on_bind("tcp", 4, "0.0.0.0", host, "admin")
    vpn.on_bind("tcp", 4, "0.0.0.0", guest, "httpd")
    assert reached(vpn)["tcp", "0.0.0.0", guest] == host
    assert reached(vpn)["tcp", "0.0.0.0", host] != host


def test_a_mapped_port_is_free_for_the_other_protocol(vpn):
    port = free_port(socket.SOCK_DGRAM)
    vpn._load_fixed_maps(f"tcp:{port}:192.168.0.1:80")
    vpn.on_bind("udp", 4, "0.0.0.0", port, "dnsd")
    assert reached(vpn)["udp", "0.0.0.0", port] == port


def test_no_search_ends_on_a_mapped_port(vpn, monkeypatch):
    vpn.fixed_maps = {("tcp", "10.0.0.1", 80): 1080, ("tcp", "10.0.0.2", 80): 40000}
    monkeypatch.setattr(vpn, "_is_port_available", lambda port, _proto: port != 80, raising=False)
    assert vpn._find_free_port(80) == 2080
    offers = iter([40000, 40001])  # the OS's own choice, for a port number out of range
    monkeypatch.setattr(vpn, "_get_random_port", lambda _proto: next(offers), raising=False)
    assert vpn._find_free_port(70000) == 40001


def test_an_address_bound_again_keeps_its_mapped_port(vpn):
    # Bridged with the wildcard first; the same port can't be claimed twice.
    port = free_port()
    vpn._load_fixed_maps(f"tcp:{port}:192.168.0.1:80")
    vpn.on_bind("tcp", 4, "0.0.0.0", 80, "httpd")
    vpn.on_bind("tcp", 4, "192.168.0.1", 80, "httpd")
    assert [e[3] for e in vpn.published if e[1] == "192.168.0.1"] == [port, port]


def test_a_mapped_port_in_use_stops_only_its_own_service(vpn, caplog):
    with socket.socket() as other:
        other.bind(("0.0.0.0", 0))
        other.listen()
        port = other.getsockname()[1]
        vpn._load_fixed_maps(f"tcp:{port}:10.0.0.1:80")
        vpn.seen_ips.update({"10.0.0.2", "10.0.0.3"})
        vpn.on_bind("tcp", 4, "0.0.0.0", 80, "httpd")
    assert {ip for _, ip, _ in reached(vpn)} == {"0.0.0.0", "10.0.0.2", "10.0.0.3"}
    assert "httpd (tcp 10.0.0.1:80) is NOT reachable" in caplog.text
    assert str(port) in caplog.text


# --- a host port that can't be opened ---

@pytest.mark.parametrize("proto, kind", [("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM)])
def test_a_port_used_on_any_local_address_is_not_free(vpn, proto, kind):
    with socket.socket(socket.AF_INET, kind) as other:
        other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        other.bind(("127.0.0.2", 0))
        if proto == "tcp":
            other.listen()
        assert not vpn._is_port_available(other.getsockname()[1], proto)


def test_a_failed_bind_of_the_host_vpn_is_reported(vpn, tmp_path, caplog):
    ports = {}
    for proto, name in (("tcp", "httpd"), ("udp", "dnsd")):
        ports[name] = vpn.bridge(proto, "0.0.0.0", free_port(), name, 4)
    line = (f"\x1b[2m2026-01-01T00:00:00Z\x1b[0m \x1b[31mERROR\x1b[0m \x1b[2mvsock_vpn::host\x1b[0m: unable to "
            f"bind external address 0.0.0.0:{ports['httpd']}/tcp: Address already in use (os error 98)\n")
    vpn._follow_host_vpn(io.BytesIO(b"starting \xff\n" + line.encode()))

    assert "httpd" in caplog.text and "NOT reachable" in caplog.text and "Address already in use" in caplog.text
    endpoints = (tmp_path / "endpoints.txt").read_text()
    assert "dnsd" in endpoints and "httpd" not in endpoints
    log = (tmp_path / "vpn_host.log").read_text()
    assert log.startswith("starting \ufffd\n") and "ERROR vsock_vpn::host: unable to bind" in log


# --- binds announced at the same time ---

def test_an_address_announced_while_a_wildcard_is_bridged(vpn, monkeypatch):
    # The announcement arrives in the middle of the walk over the known addresses.
    vpn.seen_ips.update({"10.0.0.1", "10.0.0.2"})
    bridge, late = vpn.bridge, iter([("tcp", 4, "10.0.0.3", 9999, "other")])

    def bridge_and_announce(*args):
        port = bridge(*args)
        if args[1] != "0.0.0.0":
            for bind in late:
                vpn.on_bind(*bind)
        return port

    monkeypatch.setattr(vpn, "bridge", bridge_and_announce, raising=False)
    vpn.on_bind("tcp", 4, "0.0.0.0", 8000, "httpd")
    assert {ip for _, ip, port in reached(vpn) if port == 8000} == {
        "0.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3"}


def test_wildcards_and_addresses_announced_by_many_threads(vpn):
    binds = [("tcp", 4, "0.0.0.0", 20000 + i, f"wild{i}") for i in range(8)]
    binds += [("tcp", 4, f"10.0.0.{i}", 30000 + i, f"own{i}") for i in range(8)]
    start = threading.Barrier(len(binds))

    def announce(bind):
        start.wait()
        vpn.on_bind(*bind)

    threads = [threading.Thread(target=announce, args=(b,)) for b in binds]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    told = [(e[1], e[2]) for e in vpn.published]
    wanted = [(b[2], b[3]) for b in binds]
    wanted += [(f"10.0.0.{i}", 20000 + j) for i in range(8) for j in range(8)]
    assert sorted(told) == sorted(wanted)  # every pair, once
    assert len({e[3] for e in vpn.published}) == len(wanted)
