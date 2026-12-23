"""The interface table (penguin.guest_nics): who provides which name."""
import copy

import pytest

from penguin.guest_nics import InterfaceConfigError, plan_interfaces, plan_nics, plan_renames, rename_steps

QEMU, IGLOO = {"provider": "qemu"}, {"provider": "igloo"}
M = [f"02:00:00:00:00:0{i}" for i in range(5)]
CORE, EXT = ("user.0", M[0]), ("ext", M[1])


def table(nics, interfaces=None, netdevs=()):
    return plan_interfaces({"interfaces": interfaces, "netdevs": list(netdevs)}, nics)


def final_names(nics, interfaces=None, netdevs=(), kernel=()):
    """Names after boot: {name: MAC or "igloo"}. The guest kernel names the NICs
    eth0 and up; ``kernel`` lists its own (name, MAC, may be renamed)."""
    rows = table(nics, interfaces, netdevs)
    present = [(f"eth{i}", mac, True) for i, (_, mac) in enumerate(nics)] + list(kernel)
    names = {name: mac for name, mac, _ in present}
    for cur, new in rename_steps(plan_renames(rows, present), names):
        assert new not in names
        names[new] = names.pop(cur)
    for row in rows:
        if row.provider == "igloo":
            names.setdefault(row.name, "igloo")
    return names


def test_by_default_nics_keep_their_names_and_penguin_adds_the_rest():
    assert final_names([CORE], netdevs=["eth0", "eth1"]) == {"eth0": M[0], "eth1": "igloo"}
    assert final_names([CORE, EXT], netdevs=["eth0", "eth0"]) == {"eth0": M[0], "eth1": M[1]}
    assert final_names([], netdevs=["eth0"]) == {"eth0": "igloo"}


def test_a_name_given_to_penguin_moves_the_nic_to_a_free_one():
    assert final_names([CORE], {"eth0": IGLOO}) == {"eth0": "igloo", "eth1": M[0]}
    # Not to a name Penguin has another interface for.
    assert final_names([CORE], {"eth0": IGLOO}, ["eth0", "eth1"]) == {
        "eth0": "igloo", "eth1": "igloo", "eth2": M[0]}


def test_nics_get_the_configured_names_in_order():
    assert final_names([CORE], {"eth0": IGLOO, "wan0": QEMU}) == {"eth0": "igloo", "wan0": M[0]}
    assert final_names([CORE, EXT], {"lan0": QEMU, "wan0": QEMU}) == {"lan0": M[0], "wan0": M[1]}
    assert final_names([CORE, EXT], {"eth1": QEMU, "eth0": QEMU}) == {"eth1": M[0], "eth0": M[1]}


def test_a_displaced_nic_takes_the_name_the_other_one_left():
    assert final_names([CORE, EXT], {"eth1": QEMU}, ["eth0", "eth1"]) == {"eth1": M[0], "eth0": M[1]}


def test_devices_that_cannot_move_keep_their_names():
    dummy = [("dummy0", None, False)]
    assert plan_renames(table([CORE], {"dummy0": QEMU}), [("eth0", M[0], True), *dummy]) == {}


def test_steps_for_a_cycle_use_one_temporary_name():
    steps = rename_steps({"a": "b", "b": "c", "c": "a"}, ["a", "b", "c", "igltmp0"])
    assert len(steps) == 4 and steps[0][1] == "igltmp1"
    assert rename_steps({"a": "b", "b": "c"}, ["a", "b"]) == [("b", "c"), ("a", "b")]


def test_compose_names_its_nics():
    lan = ("compose.0.eth0", M[2])
    # compose's NIC is second, after core.network's.
    assert final_names([CORE, lan], netdevs=["eth0", "eth1"]) == {"eth0": M[2], "eth1": M[0]}
    assert final_names([CORE, lan], {"wan0": QEMU, "eth0": QEMU}) == {"wan0": M[0], "eth0": M[2]}
    # The firmware creates br0 itself; a NIC without a device id has no name.
    for nic in ("compose.0.br0", "compose.0.eth0.5", "compose.0"):
        assert final_names([(nic, M[2])]) == {"eth0": M[2]}


@pytest.mark.parametrize("nics, interfaces, message", [
    ([], {"wan0": QEMU}, "no QEMU NIC"),
    ([CORE], {"wan0": QEMU, "lan0": QEMU}, "1 QEMU NIC for them"),
    ([("compose.0.eth0", M[0])], {"eth0": IGLOO}, "compose connects eth0"),
    ([("compose.0.eth0", M[0]), ("compose.1.eth0", M[1])], None, "more than one network"),
    ([("a", M[0]), ("b", M[0])], {"wan0": QEMU}, "more than one QEMU NIC has its MAC"),
])
def test_contradictions_are_errors(nics, interfaces, message):
    with pytest.raises(InterfaceConfigError, match=message):
        table(nics, interfaces)


def test_every_source_is_in_the_table():
    extra = ("-netdev user,id=a -device virtio-net-pci,netdev=a,mac=02:00:00:00:00:0A -nic user "
             "-netdev socket,id=compose.0,mcast=230.0.0.1:4000 "
             "-device virtio-net-pci,netdev=compose.0,id=compose.0.lan0,mac=02:00:00:00:00:0b")
    conf = {"core": {"network": True, "extra_qemu_args": extra}, "network": {"external": {}},
            "netdevs": ["wlan0"], "interfaces": {"wan0": QEMU, "eth5": IGLOO}}
    plan = plan_nics(conf, "x86_64", "p")
    assert [(i.provider, i.name, i.nic, i.mac) for i in plan.interfaces] == [
        ("qemu", "wan0", "user.0", plan.macs["user.0"]),
        ("qemu", None, "a", "02:00:00:00:00:0a"),
        ("qemu", None, "core.extra_qemu_args NIC 1", "52:54:00:12:34:56"),
        ("qemu", "lan0", "compose.0.lan0", "02:00:00:00:00:0b"),
        ("qemu", None, "ext", plan.macs["ext"]),
        ("igloo", "eth5", None, None), ("igloo", "wlan0", None, None)]
    default = plan_nics({"core": {}}, "aarch64", "p").interfaces
    assert [(i.provider, i.name, i.nic) for i in default] == [("qemu", None, "user.0")]


def _dev(name, props=""):
    return f"-netdev user,id={name} -device virtio-net-pci,netdev={name}{props}"


@pytest.mark.parametrize("arch, extra, last_bytes", [
    # Compared with "info network" of the QEMU we ship, on mipsel, armel and x86_64.
    ("arm", f"{_dev('a')} {_dev('b')}", {"a": 0x56, "b": 0x57}),
    ("arm", f"{_dev('a')} -nic user,id=b {_dev('c')} -nic user,id=d", {"a": 0x58, "b": 0x56, "c": 0x59, "d": 0x57}),
    ("arm", "-net nic,netdev=a -netdev user,id=a -nic user,id=b", {"a": 0x57, "b": 0x56}),
    # QEMU avoids the MACs it has already seen, not later ones.
    ("arm", f"{_dev('a')} {_dev('b', ',mac=52:54:00:12:34:56')}", {"a": 0x56, "b": 0x56}),
    ("arm", f"{_dev('a', ',mac=52:54:00:12:34:56')} {_dev('b')}", {"a": 0x56, "b": 0x57}),
    ("arm", f"{_dev('a')} -nic user,id=b,mac=52:54:00:12:34:56", {"a": 0x57, "b": 0x56}),
    # No network option: QEMU's default NIC has the first MAC.
    ("x86_64", "-device virtio-net-pci,id=a", {"a": 0x57}),
])
def test_macs_are_the_ones_qemu_picks(arch, extra, last_bytes):
    plan = plan_nics({"core": {"extra_qemu_args": extra}}, arch, "p")
    assert {i.nic: i.mac for i in plan.interfaces} == {n: f"52:54:00:12:34:{b:02x}" for n, b in last_bytes.items()}


def test_composes_interface_names_are_in_the_fingerprint():
    def fingerprint(name, port=4000):
        extra = (f"-netdev socket,id=compose.0,mcast=230.0.0.1:{port} "
                 f"-device virtio-net-pci,netdev=compose.0,id=compose.0.{name},mac={M[0]}")
        return plan_nics({"core": {"extra_qemu_args": extra}}, "mips", "p").fingerprint
    assert fingerprint("eth0") == fingerprint("eth0", 4001) != fingerprint("lan0")


def test_only_configured_names_change_the_fingerprint():
    conf = {"core": {}, "netdevs": ["eth0"]}
    assert plan_nics(conf, "arm", "p").fingerprint is None
    prints = []
    for interfaces in ({"eth0": IGLOO}, {"eth0": QEMU}, {"wan0": QEMU}):
        prints.append(plan_nics({**copy.deepcopy(conf), "interfaces": interfaces}, "arm", "p").fingerprint)
    assert None not in prints and len({str(f) for f in prints}) == 3


@pytest.mark.parametrize("interfaces, core, ok", [
    ({"eth0": IGLOO}, {}, True),
    ({"wan0": QEMU}, {"network": True}, True),
    ({"wan0": QEMU}, {}, False),                       # x86_64 has no NIC by default
    ({"dummy0": IGLOO}, {}, False),
    ({"a-name-that-is-too-long": IGLOO}, {}, False),
    ({"eth0": {"provider": "other"}}, {}, False),
    ({"eth0": {}}, {}, False),
])
def test_validation(interfaces, core, ok):
    from penguin.penguin_config import _validate_config
    conf = {"core": {"arch": "x86_64", "version": 2, "fs": "f", "kernel": "k", **core}, "env": {}, "pseudofiles": {},
            "nvram": {}, "lib_inject": {}, "static_files": {}, "plugins": {}, "interfaces": interfaces}
    if ok:
        _validate_config(conf)
        assert conf["interfaces"] == interfaces
    else:
        with pytest.raises(SystemExit):
            _validate_config(conf)
