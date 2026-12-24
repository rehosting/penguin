"""Host-side harness coverage for the Netdevs API plugin (pyplugins/apis/net.py).

The feature under test: ``Netdevs.ensure_netdev_from_path()`` auto-creates an
igloonet stub netdev for interface names it sees in a scraped/configured
``/proc/sys/net/ipv[46]/{conf,neigh}/<dev>/`` or ``/sys/class/net/<dev>/``
pseudofile path. That is correct for physical interfaces the firmware expects to
already exist, but harmful for devices userspace/firmware builds at runtime --
bridges (``brctl addbr``), bonds, and VLANs (``vconfig add``): a pre-created stub
claims the name first (firmware creation then fails EEXIST) and, having no
bridge/bond semantics, makes every subsequent management ioctl return EOPNOTSUPP.
So those families must NOT be auto-registered from a path; the escape hatch is
listing the name explicitly in the ``netdevs`` config (which calls
``register_netdev`` directly, bypassing this path entirely).

This plugin sits *behind the FFI-enum boundary* (``from hyper.portal import
PortalCmd`` builds ``hyper.consts`` at import), so it is loaded with ``real_isf=``
-- the real published driver ISF read through ``dwarffi`` -- via the
``igloo_ko_isf`` session fixture. All logic exercised here is pure host-side: no
PANDA, no guest, no per-arch boot. ``ensure_netdev_from_path`` queues names into
``_pending_netdevs`` (the kernel REGISTER_NETDEV round-trip is a guest edge and
stays a tests/integration fixture), so we assert on that queue directly.
"""
from pathlib import Path

import pytest

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
NET = str(REPO_ROOT / "pyplugins" / "apis" / "net.py")


def _load(isf, netdevs=None):
    return load_pyplugin(
        NET, real_isf=isf, args={"conf": {"netdevs": netdevs or []}})


# Every path family ensure_netdev_from_path() extracts an interface from. The
# decision must not depend on which pseudofile tree referenced the device.
def _paths(iface):
    return [
        f"/proc/sys/net/ipv4/conf/{iface}/rp_filter",
        f"/proc/sys/net/ipv6/conf/{iface}/forwarding",
        f"/proc/sys/net/ipv4/neigh/{iface}/retrans_time",
        f"/proc/sys/net/ipv6/neigh/{iface}/base_reachable_time",
        f"/sys/class/net/{iface}/statistics/rx_bytes",
        f"/sys/devices/virtual/net/{iface}/flags",
    ]


def _auto_registers(isf, iface):
    """Feed every pseudofile-path family for ``iface`` (each into its own clean
    plugin, so dedup can't mask a per-family miss) and report whether the plugin
    auto-registered it. Asserts the decision is consistent across all path
    families -- it keys off the name, not which tree referenced it."""
    outcomes = set()
    for path in _paths(iface):
        p = _load(isf).plugin
        p.ensure_netdev_from_path(path)
        outcomes.add(iface in p._pending_netdevs)
    assert len(outcomes) == 1, f"{iface}: inconsistent across path families"
    return outcomes.pop()


# --- the plugin imports/constructs at all (enum boundary crossed) ----------- #
def test_plugin_loads_behind_enum_boundary(igloo_ko_isf):
    lp = _load(igloo_ko_isf)
    assert type(lp.plugin).__name__ == "Netdevs"
    assert lp.plugin._pending_netdevs == []


# --- firmware-built BRIDGE -> no stub netdev auto-created ------------------- #
@pytest.mark.parametrize("iface", ["br0", "br1", "br-lan", "bridge0"])
def test_bridge_not_auto_created(igloo_ko_isf, iface):
    p = _load(igloo_ko_isf).plugin
    assert p._is_runtime_created_iface(iface) is True
    p.ensure_netdev_from_path(f"/proc/sys/net/ipv4/conf/{iface}/proxy_arp")
    assert iface not in p._pending_netdevs
    assert iface not in p._netdev_classes


# --- firmware-built BOND -> no stub netdev auto-created --------------------- #
@pytest.mark.parametrize("iface", ["bond0", "bond1"])
def test_bond_not_auto_created(igloo_ko_isf, iface):
    p = _load(igloo_ko_isf).plugin
    assert p._is_runtime_created_iface(iface) is True
    p.ensure_netdev_from_path(f"/sys/class/net/{iface}/statistics/rx_bytes")
    assert iface not in p._pending_netdevs


# --- firmware-built VLAN -> no stub netdev auto-created --------------------- #
# Both the vlanNNN form and the dotted sub-interface form (eth0.100 / eth0.1).
@pytest.mark.parametrize("iface", ["vlan100", "eth0.100", "eth0.1", "eth1.4094"])
def test_vlan_not_auto_created(igloo_ko_isf, iface):
    p = _load(igloo_ko_isf).plugin
    assert p._is_runtime_created_iface(iface) is True
    p.ensure_netdev_from_path(f"/proc/sys/net/ipv4/conf/{iface}/forwarding")
    assert iface not in p._pending_netdevs


# --- REGRESSION: real physical interfaces ARE still auto-created ------------ #
# The suppression must not over-reach: ordinary NIC names still get a stub, and
# the decision is the same no matter which pseudofile tree referenced them.
@pytest.mark.parametrize(
    "iface", ["eth0", "eth1", "wlan0", "ra0", "nd0", "end4", "sample0", "lan1"])
def test_real_interface_auto_created(igloo_ko_isf, iface):
    p = _load(igloo_ko_isf).plugin
    assert p._is_runtime_created_iface(iface) is False
    assert _auto_registers(igloo_ko_isf, iface) is True


# --- escape hatch: an explicit netdevs-config name is created regardless ----- #
# Names in the `netdevs` config go through register_netdev directly (never
# ensure_netdev_from_path), so even a bridge/VLAN name is honoured when the user
# asks for it by hand -- the documented override for a target that genuinely
# needs a pre-created stub.
@pytest.mark.parametrize("iface", ["br0", "eth0.0", "bond0", "eth0"])
def test_explicit_config_netdev_bypasses_suppression(igloo_ko_isf, iface):
    p = _load(igloo_ko_isf, netdevs=[iface]).plugin
    assert iface in p._pending_netdevs


# --- edge cases in the decision path ---------------------------------------- #
def test_special_conf_names_never_registered(igloo_ko_isf):
    # "all"/"default"/"lo" are conf pseudo-entries, not interfaces.
    p = _load(igloo_ko_isf).plugin
    for name in ("all", "default", "lo"):
        p.ensure_netdev_from_path(f"/proc/sys/net/ipv4/conf/{name}/forwarding")
    assert p._pending_netdevs == []


def test_invalid_iface_name_not_registered(igloo_ko_isf):
    # A name failing VALID_IFACE_PATTERN (e.g. the ".."/"." placeholders) must
    # not be registered, and must not be misread as a dotted VLAN either.
    p = _load(igloo_ko_isf).plugin
    for name in ("..", "."):
        p.ensure_netdev_from_path(f"/proc/sys/net/ipv4/conf/{name}/forwarding")
    assert p._pending_netdevs == []


def test_non_network_path_is_noop(igloo_ko_isf):
    p = _load(igloo_ko_isf).plugin
    p.ensure_netdev_from_path("/proc/sys/kernel/hostname")
    p.ensure_netdev_from_path("/dev/null")
    p.ensure_netdev_from_path("")
    assert p._pending_netdevs == []


def test_auto_register_is_idempotent(igloo_ko_isf):
    # A real iface seen twice (or already pending) is queued once.
    p = _load(igloo_ko_isf).plugin
    p.ensure_netdev_from_path("/proc/sys/net/ipv4/conf/eth0/rp_filter")
    p.ensure_netdev_from_path("/sys/class/net/eth0/statistics/rx_bytes")
    assert p._pending_netdevs.count("eth0") == 1


def test_nested_vlan_over_bond_suppressed(igloo_ko_isf):
    # A VLAN stacked on a bond (bond0.100) is dotted -> a runtime-created VLAN,
    # so it is suppressed just like any other VLAN sub-interface.
    p = _load(igloo_ko_isf).plugin
    assert p._is_runtime_created_iface("bond0.100") is True
    p.ensure_netdev_from_path("/proc/sys/net/ipv4/conf/bond0.100/forwarding")
    assert "bond0.100" not in p._pending_netdevs


def test_mixed_config_suppresses_only_runtime_families(igloo_ko_isf):
    # A target whose config lists a real NIC and a bridge, then touches more
    # devices at runtime: config names are honoured; runtime-scraped bridges/
    # VLANs are suppressed while real NICs are still created.
    p = _load(igloo_ko_isf, netdevs=["eth0", "br0"]).plugin
    assert set(p._pending_netdevs) == {"eth0", "br0"}         # both explicit
    p.ensure_netdev_from_path("/proc/sys/net/ipv4/conf/br1/proxy_arp")   # bridge
    p.ensure_netdev_from_path("/proc/sys/net/ipv4/conf/eth1/rp_filter")  # real
    p.ensure_netdev_from_path("/proc/sys/net/ipv4/conf/eth1.5/forwarding")  # VLAN
    assert "br1" not in p._pending_netdevs
    assert "eth1.5" not in p._pending_netdevs
    assert "eth1" in p._pending_netdevs


def test_names_that_look_like_but_are_not_runtime_families(igloo_ko_isf):
    # Documents the boundary of RUNTIME_CREATED_IFACE: a "br"/"bond"/"vlan"
    # prefix WITHOUT a following digit or dash is a plain NIC name, not a
    # bridge/bond/VLAN, so it is still auto-created. (Notably wlan0 must not be
    # read as a VLAN.)
    p = _load(igloo_ko_isf).plugin
    for iface in ("wlan0", "brine0", "bonjour0", "vlanish"):
        assert p._is_runtime_created_iface(iface) is False, iface
        assert _auto_registers(igloo_ko_isf, iface) is True


# --- a small guest: net_devices laid out with the driver's real types ------- #
class _Guest:
    """Kernel memory holding a net_device list, and the ``plugins.mem`` reads
    net.py makes of it. ``broken`` addresses fail to read."""
    INIT_NET = 0xC0800000

    def __init__(self, isf):
        from dwarffi.dffi import DFFI
        self.ffi = DFFI([isf])
        self.mem, self.devs, self.broken = {}, {}, set()
        self._next = 0xC0001000

    def alloc(self, data):
        addr, self._next = self._next, self._next + 0x4000
        self.mem[addr] = data
        return addr

    def struct(self, type_, **fields):
        buf = bytearray(self.ffi.sizeof(type_))
        obj = self.ffi.from_buffer(type_, buf)
        for k, v in fields.items():
            setattr(obj, k, v)
        return self.alloc(buf)

    def string(self, text):
        return self.alloc(bytearray(text.encode() + b"\0"))

    def add(self, name, kind=None, bus=None, driver=None, igloo=False, mac="52:54:00:12:34:56",
            nocarrier=False):
        dev = self.struct("net_device", name=name.encode(), ifindex=len(self.devs) + 1,
                          addr_len=6, state=0b111 if nocarrier else 0b011,
                          dev_addr=self.alloc(bytearray.fromhex(mac.replace(":", ""))))
        obj = self.ffi.from_buffer("net_device", self.mem[dev])
        # Everyone else's ops are static; igloonet's sit behind the net_device.
        obj.netdev_ops = dev + len(self.mem[dev]) + 32 if igloo else 0xC0900000
        obj.nd_net.net = self.INIT_NET
        if kind:
            obj.rtnl_link_ops = self.struct("rtnl_link_ops", kind=self.string(kind))
        if driver:
            obj.dev.parent = self.struct(
                "device",
                driver=self.struct("device_driver", name=self.string(driver)),
                bus=self.struct("bus_type", name=self.string(bus)) if bus else 0)
        self.devs[name] = dev
        self._link()
        return dev

    def _link(self):
        link = self.ffi.get_type("net_device").fields["dev_list"].offset
        head = self.INIT_NET + self.ffi.get_type("net").fields["dev_base_head"].offset
        nodes = [head] + [d + link for d in self.devs.values()]
        buf = bytearray(self.ffi.sizeof("list_head"))
        self.ffi.from_buffer("list_head", buf).next = nodes[1]
        self.mem[head] = buf
        for dev, nxt in zip(self.devs.values(), nodes[2:] + [head]):
            self.ffi.from_buffer("net_device", self.mem[dev]).dev_list.next = nxt

    # plugins.mem
    def read_bytes(self, addr, size, required=False):
        yield from ()
        data = self.mem.get(addr)
        return None if data is None or addr in self.broken else bytes(data[:size])

    def read_str(self, addr, required=False):
        yield from ()
        data = self.mem.get(addr)
        return None if data is None or addr in self.broken else data.split(b"\0")[0].decode()


class _Kffi:
    """plugins.kffi: the ISF, and the three kernel functions a rename uses."""

    def __init__(self, isf, guest):
        from penguin.testing.harness import RealKffi
        real = RealKffi([isf])
        self.ffi, self.get_enum_dict, self.get_type = real.ffi, real.get_enum_dict, real.get_type
        self.guest, self.locked, self.renames, self.refuse = guest, False, [], False

    def new(self, type_):
        return None

    def read_type(self, addr, type_):
        yield from ()

    def call(self, func, *args):
        yield from ()
        if func == "dev_change_name":
            assert self.locked
            if self.refuse:
                return -16
            addr, new = args[0], args[1].rstrip(b"\0").decode()
            cur = next(n for n, a in self.guest.devs.items() if a == addr)
            assert new not in self.guest.devs
            self.guest.devs = {new if n == cur else n: a for n, a in self.guest.devs.items()}
            self.ffi.from_buffer("net_device", self.guest.mem[addr]).name = new.encode() + bytes(16 - len(new))
            self.renames.append((cur, new))
        else:
            self.locked = {"rtnl_lock": True, "rtnl_unlock": False}[func]
        return 0


def _load_guest(isf, guest, conf=None, outdir=None, table=None):
    from unittest.mock import MagicMock
    p = load_pyplugin(NET, real_isf=isf, args={"conf": conf or {}, "interface_table": table},
                      outdir=outdir, doubles={"mem": guest, "kffi": _Kffi(isf, guest)}).plugin
    p.logger = MagicMock()
    return p


def _drive(p, guest, gen, registered=0):
    """Run a handler against ``guest``: REGISTER answers ``registered``, LOOKUP
    searches the guest. Returns the names it set UP or DOWN."""
    hop = type(p)._register_netdevs.__globals__["hop"]
    touched, answer = [], None
    try:
        while True:
            cmd = gen.send(answer)
            name = cmd.data.rstrip(b"\0").decode()
            if cmd.op == hop.HYPER_OP_REGISTER_NETDEV and registered == "add":
                answer = guest.add(name, igloo=True) if name not in guest.devs else 0
            elif cmd.op == hop.HYPER_OP_REGISTER_NETDEV:
                answer = registered
            elif cmd.op == hop.HYPER_OP_LOOKUP_NETDEV:
                answer = guest.devs.get(name, 0)
            else:
                assert cmd.op == hop.HYPER_OP_SET_NETDEV_STATE
                touched.append(name)
                answer = 1
    except StopIteration:
        return touched


# --- a configured name the guest already uses ------------------------------- #
def _register(isf, name, conf=None, guest=None, registered=0, exist_ok=False, backing=None):
    """Drive one registration in a guest where QEMU's NIC (or ``guest``) holds
    the name. Returns (plugin, warnings, names set UP)."""
    if guest is None:
        guest = _Guest(isf)
        guest.add("lo")
        guest.add(name, bus="virtio", driver="virtio_net")
    p = _load_guest(isf, guest, conf)
    p.register_netdev(name, backing, exist_ok=exist_ok)
    touched = _drive(p, guest, p._register_netdevs([name]), registered)
    return p, [c.args[0] for c in p.logger.warning.call_args_list], touched


def test_a_qemu_nic_with_a_netdevs_name_is_as_planned(igloo_ko_isf):
    p, warnings, touched = _register(igloo_ko_isf, "eth0")
    assert warnings == [] and touched == [] and "eth0" not in p._netdev_structs


def test_a_kernel_device_with_a_netdevs_name_is_reported(igloo_ko_isf):
    guest = _Guest(igloo_ko_isf)
    guest.add("lo")
    guest.add("wlan0", driver="mac80211_hwsim")
    p, warnings, _ = _register(igloo_ko_isf, "wlan0", guest=guest)
    assert len(warnings) == 1 and "'wlan0'" in warnings[0] and "mac80211_hwsim" in warnings[0]
    assert list(p._problems) == ["wlan0"]


def test_registration_failure_without_a_name_clash(igloo_ko_isf):
    _, warnings, _ = _register(igloo_ko_isf, "eth0", guest=_Guest(igloo_ko_isf))
    assert warnings == ["Failed to register netdev 'eth0' (kernel returned 0)"]


def test_exist_ok_and_success_do_not_warn(igloo_ko_isf):
    _, warnings, _ = _register(igloo_ko_isf, "eth0", exist_ok=True)
    assert warnings == []
    p, warnings, touched = _register(igloo_ko_isf, "eth0", registered=0xc0002000)
    assert warnings == [] and p._netdev_structs["eth0"] == 0xc0002000
    assert touched == ["eth0"]


def _backing():
    class Backing:
        ran = []

        def __init__(self, name):
            pass

        def setup(self, netdev):
            self.ran.append(self.name)
    return Backing


@pytest.mark.parametrize("exist_ok", [False, True])
def test_another_drivers_device_is_left_alone(igloo_ko_isf, exist_ok):
    backing = _backing()
    p, warnings, touched = _register(igloo_ko_isf, "eth0", exist_ok=exist_ok, backing=backing)
    assert touched == [] and backing.ran == [] and len(warnings) == 1
    assert "eth0" not in p._netdev_structs


@pytest.mark.parametrize("marks", [{"igloo": True}, {"kind": "igloonet"}])
def test_exist_ok_still_sets_up_an_igloonet_device(igloo_ko_isf, marks):
    guest = _Guest(igloo_ko_isf)
    guest.add("lo")
    dev = guest.add("ra0", **marks)
    p, warnings, touched = _register(igloo_ko_isf, "ra0", guest=guest, exist_ok=True)
    assert p._netdev_structs["ra0"] == dev and warnings == [] and touched == []


def test_registering_our_own_device_twice_is_not_a_taken_name(igloo_ko_isf):
    guest = _Guest(igloo_ko_isf)
    guest.add("lo")
    guest.add("eth0", igloo=True)
    _, warnings, touched = _register(igloo_ko_isf, "eth0", guest=guest)
    assert warnings == [] and touched == []


# --- interfaces.yaml -------------------------------------------------------- #
def _report(isf, guest, tmp_path, netdevs=()):
    import yaml
    p = _load_guest(isf, guest, {"netdevs": list(netdevs)}, tmp_path)
    assert _drive(p, guest, p._interfaces_report_handler()) == []
    path = tmp_path / "interfaces.yaml"
    return p, yaml.safe_load(path.read_text()) if path.exists() else None


def test_report_says_who_provides_each_interface(igloo_ko_isf, tmp_path):
    guest = _Guest(igloo_ko_isf)
    guest.add("lo", mac="00:00:00:00:00:00")
    guest.add("dummy0", kind="dummy")
    guest.add("eth0", bus="virtio", driver="virtio_net")
    guest.add("eth1", igloo=True, nocarrier=True)
    guest.add("wlan0", driver="mac80211_hwsim")   # a device on no bus
    _, report = _report(igloo_ko_isf, guest, tmp_path, ["eth0", "eth1", "wlan0", "gone0"])
    assert report["complete"] is True and report["problems"] == []
    rows = {i["name"]: i for i in report["interfaces"]}
    assert rows["eth0"] == {
        "name": "eth0", "provider": "qemu", "ifindex": 3, "mac": "52:54:00:12:34:56",
        "driver": "virtio_net", "carrier": True, "configured": True}
    got = {n: (r["provider"], r["driver"], r["configured"]) for n, r in rows.items()}
    assert got == {
        "lo": ("kernel", None, False),
        "dummy0": ("kernel", "dummy", False),
        "eth0": ("qemu", "virtio_net", True),
        "eth1": ("igloo", "igloonet", True),
        "wlan0": ("kernel", "mac80211_hwsim", True),
    }
    assert rows["eth1"]["carrier"] is False


def test_report_marks_what_it_could_not_read(igloo_ko_isf, tmp_path):
    guest = _Guest(igloo_ko_isf)
    guest.add("lo")
    dev = guest.add("eth0", bus="virtio", driver="virtio_net")
    guest.broken.add(guest.ffi.from_buffer("net_device", guest.mem[dev]).dev.parent.address)
    last = guest.add("eth1")
    guest.broken.add(last)
    _, report = _report(igloo_ko_isf, guest, tmp_path, ["eth0"])
    assert report["complete"] is False
    assert [(i["name"], i["provider"]) for i in report["interfaces"]] == [
        ("lo", "kernel"), ("eth0", "unknown")]


def test_report_failure_never_raises_and_warns_once(igloo_ko_isf, tmp_path):
    guest = _Guest(igloo_ko_isf)          # not even lo
    p, report = _report(igloo_ko_isf, guest, tmp_path)
    _drive(p, guest, p._interfaces_report_handler())
    assert report is None and p.logger.warning.call_count == 1
    guest.add("lo")
    p, report = _report(igloo_ko_isf, guest, tmp_path / "missing_dir")
    assert report is None and p.logger.warning.call_count == 1


def test_report_is_scheduled_at_load_and_after_registrations(igloo_ko_isf):
    lp = _load(igloo_ko_isf, netdevs=["eth0"])
    queued = ("plugins.portal.queue_interrupt", ("interfaces_report",), {})
    assert lp.calls.count(queued) == 1
    assert ("plugins.portal.subscribe_netdev_events", ("interfaces_report",), {}) in lp.calls
    lp.plugin._register_netdevs = lambda names: iter(())
    list(lp.plugin._netdevs_interrupt_handler())
    assert lp.calls.count(queued) == 2


def test_two_guest_processes_can_run_the_handler_at_once(igloo_ko_isf):
    """Each process that enters the portal can be given the same work: the first
    one may sleep in register_netdev() while the second one starts."""
    p = _load(igloo_ko_isf, netdevs=["eth0", "eth1"]).plugin
    tried = []

    def register(names):
        tried.append(*names)
        yield "in the guest"

    p._register_netdevs = register
    p._list_interfaces = lambda: iter(())
    p._plan_pending = False
    first, second = p._netdevs_interrupt_handler(), p._netdevs_interrupt_handler()
    assert next(first) == next(second) == "in the guest"
    assert list(first) == ["in the guest"]      # eth1; both are done now
    assert list(second) == []
    assert p._pending_netdevs == [] and tried == ["eth0", "eth0", "eth1"]


# --- the interface plan ----------------------------------------------------- #
CORE, EXT = "02:00:00:00:00:aa", "02:00:00:00:00:bb"


def _run_plan(isf, tmp_path, conf, nics, kernel=(), refuse=False):
    """Boot: QEMU's NICs are eth0 and up, ``kernel`` devices exist too, then the
    first portal window runs. Returns (plugin, {name: provider}, report)."""
    import yaml
    from penguin.guest_nics import plan_interfaces
    guest = _Guest(isf)
    guest.add("lo", mac="00:00:00:00:00:00")
    for i, (_, mac) in enumerate(nics):
        guest.add(f"eth{i}", bus="virtio", driver="virtio_net", mac=mac)
    for name in kernel:
        guest.add(name, driver="mac80211_hwsim", mac="02:00:00:00:00:00")
    p = _load_guest(isf, guest, conf, tmp_path, plan_interfaces(conf, nics))
    kffi = type(p)._rename.__globals__["plugins"].kffi
    kffi.refuse = refuse
    kffi.up = _drive(p, guest, p._netdevs_interrupt_handler(), registered="add")
    assert not kffi.locked and p._pending_netdevs == []
    _drive(p, guest, p._interfaces_report_handler())
    report = yaml.safe_load((tmp_path / "interfaces.yaml").read_text())
    rows = {r["name"]: (r["provider"], r["mac"]) for r in report["interfaces"] if r["name"] != "lo"}
    return kffi, rows, report["problems"], [c.args[0] for c in p.logger.warning.call_args_list]


def test_plan_default_keeps_the_qemu_nic_without_a_warning(igloo_ko_isf, tmp_path):
    kffi, rows, problems, warnings = _run_plan(
        igloo_ko_isf, tmp_path, {"netdevs": ["eth0", "eth1"]}, [("user.0", CORE)])
    assert rows["eth0"] == ("qemu", CORE) and rows["eth1"][0] == "igloo"
    assert kffi.renames == [] and problems == [] and warnings == []
    assert kffi.up == ["eth0", "eth1"]


def test_plan_moves_the_nic_when_penguin_should_have_the_name(igloo_ko_isf, tmp_path):
    kffi, rows, problems, _ = _run_plan(
        igloo_ko_isf, tmp_path,
        {"netdevs": ["eth0", "eth1"], "interfaces": {"eth0": {"provider": "igloo"}}}, [("user.0", CORE)])
    assert rows["eth0"][0] == "igloo" and rows["eth1"][0] == "igloo" and rows["eth2"] == ("qemu", CORE)
    assert problems == [] and sorted(kffi.up) == ["eth0", "eth1"]


def test_plan_swap(igloo_ko_isf, tmp_path):
    kffi, rows, problems, _ = _run_plan(
        igloo_ko_isf, tmp_path,
        {"interfaces": {"eth1": {"provider": "qemu"}, "eth0": {"provider": "qemu"}}},
        [("user.0", CORE), ("ext", EXT)])
    assert rows == {"eth0": ("qemu", EXT), "eth1": ("qemu", CORE)} and problems == []
    assert len(kffi.renames) == 3


def test_plan_that_cannot_be_met_is_reported(igloo_ko_isf, tmp_path):
    # The kernel refuses the rename.
    conf = {"interfaces": {"eth0": {"provider": "igloo"}, "wan0": {"provider": "qemu"}}}
    _, rows, problems, warnings = _run_plan(igloo_ko_isf, tmp_path, conf, [("user.0", CORE)], refuse=True)
    assert rows["eth0"] == ("qemu", CORE)
    assert "could not rename" in problems[0] and "'wan0'" in problems[-1]
    assert problems == warnings


def test_plan_moves_a_radio_only_for_an_explicit_interface(igloo_ko_isf, tmp_path):
    kffi, rows, problems, _ = _run_plan(igloo_ko_isf, tmp_path, {"netdevs": ["wlan0"]}, [], ["wlan0", "wlan1"])
    assert rows["wlan0"][0] == "kernel" and len(problems) == 1 and kffi.up == []
    _, rows, problems, _ = _run_plan(
        igloo_ko_isf, tmp_path, {"interfaces": {"wlan0": {"provider": "igloo"}}}, [], ["wlan0", "wlan1"])
    assert rows["wlan0"][0] == "igloo" and rows["wlan2"][0] == "kernel" and problems == []


TWO_NICS = [("n0", CORE), ("n1", EXT)]


def _problems(isf, conf, nics, present, unreadable=None):
    """The problems in a guest that has interfaces only for the MACs ``present``."""
    from penguin.guest_nics import plan_interfaces
    guest = _Guest(isf)
    guest.add("lo", mac="00:00:00:00:00:00")
    for i, mac in enumerate(present):
        guest.add(f"eth{i}", bus="virtio", driver="virtio_net", mac=mac)
    if unreadable:
        dev = guest.ffi.from_buffer("net_device", guest.mem[guest.devs[unreadable]])
        guest.broken.add(dev.dev.parent.address)
    p = _load_guest(isf, guest, conf, table=plan_interfaces(conf, nics))
    _drive(p, guest, p._netdevs_interrupt_handler(), registered="add")
    problems = list(p._problems.values())
    assert problems == [c.args[0] for c in p.logger.warning.call_args_list]
    return problems


@pytest.mark.parametrize("arch, hint", [("mipsel", True), ("armel", False)])
def test_a_nic_without_an_interface_is_reported(igloo_ko_isf, arch, hint):
    # Penguin's own device takes the free name, so the guest seems to have eth0.
    conf = {"core": {"arch": arch}, "netdevs": ["eth0"]}
    problems = _problems(igloo_ko_isf, conf, TWO_NICS, [])
    assert len(problems) == 2
    for (nic, mac), problem in zip(TWO_NICS, problems):
        assert f"'{nic}' (MAC {mac}) has no interface" in problem
        assert ("addr=0x0b" in problem) == hint
    problem, = _problems(igloo_ko_isf, conf, TWO_NICS, [CORE])
    assert "'n1'" in problem
    assert _problems(igloo_ko_isf, conf, TWO_NICS, [CORE, EXT]) == []


def test_a_missing_nic_with_a_name_is_reported_once(igloo_ko_isf):
    conf = {"core": {"arch": "mipsel"}, "interfaces": {"wan0": {"provider": "qemu"}}}
    problem, = _problems(igloo_ko_isf, conf, [("n0", CORE)], [])
    assert "'wan0' does not exist" in problem and "addr=0x0b" in problem
    # The user can't choose the slot of Penguin's own NICs.
    problem, = _problems(igloo_ko_isf, {"core": {"arch": "mipsel"}}, [("ext", EXT)], [])
    assert "interrupt line" in problem and "addr=" not in problem


def test_a_nic_that_may_be_there_is_not_reported(igloo_ko_isf):
    # An interface with another MAC than planned may be the missing NIC, also
    # if we can't read who provides it.
    present = [CORE, "52:54:00:12:34:58"]
    assert _problems(igloo_ko_isf, {}, TWO_NICS, present) == []
    assert _problems(igloo_ko_isf, {}, TWO_NICS, present, unreadable="eth1") == []


def test_a_nic_the_config_does_not_name_stays_down(igloo_ko_isf, tmp_path):
    kffi, *_ = _run_plan(igloo_ko_isf, tmp_path, {"netdevs": ["eth1"]}, [("user.0", CORE)])
    assert kffi.up == ["eth1"]


def test_a_restored_guest_keeps_its_names(igloo_ko_isf):
    guest = _Guest(igloo_ko_isf)
    guest.add("lo")
    guest.add("eth0", bus="virtio", driver="virtio_net")
    conf = {"netdevs": ["eth0"], "interfaces": {"wan0": {"provider": "qemu"}}}
    p = _load_guest(igloo_ko_isf, guest, conf, table=None)
    assert p._pending_netdevs == ["eth0"]
    assert _drive(p, guest, p._netdevs_interrupt_handler(), registered="add") == []
    assert set(guest.devs) == {"lo", "eth0"} and p._problems == {}
