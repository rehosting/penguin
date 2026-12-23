"""The guest NIC arguments run_config assembles for core.network and
network.external."""
import os
import shlex
import shutil
import subprocess

import pytest

import test_kvm_runner_final as runner
from penguin import arch_registry
from penguin.defaults import _resources_dir
from penguin.guest_nics import derive_mac, plan_nics
from penguin.utils import boot_fingerprint

QEMU_MAC, NEXT_MAC = "52:54:00:12:34:56", "52:54:00:12:34:57"
PROJECT = "proj"     # basename of the project directory _run() uses
CORE, EXT = derive_mac(PROJECT, "user.0"), derive_mac(PROJECT, "ext")
MIPS = ["mipseb", "mipsel", "mips64eb", "mips64el"]
DEFAULT_NIC = ["armel", "aarch64", "loongarch64"]
OTHERS = ["x86_64", "powerpc64", "riscv64"]


def core_nic(addr=""):
    return f"virtio-net-pci,netdev=user.0,mac={CORE}{addr}"


def ext_nic(mac=EXT, addr=""):
    return f"virtio-net-pci,netdev=ext,mac={mac}{addr}"


@pytest.fixture
def nics():
    """Run run_config up to plugin start; return the NIC -device options."""
    case = runner.TestKVMRunnerSelection()
    case.setUp()

    def run(arch, core_network=False, external=None, extra=""):
        qemu = case._configure("qemu", arch=arch)
        case.mock_qconfig.return_value["arch"] = arch_registry.spec(arch).panda_arch
        conf = case.mock_load_config.return_value
        conf["core"]["network"] = core_network
        conf["core"]["extra_qemu_args"] = extra
        if external is not None:
            conf["network"] = {"external": external}
        case._run()
        run.env = conf["env"]
        argv = qemu.panda_args
        devices = [argv[i + 1] for i, a in enumerate(argv[:-1])
                   if a == "-device" and argv[i + 1].startswith("virtio-net")]
        netdevs = [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "-netdev"]
        assert len(devices) == len(netdevs)
        return devices

    yield run
    case.doCleanups()


def test_the_mac_is_stable_local_and_specific():
    assert derive_mac("p", "ext") == derive_mac("p", "ext")
    assert len({derive_mac(p, n) for p in "pq" for n in ("user.0", "ext")}) == 4
    assert derive_mac("p", "ext").startswith("02:")
    assert derive_mac("p", "ext", used=[derive_mac("p", "ext")]) != derive_mac("p", "ext")


@pytest.mark.parametrize("arch", MIPS + OTHERS)
def test_no_nic_by_default(nics, arch):
    assert nics(arch) == []


@pytest.mark.parametrize("arch", DEFAULT_NIC)
def test_machines_with_a_usable_default_nic_keep_it(nics, arch):
    assert nics(arch) == [core_nic()]
    assert nics(arch, core_network=True) == [core_nic()]
    assert nics(arch, extra="-smp 1 -device virtio-rng-pci") == [core_nic()]


@pytest.mark.parametrize("arch", DEFAULT_NIC)
def test_a_users_own_network_options_replace_the_default_nic(nics, arch):
    # As QEMU does for its own default NIC.
    for extra in ("-nic none", "--nic none", "-net none", "-nodefaults", "-nic user,model=virtio"):
        assert nics(arch, extra=extra) == []
    mine = "virtio-net-pci,netdev=n0"
    assert nics(arch, extra=f"-netdev user,id=n0 -device {mine}") == [mine]
    assert nics(arch, core_network=True, extra="-nic none") == [core_nic()]


@pytest.mark.parametrize("arch", MIPS)
def test_mips_nics_use_the_free_onboard_slots(nics, arch):
    # QEMU's automatic slot leaves the last virtio device without an interrupt.
    assert nics(arch, core_network=True) == [core_nic(",addr=0x0b")]
    assert nics(arch, external={}) == [ext_nic(addr=",addr=0x0b")]
    assert nics(arch, core_network=True, external={}) == [
        core_nic(",addr=0x0b"), ext_nic(addr=",addr=0x0c")]


def test_mips_slots_skip_the_users_and_cover_compose(nics):
    # -nic puts its NIC in malta's Ethernet slot.
    assert nics("mipsel", core_network=True, extra="-nic user") == [core_nic(",addr=0x0c")]
    assert nics("mipsel", core_network=True, extra="-nic user,model=virtio") == [core_nic(",addr=0x0b")]
    dev = "virtio-net-pci,netdev=compose.0,mac=02:00:00:00:00:01"
    extra = f"-netdev socket,id=compose.0,mcast=230.0.0.1:4000 -device {dev}"
    assert nics("mipsel", core_network=True, extra=extra) == [
        core_nic(",addr=0x0b"), dev + ",addr=0x0c"]
    assert nics("armel", core_network=True, extra=extra) == [core_nic(), dev]
    mine = "-netdev user,id=a -device virtio-net-pci,netdev=a,addr=0b.0"
    assert nics("mipsel", core_network=True, extra=mine)[0] == core_nic(",addr=0x0c")


def user_nic(name, props=""):
    return f"-netdev user,id={name} -device virtio-net-pci,netdev={name}{props}"


@pytest.mark.parametrize("arch", MIPS)
def test_a_users_mips_nics_get_a_slot(nics, arch):
    a, b, c = (f"virtio-net-pci,netdev={n}" for n in "abc")
    two = f"{user_nic('a')} {user_nic('b')}"
    assert nics(arch, extra=user_nic("a")) == [a + ",addr=0x0b"]
    assert nics(arch, extra=two) == [a + ",addr=0x0b", b + ",addr=0x0c"]
    # More NICs than slots: they share one, in the same order.
    slot = [",addr=0x0b.0,multifunction=on", ",addr=0x0b.1", ",addr=0x0b.2", ",addr=0x0b.3", ",addr=0x0b.4"]
    assert nics(arch, extra=f"{two} {user_nic('c')}") == [a + slot[0], b + slot[1], c + slot[2]]
    assert nics(arch, core_network=True, external={}, extra=f"{two} {user_nic('c')}") == [
        core_nic(slot[0]), a + slot[1], b + slot[2], c + slot[3], ext_nic(addr=slot[4])]


def test_a_users_nic_is_otherwise_left_alone(nics):
    two = f"{user_nic('a')} {user_nic('b')}"
    for arch in DEFAULT_NIC + OTHERS:
        assert nics(arch, extra=two) == ["virtio-net-pci,netdev=a", "virtio-net-pci,netdev=b"]
    for own in (user_nic("a", ",addr=0x13"), user_nic("a", ",bus=br0"),
                "-netdev user,id=a -device usb-net,netdev=a", "-netdev user,id=a -device virtio-net-device,netdev=a",
                """-netdev user,id=a -device '{"driver":"virtio-net-pci","netdev":"a"}'"""):
        assert plan_nics({"core": {"extra_qemu_args": own}}, "mipsel", "p").extra_args == shlex.split(own)
    # No -netdev: QEMU still adds its own NIC, in the first slot.
    plan = plan_nics({"core": {"extra_qemu_args": "-device virtio-net-pci"}}, "mipsel", "p")
    assert plan.extra_args == ["-device", "virtio-net-pci,addr=0x0c"]


@pytest.mark.parametrize("arch, extra, warns", [
    ("mipsel", "-nic user", False),                       # in the Ethernet slot; no driver
    ("mipsel", "-nic none", False),
    ("mipsel", "-nic user -nic user,net=10.0.3.0/24", True),
    ("mipsel", "-nic user,model=virtio-net-pci", True),
    ("mipsel", "-net nic,model=virtio -net user", True),
    ("arm", "-nic user -nic user,net=10.0.3.0/24", False)])
def test_board_nics_that_cost_mips_an_interrupt_are_reported(arch, extra, warns):
    plan = plan_nics({"core": {"extra_qemu_args": extra}}, arch, "p")
    assert [("on MIPS" in w) for w in plan.warnings] == [True] * warns


@pytest.mark.parametrize("core, extra, warns", [
    ({}, "-netdev user,id=a -netdev user,id=b,net=10.0.2.0", True),
    ({}, "-nic user -nic user,hostfwd=tcp::80-:80", True),
    ({"network": True}, "-netdev user,id=a", True),
    ({"network": True}, "-netdev user,id=a,net=10.0.3.0/24", False),
    ({"network": True}, "-netdev socket,id=a,mcast=230.0.0.1:4000", False),
    ({}, "-netdev user,id=a", False)])
def test_nics_on_the_same_network_are_reported(core, extra, warns):
    plan = plan_nics({"core": {"extra_qemu_args": extra, **core}}, "arm", "p")
    assert ["are all on 10.0.2.0/24" in w for w in plan.warnings] == [True] * warns


def test_a_mips_nic_without_a_slot_is_reported():
    mine = " ".join(user_nic(n, f",addr={slot}").replace("user,", "socket,")
                    for n, slot in (("a", "0xb"), ("b", "0xc")))
    plan = plan_nics({"core": {"extra_qemu_args": mine}, "network": {"external": {}}}, "mipsel", "p")
    assert "addr" not in plan.external_args[-1]
    assert ["no interrupt line left for NIC 'ext'" in w for w in plan.warnings] == [True]


@pytest.mark.parametrize("arch", DEFAULT_NIC + OTHERS)
def test_other_machines_let_qemu_pick_the_slot(nics, arch):
    assert nics(arch, core_network=True, external={}) == [core_nic(), ext_nic()]


def test_a_configured_external_mac_is_kept(nics):
    assert nics("x86_64", external={"mac": "52-54-00-AA-BB-C"}) == [ext_nic("52:54:00:aa:bb:0c")]
    # The guest script compares this with what sysfs prints: lower case.
    assert nics.env["IGLOO_EXT_MAC"] == "52:54:00:aa:bb:0c"


def test_macs_differ_from_configured_ones():
    conf = {"core": {"network": True}, "network": {"external": {"mac": CORE.upper()}}}
    plan = plan_nics(conf, "x86_64", PROJECT)
    assert plan.macs["ext"] == CORE != plan.macs["user.0"]
    assert not plan.warnings


@pytest.mark.parametrize("ext, clash", [(QEMU_MAC, True), (NEXT_MAC, True), (None, False)])
def test_two_configured_nics_with_one_mac_are_reported(ext, clash):
    # The second user NIC has no MAC, so QEMU gives it the next free one.
    conf = {"core": {"extra_qemu_args": f"-nic socket,mac={QEMU_MAC} -nic socket"},
            "network": {"external": {"mac": ext}}}
    assert bool(plan_nics(conf, "x86_64", "p").warnings) == clash


def test_the_plan_lists_the_nics_from_extra_qemu_args():
    extra = ("-netdev socket,id=compose.0,mcast=230.0.0.1:4000 "
             "-device virtio-net-pci,netdev=compose.0,mac=02:AA:00:00:00:01 "
             "-nic none -nic user -net nic,macaddr=2:0:0:0:0:3 -device virtio-rng-pci")
    plan = plan_nics({"core": {"extra_qemu_args": extra}}, "mipsel", "p")
    assert plan.extra_nics == [("compose.0", "02:aa:00:00:00:01"), (None, None), (None, "02:00:00:00:00:03")]
    assert plan.macs == {}


def test_boot_fingerprint_covers_the_nics(tmp_path):
    def fp(arch="armel", network=None, **core):
        return boot_fingerprint(str(tmp_path), {"core": {"arch": arch, "kernel": "/k/zImage", **core}, "network": network})
    compose = "-netdev socket,id=compose.0,mcast=230.0.0.1:{} -device virtio-net-pci,netdev=compose.0,mac=02:00:00:00:00:01"
    different = [
        fp(), fp(network={"external": {"mac": None}}), fp(network={"external": {"mac": QEMU_MAC}}),
        fp(extra_qemu_args="-nic none"), fp(extra_qemu_args="-nic user"),
        fp(extra_qemu_args="-netdev user,id=a"), fp(extra_qemu_args=compose.format(4000)),
        fp(extra_qemu_args="-nic user,model=e1000"),
        # On MIPS, Penguin picks the slot, and a snapshot is tied to it.
        fp("mipsel", extra_qemu_args=user_nic("a")), fp("mipsel", extra_qemu_args=user_nic("a", ",addr=0x13"))]
    assert len(set(different)) == len(different)
    core_on = boot_fingerprint(str(tmp_path), {"core": {"arch": "armel", "kernel": "/k/zImage", "network": True}})
    assert core_on not in different
    # Not part of the guest's devices: unrelated options, ports, the capture.
    assert fp(extra_qemu_args="-smp 1") == fp()
    assert fp(extra_qemu_args=compose.format(4001)) == fp(extra_qemu_args=compose.format(4000))
    assert fp(network={"external": {"mac": None, "pcap": True}}) == fp(network={"external": {"mac": None}})


def _run_script(tmp_path, busybox):
    with open(os.path.join(_resources_dir, "source.d", "85_external_net.sh")) as f:
        script = f.read().replace("/igloo/utils/busybox", str(busybox)).replace("/sys/class/net", f"{tmp_path}/net")
    return subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=30,
                          env=dict(os.environ, IGLOO_EXT_MAC=QEMU_MAC)).stdout


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX sh")
@pytest.mark.parametrize("nic_mac, configured", [(QEMU_MAC, True), ("02:00:00:00:00:01", False)])
def test_external_net_script_configures_only_the_matching_interface(tmp_path, nic_mac, configured):
    net = tmp_path / "net"
    for name, mac in (("eth0", nic_mac), ("wlan0", "02:00:00:00:00:02")):
        (net / name).mkdir(parents=True)
        (net / name / "address").write_text(mac + "\n")
    busybox = tmp_path / "busybox"
    busybox.write_text(f'#!/bin/sh\n[ "$1" = ip ] && {{ echo "$@" >> {tmp_path}/ip.log; exit; }}\nexec "$@"\n')
    busybox.chmod(0o755)
    out = _run_script(tmp_path, busybox)
    log = tmp_path / "ip.log"
    if configured:
        assert log.read_text().splitlines() == [
            "ip link set eth0 up", "ip addr add 10.0.2.15/24 dev eth0",
            "ip route add default via 10.0.2.2 dev eth0"]
    else:
        assert not log.exists()
        assert "ERROR: no interface has MAC" in out


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX sh")
def test_external_net_script_reports_a_failed_setup(tmp_path):
    (tmp_path / "net/eth0").mkdir(parents=True)
    (tmp_path / "net/eth0/address").write_text(QEMU_MAC + "\n")
    busybox = tmp_path / "busybox"
    busybox.write_text('#!/bin/sh\n[ "$1" = ip ] && { [ "$2" != route ]; exit; }\nexec "$@"\n')
    busybox.chmod(0o755)
    out = _run_script(tmp_path, busybox)
    assert "ERROR: could not configure eth0" in out
    assert "Found interface" not in out
