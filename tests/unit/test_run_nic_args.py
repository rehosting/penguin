"""The guest NIC arguments run_config assembles for core.network and
network.external."""
import os
import shutil
import subprocess

import pytest

import test_kvm_runner_final as runner
from penguin import penguin_run
from penguin.defaults import _resources_dir

MAC, NEXT_MAC = "52:54:00:12:34:56", "52:54:00:12:34:57"


@pytest.fixture
def nics(monkeypatch):
    """Run run_config up to plugin start; return the NIC -device options."""
    case = runner.TestKVMRunnerSelection()
    case.setUp()

    def run(arch, core_network=False, external=None):
        qemu = case._configure("qemu", arch=arch)
        conf = case.mock_load_config.return_value
        conf["core"]["network"] = core_network
        if external:
            conf["network"] = {"external": {"mac": external}}
        case._run()
        argv = qemu.panda_args
        devices = [argv[i + 1] for i, a in enumerate(argv[:-1])
                   if a == "-device" and argv[i + 1].startswith("virtio-net")]
        netdevs = [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "-netdev"]
        assert len(devices) == len(netdevs)
        return devices

    yield run
    case.doCleanups()


def test_no_nic_by_default(nics):
    assert nics("mipsel") == []


@pytest.mark.parametrize("arch", ["mipseb", "mipsel", "mips64eb", "mips64el"])
def test_mips_nic_uses_the_onboard_ethernet_slot(nics, arch):
    # QEMU's automatic slot leaves the last virtio device without an interrupt.
    assert nics(arch, core_network=True) == [
        f"virtio-net-pci,netdev=user.0,mac={MAC},addr=0x0b"]
    assert nics(arch, external=MAC) == [
        f"virtio-net-pci,netdev=ext,mac={MAC},addr=0x0b"]


@pytest.mark.parametrize("arch", ["armel", "aarch64", "x86_64", "powerpc64", "riscv64", "loongarch64"])
def test_other_machines_let_qemu_pick_the_slot(nics, arch):
    assert nics(arch, core_network=True) == [f"virtio-net-pci,netdev=user.0,mac={MAC}"]


def test_two_nics_get_different_macs_and_slots(nics):
    assert nics("mipsel", core_network=True, external=MAC) == [
        f"virtio-net-pci,netdev=user.0,mac={NEXT_MAC},addr=0x0b",
        f"virtio-net-pci,netdev=ext,mac={MAC}"]


def test_core_nic_keeps_its_mac_next_to_a_custom_external_one():
    assert penguin_run.core_nic_mac("02:00:00:00:00:01") == MAC
    assert penguin_run.core_nic_mac(None) == MAC


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX sh")
@pytest.mark.parametrize("nic_mac, configured", [(MAC, True), ("02:00:00:00:00:01", False)])
def test_external_net_script_configures_only_the_matching_interface(tmp_path, nic_mac, configured):
    net = tmp_path / "net"
    for name, mac in (("eth0", nic_mac), ("wlan0", "02:00:00:00:00:02")):
        (net / name).mkdir(parents=True)
        (net / name / "address").write_text(mac + "\n")
    busybox = tmp_path / "busybox"
    busybox.write_text(f'#!/bin/sh\n[ "$1" = ip ] && {{ echo "$@" >> {tmp_path}/ip.log; exit; }}\nexec "$@"\n')
    busybox.chmod(0o755)
    with open(os.path.join(_resources_dir, "source.d", "85_external_net.sh")) as f:
        script = f.read().replace("/igloo/utils/busybox", str(busybox)).replace("/sys/class/net", str(net))
    out = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=30,
                         env=dict(os.environ, IGLOO_EXT_MAC=MAC)).stdout
    log = tmp_path / "ip.log"
    if configured:
        assert log.read_text().splitlines() == [
            "ip addr add 10.0.2.15/24 dev eth0", "ip route add default via 10.0.2.2"]
    else:
        assert not log.exists()
        assert "ERROR: no interface has MAC" in out
