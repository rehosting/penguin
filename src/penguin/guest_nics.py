"""
penguin.guest_nics
==================

Decides which QEMU NICs a guest gets, and with which MAC and PCI slot. Every
NIC Penguin adds is a virtio-net-pci device with its own MAC. NICs that a user
adds through ``core.extra_qemu_args`` are left as they are, but are looked at so
that Penguin's own NICs don't clash with them.
"""

import dataclasses
import hashlib
import json
import shlex
from typing import Any, Optional

# QEMU gives a NIC without a MAC the first free address from this one up.
QEMU_FIRST_MAC = 0x525400123456

# On these machines QEMU adds a virtio NIC with NAT and DHCP when no option says
# anything about networking, and the guest kernel has a driver for it. (The NIC
# QEMU adds to the other machines has no driver in our kernels.)
DEFAULT_NIC_ARCHES = ("arm", "aarch64", "loongarch64")

# On malta (all MIPS guests) QEMU assigns PCI slots from 18 up. The VGA card has
# 18, and only 19-21 of the rest have an interrupt line. The root disk, the
# shared directory (9p) and vsock use those three, so one more device leaves the
# last one without an interrupt and its driver fails to probe. The slots of the
# board's own Ethernet (11) and sound (12) chips have one too, and QEMU leaves
# them free: it never adds the sound chip, and it leaves out the Ethernet chip
# once there is any ``-netdev``.
MALTA_FREE_SLOTS = (0x0b, 0x0c)


@dataclasses.dataclass
class NicPlan:
    """The NICs of one run."""

    args: list[str]                 # for core.network; goes before other devices
    extra_args: list[str]           # core.extra_qemu_args, split
    external_args: list[str]        # for network.external; goes last
    external_mac: Optional[str]     # as the guest's sysfs prints it
    macs: dict[str, str]            # QEMU netdev id -> MAC, Penguin's NICs only
    # NICs from core.extra_qemu_args, compose's included: (netdev id, MAC), each
    # None if not given there. QEMU picks a missing MAC.
    extra_nics: list[tuple[Optional[str], Optional[str]]]
    warnings: list[str]
    fingerprint: Any                # see boot_fingerprint; None: nothing configured


def derive_mac(project: str, name: str, used=()) -> str:
    """A MAC for NIC ``name`` that is the same on every run of ``project``: a
    locally administered address from a hash, and not one of ``used``."""
    attempt = 0
    while True:
        seed = f"{project}/{name}" + (f"/{attempt}" if attempt else "")
        mac = _format_mac(0x02 << 40 | int.from_bytes(hashlib.sha256(seed.encode()).digest()[:5], "big"))
        if mac not in used:
            return mac
        attempt += 1


def _format_mac(value: int) -> str:
    return ":".join(f"{b:02x}" for b in value.to_bytes(6, "big"))


def normalize_mac(mac: str) -> str:
    """``mac`` the way the guest's sysfs prints it. QEMU also takes upper case,
    ``-`` and single digits; anything else is left for QEMU to reject."""
    try:
        return ":".join(f"{int(part, 16):02x}" for part in mac.replace("-", ":").split(":"))
    except ValueError:
        return mac


def _properties(value: str) -> dict[str, str]:
    """``driver,key=value,...`` (or the JSON form) as a dict; the leading word
    is stored under ``""``."""
    if value.startswith("{"):
        try:
            props = {k: str(v) for k, v in json.loads(value).items()}
        except (ValueError, AttributeError):
            return {}
        return {"": props.pop("driver", ""), **props}
    first, *rest = value.split(",")
    props = dict(item.split("=", 1) if "=" in item else (item, "") for item in rest)
    if "=" in first:
        key, _, val = first.partition("=")
        props["" if key in ("driver", "type") else key] = val
    else:
        props[""] = first
    return props


def _slot(addr: Optional[str]) -> Optional[int]:
    try:
        return int(addr.split(".")[0], 16) if addr else None
    except ValueError:
        return None


def plan_nics(conf: dict, qemu_arch: str, project: str) -> NicPlan:
    """Work out the NICs for ``conf``. ``qemu_arch`` is QEMU's arch name."""
    malta = "mips" in qemu_arch
    extra_args = shlex.split((conf.get("core") or {}).get("extra_qemu_args") or "")
    core_network = bool((conf.get("core") or {}).get("network"))
    external = (conf.get("network") or {}).get("external")
    warnings = []

    # What core.extra_qemu_args says about NICs.
    qemu_default = True         # would QEMU still add its default NIC?
    extra_nics = []             # [(netdev id, MAC)], None if not given
    used_slots = set()
    compose = []                # indexes in extra_args of compose's NICs
    seen = []                   # for the fingerprint: all but the host side
    for i, opt in enumerate(extra_args):
        opt = opt[1:] if opt.startswith("--") else opt
        if opt in ("-netdev", "-nic", "-net", "-nodefaults"):
            qemu_default = False
        if opt == "-nodefaults":
            seen.append([opt])
        if opt not in ("-nic", "-net", "-device") or i + 1 == len(extra_args):
            continue
        props = _properties(extra_args[i + 1])
        kind = props.get("", "")
        if opt == "-device":
            slot = _slot(props.get("addr"))
            if slot is not None and props.get("bus", "pci.0") == "pci.0":
                used_slots.add(slot)
            if not ({"netdev", "mac"} & props.keys() or kind.startswith("virtio-net")):
                continue
            if extra_args[i + 1].startswith("virtio-net-pci,netdev=compose.") and slot is None:
                compose.append(i + 1)
            mac = props.get("mac")
            seen.append([opt, *sorted(f"{k}={v}" for k, v in props.items() if k != "netdev")])
        elif kind == "none":
            seen.append([opt, kind])
            continue
        elif opt == "-net" and kind != "nic":
            continue
        else:
            # The first NIC of this kind goes in malta's Ethernet slot.
            used_slots.add(MALTA_FREE_SLOTS[0])
            mac = props.get("mac") or props.get("macaddr")
            seen.append([opt, *(f"{k}={props[k]}" for k in ("model", "mac", "macaddr", "addr") if k in props)])
        extra_nics.append((props.get("netdev") or props.get("id"), normalize_mac(mac) if mac else None))

    # The configured MACs are fixed, so ours have to avoid them.
    used = [mac for _, mac in extra_nics if mac]
    next_mac = QEMU_FIRST_MAC
    for _ in range(sum(mac is None for _, mac in extra_nics)):
        while _format_mac(next_mac) in used:
            next_mac += 1
        used.append(_format_mac(next_mac))
    if external and external.get("mac"):
        used.append(normalize_mac(external["mac"]))
    for mac in sorted({m for m in used if used.count(m) > 1}):
        warnings.append(f"two guest NICs are configured with the same MAC, {mac}")

    # Slots in the order the devices appear on the command line, so that the
    # guest names the NICs in the same order as on other machines.
    free_slots = [s for s in MALTA_FREE_SLOTS if s not in used_slots] if malta else []

    def place(name: str) -> str:
        if not malta:
            return ""
        if free_slots:
            return f",addr={free_slots.pop(0):#04x}"
        warnings.append(f"a MIPS guest has no interrupt line left for NIC '{name}', so one "
                        "of its virtio devices may not work")
        return ""

    macs = {}
    ours = []

    def nic(netdev_id: str, mac: Optional[str]) -> list[str]:
        addr = place(netdev_id)
        ours.append([netdev_id, mac, addr])
        # The derived MAC is not in the fingerprint: it follows the project's
        # name, and a snapshot carries the MAC it was saved with.
        mac = normalize_mac(mac) if mac else derive_mac(project, netdev_id, used)
        used.append(mac)
        macs[netdev_id] = mac
        return ["-netdev", f"user,id={netdev_id}",
                "-device", f"virtio-net-pci,netdev={netdev_id},mac={mac}{addr}"]

    args = []
    # QEMU's default NIC is the same device in the same slot as the core.network
    # one, so ask for it instead of getting it with QEMU's shared MAC.
    default_nic = (qemu_arch in DEFAULT_NIC_ARCHES and qemu_default
                   and not core_network and external is None)
    if core_network or default_nic:
        args = nic("user.0", None)
    for i in compose:
        extra_args[i] += place(_properties(extra_args[i])["netdev"])
    external_args = nic("ext", external.get("mac")) if external is not None else []

    fingerprint = None
    if (ours and not default_nic) or seen or not qemu_default:
        fingerprint = {"penguin": ours, "extra": seen, "compose": len(compose)}
    return NicPlan(args, extra_args, external_args, macs.get("ext"), macs, extra_nics, warnings, fingerprint)
