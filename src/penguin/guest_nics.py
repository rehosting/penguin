"""
penguin.guest_nics
==================

Decides which QEMU NICs a guest gets, and with which MAC and PCI slot. Every
NIC Penguin adds is a virtio-net-pci device with its own MAC. NICs that a user
adds through ``core.extra_qemu_args`` are left as they are, but are looked at so
that Penguin's own NICs don't clash with them.

It also decides which name each interface has when the firmware starts, and
whether QEMU or Penguin (igloo.ko) provides it: see :func:`plan_interfaces`. The
guest kernel names QEMU's NICs before igloo.ko loads, so the ``netdevs`` plugin
renames them (:func:`plan_renames`) and then creates only Penguin's own.
"""

import dataclasses
import hashlib
import json
import re
import shlex
from typing import Any, Iterable, Optional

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

# compose gives its NICs the device id "compose.<n>.<interface>" (compose.py).
# Their netdev is "compose.<n>", which options such as filter-dump refer to.
COMPOSE_NIC = re.compile(r"compose\.\d+\.(.+)")

# Interfaces that userspace creates at runtime: bridges, bonds and VLANs
# (including dotted ones like eth0.100). The firmware builds them itself, so
# nothing else should take the name unless the config asks for it.
RUNTIME_CREATED_IFACE = re.compile(r"^(?:br|bridge|bond|vlan)\d|^br-|\.")


@dataclasses.dataclass
class Interface:
    """One row of the interface table: who provides it, under which name."""

    provider: str                   # "qemu" or "igloo"
    name: Optional[str]             # None: the name the guest kernel gives it
    explicit: bool = False          # from `interfaces` or compose, not `netdevs`
    nic: Optional[str] = None       # QEMU NICs only: where it comes from,
    mac: Optional[str] = None       # and its MAC


class InterfaceConfigError(ValueError):
    """The config asks for interfaces that contradict each other."""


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
    interfaces: list[Interface]     # every interface Penguin is responsible for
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


def _qemu_macs(configured: list[Optional[str]], order: list[int], taken=()) -> list[str]:
    """
    The MACs QEMU gives the NICs from ``core.extra_qemu_args``, given the
    configured ones. It sets up the NICs from ``-nic`` first, then ``-net nic``,
    then ``-device`` (``order``: 0, 1, 2). One without a MAC gets the first
    address that no NIC before it has, even if a later one is configured with it.
    ``taken``: addresses that other NICs have before all of these.
    """
    macs, seen = list(configured), set(taken)
    for i in sorted(range(len(macs)), key=order.__getitem__):
        value = QEMU_FIRST_MAC
        while macs[i] is None:
            if _format_mac(value) not in seen:
                macs[i] = _format_mac(value)
            value += 1
        seen.add(macs[i])
    return macs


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
    labels = []                 # what the interface table calls each of them
    order = []                  # see _qemu_macs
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
        nic_id = props.get("netdev") or props.get("id")
        order.append(("-nic", "-net", "-device").index(opt))
        labels.append(props["id"] if COMPOSE_NIC.fullmatch(props.get("id", ""))
                      else nic_id or f"core.extra_qemu_args NIC {len(extra_nics)}")
        extra_nics.append((nic_id, normalize_mac(mac) if mac else None))

    # Ours have to avoid the configured MACs and the ones QEMU picks.
    # QEMU's default NIC has the first address, on machines where we don't
    # replace it. The guest has no driver for it, so it is not in the plan.
    unused_default = (qemu_default and not core_network and external is None
                      and qemu_arch not in DEFAULT_NIC_ARCHES)
    qemu_macs = _qemu_macs([mac for _, mac in extra_nics], order,
                           {_format_mac(QEMU_FIRST_MAC)} if unused_default else ())
    used = list(qemu_macs)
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

    nics = [("user.0", macs["user.0"])] if "user.0" in macs else []
    nics += zip(labels, qemu_macs)
    nics += [("ext", macs["ext"])] if "ext" in macs else []
    interfaces = plan_interfaces(conf, nics)

    fingerprint = None
    if (ours and not default_nic) or seen or not qemu_default:
        fingerprint = {"penguin": ours, "extra": seen, "compose": len(compose)}
    names = [[i.name, i.provider, i.nic] for i in interfaces if i.explicit]
    if names:
        fingerprint = {**(fingerprint or {}), "interfaces": names}
    return NicPlan(args, extra_args, external_args, macs.get("ext"), macs, extra_nics,
                   interfaces, warnings, fingerprint)


def plan_interfaces(conf: dict, nics: list[tuple[str, str]]) -> list[Interface]:
    """
    The interface table for ``conf``, given the QEMU NICs as (id, MAC).

    ``interfaces`` decides first. Its ``provider: qemu`` names go to the QEMU
    NICs in order: core.network (or the default NIC), core.extra_qemu_args,
    network.external. compose's NICs have the name from compose.yaml. A QEMU NIC
    that nobody named keeps the name the guest kernel gives it, even if
    ``netdevs`` lists that name, so a working network stays where it is.
    """
    wanted = {name: entry["provider"] for name, entry in (conf.get("interfaces") or {}).items()}
    named = {}
    for nic, _ in nics:
        match = COMPOSE_NIC.fullmatch(nic)
        if not match or RUNTIME_CREATED_IFACE.search(match[1]):
            continue
        name = match[1]
        if wanted.get(name) == "igloo":
            raise InterfaceConfigError(
                f"interfaces.{name}: provider is 'igloo', but compose connects {name} to a network")
        if name in named.values():
            raise InterfaceConfigError(f"compose connects {name} to more than one network")
        named[nic] = name
    names = [n for n, provider in wanted.items() if provider == "qemu" and n not in named.values()]
    free = [nic for nic, _ in nics if nic not in named]
    if len(names) > len(free):
        raise InterfaceConfigError(
            f"interfaces: {', '.join(names)} should be provided by QEMU, but the guest has "
            f"{len(free) or 'no'} QEMU NIC{'' if len(free) == 1 else 's'} for "
            f"{'it' if len(names) == 1 else 'them'}. core.network: true and network.external "
            "add one each")
    named.update(zip(free, names))
    macs = [mac for _, mac in nics]
    for nic, mac in nics:
        if nic in named and macs.count(mac) > 1:
            raise InterfaceConfigError(
                f"interfaces.{named[nic]}: more than one QEMU NIC has its MAC, {mac}")

    table = [Interface("qemu", named.get(nic), nic in named, nic, mac) for nic, mac in nics]
    table += [Interface("igloo", n, True) for n, provider in wanted.items() if provider == "igloo"]
    done = {i.name for i in table}
    table += [Interface("igloo", n) for n in dict.fromkeys(conf.get("netdevs") or []) if n not in done]
    return table


def plan_renames(table: list[Interface], present: Iterable[tuple[str, Optional[str], bool]]) -> dict[str, str]:
    """
    Which of the guest's interfaces to rename, as {current name: new name}.
    ``present`` has (name, MAC, whether it may be renamed) for each of them.

    A NIC gets the name the table gives its MAC. An interface that has a name
    the table promises to another one moves to a free name. All others stay.
    """
    present = list(present)
    wanted = {i.mac: i.name for i in table if i.provider == "qemu" and i.name}
    promised = {i.name for i in table if i.explicit}
    movable = {name: wanted.get(mac) for name, mac, may_rename in present if may_rename}
    # A name that a device we can't rename already has is not available.
    fixed = {name for name, _, may_rename in present if not may_rename}
    renames = {cur: new for cur, new in movable.items() if new and new != cur and new not in fixed}
    left = [cur for cur in renames if cur not in promised]
    taken = {name for name, _, _ in present} | promised | {i.name for i in table if i.name}
    for cur, new in movable.items():
        if new or cur not in promised:
            continue
        # A name another NIC just left is the least surprising one.
        base = re.sub(r"\d+$", "", cur)[:11]
        same = [n for n in left if re.sub(r"\d+$", "", n)[:11] == base]
        if same:
            left.remove(same[0])
            renames[cur] = same[0]
            continue
        n = 0
        while f"{base}{n}" in taken:
            n += 1
        taken.add(f"{base}{n}")
        renames[cur] = f"{base}{n}"
    return renames


def rename_steps(renames: dict[str, str], present: Iterable[str]) -> list[tuple[str, str]]:
    """Order ``renames`` so that every new name is free when its turn comes. A
    swap needs a temporary name."""
    todo, names, steps = dict(renames), set(present), []
    while todo:
        cur = next((c for c, new in todo.items() if new not in names), None)
        if cur is None:
            cur, new = next(iter(todo.items()))
            n = 0
            while f"igltmp{n}" in names:
                n += 1
            del todo[cur]
            todo[f"igltmp{n}"] = new
            step = (cur, f"igltmp{n}")
        else:
            step = (cur, todo.pop(cur))
        steps.append(step)
        names.discard(step[0])
        names.add(step[1])
    return steps
