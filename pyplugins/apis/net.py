from penguin import Plugin, plugins, getColoredLogger
from typing import Optional, List, Iterator, Generator, Set, Dict, Type
from hyper.portal import PortalCmd
from hyper.consts import HYPER_OP as hop
import os
import re

import yaml

INTERFACES_YAML = "interfaces.yaml"
# Buses that only carry devices QEMU emulates.
QEMU_BUSES = ("pci", "virtio", "vio", "usb")
LINK_STATE_NOCARRIER = 2  # bit number in net_device.state, all kernels
MAX_INTERFACES = 4096     # bound on the walk of a list the guest can change


class Netdev:
    """
    Base class for all network devices.
    Custom netdev plugins should inherit from this.
    """
    name: str
    netdev_ptr: int
    ALLOW_DELETE: bool = True  # Whether this netdev can be deleted from the kernel (default True)

    def __init__(self, name: str, *args, **kwargs):
        self.name = name

    @property
    def logger(self):
        if hasattr(self, "_logger"):
            return self._logger
        self._logger = getColoredLogger(f"net.{self.__class__.__name__}.{self.name}")
        return self._logger

    def setup(self, netdev_struct) -> Optional[Iterator]:
        """
        Called when the netdev is initialized in the kernel.
        """
        pass


class Netdevs(Plugin):
    # Single source of truth for valid interface names
    # Linux kernel allows anything except /, :, whitespace, control chars, and names '.' or '..'
    # We restrict it to a sane set of characters: alphanumerics, underscores, dashes, and dots.
    # It must not be '.' or '..'
    VALID_IFACE_PATTERN = re.compile(r"^(?!\.\.?$)[a-zA-Z0-9_.-]+$")

    def __init__(self):
        self._pending_netdevs = []

        # Keep track of the classes and the instantiated elements separately
        self._netdev_classes: Dict[str, Type[Netdev]] = {}
        self._netdev_instances: Dict[str, Netdev] = {}
        self._netdev_structs = {}  # name -> net_device pointer
        self._exist_ok = {}  # name -> bool

        self._netdev_ops = self._build_netdev_ops_lookup()
        plugins.portal.register_interrupt_handler(
            "netdevs", self._netdevs_interrupt_handler)

        netdevs = self.get_arg("conf").get("netdevs", [])
        for nd in netdevs:
            self.register_netdev(nd)

        # interfaces.yaml: written in the first portal window, which is before
        # the firmware's init, and again after every change the driver reports.
        # Never at shutdown, so a crashed or killed run still has it.
        self._configured = list(netdevs or [])
        self._last_report = None
        self._report_failed = False
        plugins.portal.register_interrupt_handler(
            "interfaces_report", self._interfaces_report_handler)
        plugins.portal.subscribe_netdev_events("interfaces_report")
        plugins.portal.queue_interrupt("interfaces_report")

        self._packet_queue = []  # List of (name, buf)

    def _is_function_pointer(self, attr) -> bool:
        """Check if an attribute is a function pointer."""
        return (hasattr(attr, "_subtype_info") and
                attr._subtype_info.get("kind") == "function")

    def _get_ops_functions(self, struct_name: str) -> Dict[str, Optional[str]]:
        """
        Inspect a top-level struct (eg. "net_device") and return a mapping:
        - function_name -> None            (direct function pointer on top-level struct)
        - function_name -> 'ops_struct'    (function pointer belonging to an ops struct)
        """
        lookup: Dict[str, Optional[str]] = {}
        try:
            sample = plugins.kffi.new(struct_name)
        except Exception as e:
            self.logger.debug(f"Failed to instantiate {struct_name}: {e}")
            return lookup

        # Collect top-level function pointers
        top_funcs: Set[str] = set()
        seen_ops: Set[str] = set()

        for mem in dir(sample):
            if mem.startswith("_") or not hasattr(sample, mem):
                continue
            try:
                attr = getattr(sample, mem)
            except Exception:
                continue

            # Direct function pointer on the top-level struct
            if self._is_function_pointer(attr):
                top_funcs.add(mem)
                continue

            # Try to determine if this member points to an *_ops struct
            attr_type_str = str(type(attr))
            ops_struct_name = None

            # Prefer attribute name if it ends with _ops (common pattern)
            if mem.endswith("_ops"):
                ops_struct_name = mem
            else:
                # Fallback: try to extract from the type string
                ops_struct_name = self._extract_ops_struct_name(attr_type_str)

            if not ops_struct_name or ops_struct_name in seen_ops:
                continue

            # Instantiate the ops struct and enumerate its function pointers
            try:
                ops_sample = plugins.kffi.new(ops_struct_name)
            except Exception:
                # Could not instantiate this ops struct; skip it
                continue

            funcs: Set[str] = set()
            for of in dir(ops_sample):
                if of.startswith("_") or not hasattr(ops_sample, of):
                    continue
                try:
                    ofattr = getattr(ops_sample, of)
                except Exception:
                    continue
                if self._is_function_pointer(ofattr):
                    funcs.add(of)

            if funcs:
                for f in funcs:
                    lookup[f] = ops_struct_name
                seen_ops.add(ops_struct_name)

        # Finally map top-level functions to None
        for f in top_funcs:
            lookup[f] = None

        return lookup

    def _build_netdev_ops_lookup(self) -> Dict[str, Optional[str]]:
        """
        Build a lookup mapping function_name -> ops_struct_name (or None) by inspecting
        the top-level 'net_device' structure and its *_ops sub-structures.
        """
        try:
            return self._get_ops_functions("net_device")
        except Exception as e:
            self.logger.debug(f"Failed to build netdev ops lookup: {e}")
            return {}

    def _extract_ops_struct_name(self, attr_str: str) -> Optional[str]:
        """Extract ops struct name from type string."""
        import re
        match = re.search(r'(\w*_ops)', attr_str)
        return match.group(1) if match else None

    def _net_setup(self, name, dev_ptr):
        # Look up the *instantiated* element rather than the class
        netdev_instance = self._netdev_instances.get(name, self._netdev_instances.get("*", None))
        if netdev_instance is None:
            return
        netdev = yield from plugins.kffi.read_type(dev_ptr, "net_device")

        if hasattr(netdev_instance, "setup"):
            netdev_instance.name = name
            netdev_instance.netdev_ptr = dev_ptr
            fn_ret = netdev_instance.setup(netdev)
            if isinstance(fn_ret, Iterator):
                fn_ret = yield from fn_ret

    def lookup_netdev(self, name: str) -> Generator[PortalCmd, Optional[int], Optional[int]]:
        """
        Look up a network device by name using the portal.
        Returns the pointer to net_device struct or None if not found.
        """
        buf = name.encode("latin-1", errors="ignore") + b"\0"
        result = yield PortalCmd(hop.HYPER_OP_LOOKUP_NETDEV, 0, len(buf), None, buf)
        if result == 0 or result is None:
            self.logger.debug(f"Netdev '{name}' not found (kernel returned 0)")
            return None
        self.logger.debug(f"Netdev '{name}' found at {result:#x}")
        return result

    def register(self, name: str, backing_class: Optional[Type[Netdev]] = None, exist_ok: bool = False, *args, **kwargs):
        self.register_netdev(name, backing_class, exist_ok, *args, **kwargs)

    def register_netdev(self, name: str, backing_class: Optional[Type[Netdev]] = None, exist_ok: bool = False, *args, **kwargs):
        '''
        Register a network device with the given name.
        '''
        # Enforce validation standard at entry-point (allowing the wildcard '*' class)
        if name != "*" and not self.VALID_IFACE_PATTERN.match(name):
            self.logger.error(f"Cannot register netdev '{name}': Invalid interface name format.")
            return

        if len(name) > 15 and name != "*":
            self.logger.error(f"Cannot register netdev '{name}': Exceeds 15 character limit.")
            return

        if name not in self._netdev_classes and name not in self._pending_netdevs:
            plugins.portal.queue_interrupt("netdevs")
            if name != "*":
                self._pending_netdevs.append(name)
        self._exist_ok[name] = exist_ok
        if backing_class:
            self._netdev_classes[name] = backing_class
            # Instantiate the class using any passed arguments and store the instance
            self._netdev_instances[name] = backing_class(name, *args, **kwargs)

    def _register_netdevs(self, names: List[str]) -> Iterator[int]:
        """
        Build a NUL-terminated buffer of interface names and send to kernel.
        New portal implementation registers a single device per hypercall and
        returns a non-zero pointer on success (or zero/False on failure).
        Call the hypercall once per name and return the number of successful
        registrations.
        """
        if not names:
            return 0

        for name in names:
            # Determine if this interface should be removable based on its Python class
            # Default to True if no backing class is explicitly registered
            netdev_instance = self._netdev_instances.get(name, self._netdev_instances.get("*", None))
            allow_delete = getattr(netdev_instance, "ALLOW_DELETE", True) if netdev_instance else True

            # Convert boolean to integer for the portal command
            flag_size = 1 if allow_delete else 0

            buf = name.encode("latin-1", errors="ignore").ljust(16, b"\0")  # Pad to 16 bytes for kernel compatibility

            # Pass flag_size in the 'size' parameter (which maps to mem_region->header.size in C)
            result = yield PortalCmd(hop.HYPER_OP_REGISTER_NETDEV, 0, flag_size, None, buf)
            if not result:
                # The name may belong to another driver's device (QEMU's NIC, a
                # simulated radio). Leave that one as it is: no UP, no setup().
                result = yield from self._existing_igloonet(name)
                if not result:
                    return
            else:
                is_up = yield from self.set_netdev_state(name, True)
                if not is_up:
                    self.logger.error(f"Failed to set netdev '{name}' UP state")
            self._netdev_structs[name] = result
            yield from self._net_setup(name, result)

    def _existing_igloonet(self, name: str) -> Generator[PortalCmd, Optional[int], Optional[int]]:
        """
        After a failed registration: the existing device called ``name``, if
        the caller accepts one (``exist_ok``) and it is an igloonet device.
        Otherwise log why there is none and return None.
        """
        exist_ok = self._exist_ok.get(name, False) or self._exist_ok.get("*", False)
        existing = yield from self.lookup_netdev(name)
        if not existing:
            if exist_ok:
                self.logger.error(f"Failed to register or look up '{name}'")
            else:
                self.logger.warning(f"Failed to register netdev '{name}' (kernel returned 0)")
            return None
        dev = yield from self._read_struct(existing, "net_device")
        ours = False
        if dev is not None:
            ours = yield from self._is_igloonet(existing, dev)
        if ours:
            if exist_ok:
                return existing
            self.logger.info(f"netdev '{name}' already exists and is Penguin's")
        elif not exist_ok:
            self.logger.warning(self._name_taken_message(name))
        elif name in self._netdev_instances or "*" in self._netdev_instances:
            self.logger.warning(
                f"netdev '{name}' is not Penguin's device: not running its plugin's setup()")
        return None

    # --- interfaces.yaml ---------------------------------------------------- #
    def _read_struct(self, addr: int, type_: str) -> Generator:
        """Like kffi.read_type, but None instead of zeros if the read fails."""
        if not addr:
            return None
        ffi = plugins.kffi.ffi
        buf = yield from plugins.mem.read_bytes(addr, ffi.sizeof(type_), required=True)
        return ffi.from_buffer(type_, bytearray(buf), address=addr) if buf else None

    def _link_kind(self, dev) -> Generator:
        """rtnl_link_ops.kind ("dummy", "bridge", "igloonet", ...) or None."""
        ops = yield from self._read_struct(dev.rtnl_link_ops.address, "rtnl_link_ops")
        if ops is None:
            return None
        return (yield from plugins.mem.read_str(ops.kind.address, required=True)) or None

    def _is_igloonet(self, addr: int, dev) -> Generator:
        """
        Whether this net_device is one igloo.ko created. Read from the guest
        rather than remembered, so it also holds for a restored snapshot and
        for a device the firmware deleted and made again.
        """
        # igloonet keeps a private copy of its ops inside the net_device
        # allocation. A device userspace may not delete has only this mark.
        size = plugins.kffi.ffi.sizeof("net_device")
        if addr < dev.netdev_ops.address < addr + size + 4096:
            return True
        return (yield from self._link_kind(dev)) == "igloonet"

    def _provider(self, addr: int, dev) -> Generator:
        """(provider, driver) of a net_device."""
        if (yield from self._is_igloonet(addr, dev)):
            return "igloo", "igloonet"
        parent = dev.dev.parent.address
        if not parent:
            # A software device: loopback, tunnel, bridge, ...
            return "kernel", (yield from self._link_kind(dev))
        parent = yield from self._read_struct(parent, "device")
        if parent is None:
            return "unknown", None
        driver = yield from self._read_struct(parent.driver.address, "device_driver")
        if driver is not None:
            driver = yield from plugins.mem.read_str(driver.name.address, required=True)
        bus = yield from self._read_struct(parent.bus.address, "bus_type")
        if bus is not None:
            bus = yield from plugins.mem.read_str(bus.name.address, required=True)
        elif parent.bus.address:
            return "unknown", driver or None
        return "qemu" if bus in QEMU_BUSES else "kernel", driver or None

    def _describe_interface(self, addr: int, dev) -> Generator:
        name = plugins.kffi.ffi.string(dev.name).decode("latin-1")
        provider, driver = yield from self._provider(addr, dev)
        mac = None
        if int(dev.addr_len) == 6:
            mac = yield from plugins.mem.read_bytes(dev.dev_addr.address, 6, required=True)
        configured = name in self._configured
        return {
            "name": name,
            "provider": provider,
            "ifindex": int(dev.ifindex),
            "mac": ":".join(f"{b:02x}" for b in mac) if mac else None,
            "driver": driver,
            "carrier": not int(dev.state) & (1 << LINK_STATE_NOCARRIER),
            "configured": configured,
            "name_taken": configured and provider not in ("igloo", "unknown"),
        }

    def _list_interfaces(self) -> Generator:
        """
        Walk the initial network namespace's device list in guest memory.
        Returns (interfaces, whether the walk reached the end of the list).
        """
        ffi = plugins.kffi.ffi
        link = ffi.get_type("net_device").fields["dev_list"].offset
        found = []
        addr = yield from self.lookup_netdev("lo")
        dev = yield from self._read_struct(addr, "net_device")
        if dev is None:
            return found, False
        # The list is a ring through every device and its head in struct net.
        head = dev.nd_net.net.address + ffi.get_type("net").fields["dev_base_head"].offset
        first = node = addr + link
        for _ in range(MAX_INTERFACES):
            if node != head:
                dev = yield from self._read_struct(node - link, "net_device")
                if dev is None:
                    return found, False
                found.append((yield from self._describe_interface(node - link, dev)))
                node = dev.dev_list.next.address
            else:
                head_node = yield from self._read_struct(head, "list_head")
                if head_node is None:
                    return found, False
                node = head_node.next.address
            if node == first:
                return found, True
        return found, False

    def _interfaces_report_handler(self) -> Iterator[bool]:
        """Write interfaces.yaml. A failure costs the report, never the run."""
        try:
            interfaces, complete = yield from self._list_interfaces()
            if not interfaces:
                raise RuntimeError("could not read the guest's interface list")
            present = {i["name"] for i in interfaces}
            report = {
                "complete": complete,
                "interfaces": sorted(interfaces, key=lambda i: i["ifindex"]),
                "configured_but_absent": [n for n in self._configured if n not in present],
            }
            if report != self._last_report:
                path = os.path.join(self.get_arg("outdir"), INTERFACES_YAML)
                with open(path + ".tmp", "w") as f:
                    yaml.safe_dump(report, f, sort_keys=False)
                os.replace(path + ".tmp", path)
                self._last_report = report
        except Exception as e:
            log = self.logger.debug if self._report_failed else self.logger.warning
            self._report_failed = True
            log(f"Could not update {INTERFACES_YAML}: {type(e).__name__}: {e}")
        return False

    def _name_taken_message(self, name: str) -> str:
        """Why a configured netdev is not Penguin's, and what to change."""
        msg = (f"netdev '{name}' was not created: the guest already has an interface with "
               f"that name, and the firmware will use that one.")
        if not re.fullmatch(r"eth\d+", name):
            return msg
        # The kernel names QEMU's NICs eth0, eth1, ... before igloo.ko loads.
        conf = self.get_arg("conf")
        core = conf.get("core") or {}
        if core.get("network") or (conf.get("network") or {}).get("external"):
            return msg + " It is probably the NIC that core.network or network.external adds."
        if re.search(r"-(netdev|nic|net)\b", core.get("extra_qemu_args") or ""):
            return msg + " It is probably a NIC that core.extra_qemu_args adds."
        return msg + (" It is probably QEMU's default NIC, which has NAT and DHCP even with "
                      "core.network off. To get Penguin's interface instead, set "
                      "core.extra_qemu_args: \"-nic none\"; the guest then has no working network.")

    def _netdevs_interrupt_handler(self) -> Iterator[bool]:
        """
        Process pending network device registrations and queued packet sends.
        """
        # Process pending network device registrations. Generator-style like _uprobe_interrupt_handler.
        # Processes each pending (name, backing_class) and attempts kernel registration.
        if not self._pending_netdevs:
            return False

        pending = self._pending_netdevs[:]

        while pending:
            name = pending.pop(0)
            yield from self._register_netdevs([name])
            self._pending_netdevs.remove(name)

        # The driver reports new devices itself; this is for drivers that don't.
        plugins.portal.queue_interrupt("interfaces_report")

        # No more pending registrations or packets
        return False

    def set_netdev_state(self, name: str, up: bool) -> Generator[PortalCmd, Optional[int], Optional[bool]]:
        """
        Set the state (up/down) of a network device.
        Returns True if successful, False otherwise.
        """
        buf = name.encode("latin-1", errors="ignore") + b"\0"
        requested_state = 1 if up else 0
        result = yield PortalCmd(hop.HYPER_OP_SET_NETDEV_STATE, 0, requested_state, None, buf)
        if result == requested_state:
            self.logger.debug(f"Netdev '{name}' state set to {requested_state}")
            return True
        else:
            self.logger.error(f"Failed to set netdev '{name}' state to {requested_state}")
            return False

    def get_netdev_state(self, name: str) -> Generator[PortalCmd, Optional[int], Optional[bool]]:
        """
        Get the state (up/down) of a network device.
        Returns True if up, False if down, or None if not found.
        """
        buf = name.encode("latin-1", errors="ignore") + b"\0"
        result = yield PortalCmd(hop.HYPER_OP_GET_NETDEV_STATE, 0, len(buf), None, buf)
        if result is None:
            self.logger.error(f"Failed to get state for netdev '{name}'")
            return None
        state = bool(result)
        self.logger.debug(f"Netdev '{name}' state is {'up' if state else 'down'}")
        return state

    # Interface families that userspace creates at runtime: bridges (brctl
    # addbr / ip link add type bridge), bonds (ip link add type bond), and VLANs
    # (vconfig add / ip link add link ... type vlan, including dotted
    # sub-interfaces like eth0.100). penguin must NOT auto-create a stub netdev
    # for these from a scraped conf/neigh/sysfs path: the firmware creates the
    # real device itself, and a pre-existing igloonet stub makes that creation
    # fail (EEXIST). Worse, because the stub is a plain Ethernet device with no
    # bridge/bond semantics, every subsequent management ioctl on it
    # (brctl addif/setfd/stp, bond enslave, hwaddr set) returns EOPNOTSUPP, so
    # the firmware's L2 topology never comes up. Not pre-creating the stub does
    # mean the scraped conf/<dev>/... sysctl pseudofile is not served while the
    # device is absent -- the kernel only creates the per-device conf/<dev>/
    # directory when the device registers, and on kernels < 5.0 penguin won't
    # fabricate that parent directory for a device that doesn't exist yet -- but
    # once the firmware creates the real device the kernel serves those sysctls
    # itself, which is what the firmware actually needs. A device explicitly
    # listed in the `netdevs` config is unaffected (that path calls
    # register_netdev directly, not through here), which is the escape hatch for
    # a target that genuinely needs a pre-created stub.
    RUNTIME_CREATED_IFACE = re.compile(r"^(?:br|bridge|bond|vlan)\d|^br-")

    def _is_runtime_created_iface(self, iface: str) -> bool:
        # Dotted VLAN sub-interface, e.g. eth0.100 / eth0.1
        if "." in iface:
            return True
        return bool(self.RUNTIME_CREATED_IFACE.match(iface))

    def ensure_netdev_from_path(self, filepath: str):
        """
        Analyzes a normalized pseudofile path and extracts the network interface name.
        """
        if not filepath:
            return

        patterns = [
            # Matches /proc/sys/net/ipv4/conf/br0/...
            # and     /proc/sys/net/ipv6/neigh/eth0/...
            r"^/proc/sys/net/ipv[46]/(?:conf|neigh)/([^/]+)(?:/|$)",

            # Matches /sys/class/net/ra1/...
            r"^/sys/class/net/([^/]+)(?:/|$)",

            # Matches /sys/devices/virtual/net/br0/...
            r"^/sys/devices/virtual/net/([^/]+)(?:/|$)"
        ]

        for pattern in patterns:
            match = re.search(pattern, filepath)
            if match:
                iface = match.group(1)

                # Check against the centralized validation standard
                if self.VALID_IFACE_PATTERN.match(iface):
                    if iface not in ("all", "default", "lo"):
                        # Don't pre-create devices the firmware builds itself
                        # (bridges/bonds/VLANs); doing so breaks their creation
                        # and management. See RUNTIME_CREATED_IFACE.
                        if self._is_runtime_created_iface(iface):
                            self.logger.debug(
                                f"Not auto-registering runtime-created netdev '{iface}' "
                                f"referenced by {filepath}; firmware will create it")
                        elif iface not in self._netdev_classes and iface not in self._pending_netdevs:
                            self.logger.debug(f"Auto-registering missing netdev '{iface}' referenced by {filepath}")
                            self.register_netdev(iface, exist_ok=True)

                # Stop searching patterns once a directory match is found,
                # even if the interface name was invalid (like .placeholder)
                return
