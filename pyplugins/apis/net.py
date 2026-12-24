from penguin import Plugin, plugins, getColoredLogger
from typing import Optional, List, Iterator, Generator, Set, Dict, Type
from hyper.portal import PortalCmd
from hyper.consts import HYPER_OP as hop
import os
import re

import yaml

from penguin.guest_nics import RUNTIME_CREATED_IFACE, plan_renames, rename_steps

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

        conf = self.get_arg("conf")
        declared = conf.get("interfaces") or {}
        self._mips = str((conf.get("core") or {}).get("arch") or "").startswith("mips")
        self._configured = {*(conf.get("netdevs") or []), *declared}
        # Who provides which interface (penguin.guest_nics). None: leave the
        # guest's interfaces as they are, because it is a restored snapshot.
        self._table = self.get_arg("interface_table")
        self._plan_pending = self._table is not None
        self._problems = {}  # interface name -> why it is not as planned
        if self._table is None:
            netdevs = [n for n in dict.fromkeys([*(conf.get("netdevs") or []), *declared])
                       if n not in declared or declared[n]["provider"] == "igloo"]
        else:
            netdevs = [i.name for i in self._table if i.provider == "igloo"]
        for nd in netdevs:
            self.register_netdev(nd)
        if self._plan_pending:
            plugins.portal.queue_interrupt("netdevs")

        # interfaces.yaml: written in the first portal window, which is before
        # the firmware's init, and again after every change the driver reports.
        # Never at shutdown, so a crashed or killed run still has it.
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
                # Another driver's device may have the name. Leave that one as
                # it is: no UP, no setup().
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
        provider, driver = "unknown", None
        if dev is not None:
            provider, driver = yield from self._provider(existing, dev)
        if provider != "igloo":
            self._not_ours(name, provider, driver)
        elif exist_ok:
            return existing
        else:
            self.logger.info(f"netdev '{name}' already exists and is Penguin's")
        return None

    def _problem(self, name: str, why: str) -> None:
        """An interface that is not as the config asks: warn, and keep it for
        interfaces.yaml."""
        self._problems[name] = why
        self.logger.warning(why)

    def _not_ours(self, name: str, provider: str, driver: Optional[str]) -> None:
        """Say that ``name``, which Penguin was to create, is someone else's."""
        if name in self._netdev_instances or "*" in self._netdev_instances:
            self._problem(name, f"netdev '{name}' is not Penguin's device: not running its "
                                "plugin's setup()")
        elif provider == "qemu":
            # As planned: a QEMU NIC keeps its name unless the config says otherwise.
            self.logger.info(f"netdev '{name}' is QEMU's NIC")
        elif not (self._exist_ok.get(name, False) or self._exist_ok.get("*", False)):
            self._problem(name, f"netdev '{name}' was not created: the guest kernel already has an "
                                f"interface with that name (driver: {driver or 'unknown'}), and the "
                                "firmware will use that one")

    # --- the interface plan ------------------------------------------------- #
    def _rename(self, addr: int, new: str) -> Generator:
        """Rename a net_device. Returns whether it worked."""
        kffi = plugins.kffi
        if (yield from kffi.call("rtnl_lock")) is None:
            return False
        try:
            err = yield from kffi.call("dev_change_name", addr, new.encode("latin-1") + b"\0")
        finally:
            yield from kffi.call("rtnl_unlock")
        return err == 0

    def _apply_renames(self) -> Generator:
        """
        Give QEMU's NICs their planned names. This runs in the first portal
        window: after the kernel named them, before Penguin creates its own
        interfaces and before any firmware code runs.
        """
        found, _ = yield from self._list_interfaces()
        renames = plan_renames(self._table, [
            (row["name"], row["mac"], movable) for _, movable, row in found])
        addrs = {row["name"]: addr for addr, _, row in found}
        for cur, new in rename_steps(renames, addrs):
            if not (yield from self._rename(addrs[cur], new)):
                self._problem(cur, f"could not rename interface '{cur}' to '{new}'")
                return
            addrs[new] = addrs.pop(cur)
        for cur, new in renames.items():
            self.logger.info(f"Renamed interface '{cur}' to '{new}'")

    def _check_plan(self) -> Generator:
        """Record what the interface table promised and the guest doesn't have."""
        found, complete = yield from self._list_interfaces()
        rows = [row for _, _, row in found]
        providers = {row["name"]: row["provider"] for row in rows}
        by_mac = {row["mac"]: row["name"] for row in rows if row["provider"] == "qemu"}
        for want in self._table:
            if not want.explicit or want.name in self._problems:
                continue
            if want.provider == "igloo":
                if providers.get(want.name) != "igloo":
                    self._problem(want.name, f"interface '{want.name}' is not Penguin's as configured")
            elif want.mac not in by_mac:
                self._problem(want.name, f"interface '{want.name}' does not exist: the guest has no "
                                         f"interface for QEMU's NIC '{want.nic}' (MAC {want.mac}). "
                                         + self._why_no_interface(want.nic))
            elif by_mac[want.mac] != want.name:
                self._problem(want.name, f"QEMU's NIC '{want.nic}' is '{by_mac[want.mac]}', not "
                                         f"'{want.name}' as configured")
        self._check_missing_nics(rows, complete)

    def _check_missing_nics(self, rows: List[dict], complete: bool) -> None:
        """Report the QEMU NICs that have no interface in the guest, also those
        nobody gave a name."""
        nics = [want for want in self._table if want.provider == "qemu"]
        present = {row["mac"] for row in rows if row["provider"] in ("qemu", "unknown")}
        missing = [want for want in nics if want.mac not in present
                   and want.nic not in self._problems and want.name not in self._problems]
        if missing and (not complete or present - {want.mac for want in nics}):
            # One of them may be there: we could not read all interfaces, or a
            # NIC has another MAC than planned.
            self.logger.info("Cannot tell whether the guest has an interface for each of these QEMU NICs: "
                             f"{', '.join(want.nic for want in missing)}")
            return
        for want in missing:
            self._problem(want.nic, f"QEMU's NIC '{want.nic}' (MAC {want.mac}) has no interface in the guest. "
                                    + self._why_no_interface(want.nic))

    def _why_no_interface(self, nic: str) -> str:
        why = "The guest's kernel may have no driver for that NIC model"
        if not self._mips:
            return why
        why += ", or the NIC may be in a PCI slot without an interrupt line"
        if nic in ("user.0", "ext"):    # Penguin's own
            return why
        return why + (". Add it with '-netdev' and '-device virtio-net-pci', with addr=0x0b (or addr=0x0c "
                      "for a second one) in the '-device' option")

    # --- reading the guest's interfaces ------------------------------------- #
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
        return {
            "name": name,
            "provider": provider,
            "ifindex": int(dev.ifindex),
            "mac": ":".join(f"{b:02x}" for b in mac) if mac else None,
            "driver": driver,
            "carrier": not int(dev.state) & (1 << LINK_STATE_NOCARRIER),
            "configured": name in self._configured,
        }

    def _list_interfaces(self) -> Generator:
        """
        Walk the initial network namespace's device list in guest memory.
        Returns ([(address, whether it is a real or emulated device,
        description)], whether the walk reached the end of the list).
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
                row = yield from self._describe_interface(node - link, dev)
                found.append((node - link, bool(dev.dev.parent.address), row))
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
            found, complete = yield from self._list_interfaces()
            if not found:
                raise RuntimeError("could not read the guest's interface list")
            report = {
                "complete": complete,
                "problems": list(self._problems.values()),
                "interfaces": sorted((row for _, _, row in found), key=lambda i: i["ifindex"]),
            }
            if report != self._last_report:
                path = os.path.join(self.get_arg("outdir"), INTERFACES_YAML)
                with open(path + ".tmp", "w") as f:
                    yaml.safe_dump(report, f, sort_keys=False, width=1000)
                os.replace(path + ".tmp", path)
                self._last_report = report
        except Exception as e:
            log = self.logger.debug if self._report_failed else self.logger.warning
            self._report_failed = True
            log(f"Could not update {INTERFACES_YAML}: {type(e).__name__}: {e}")
        return False

    def _netdevs_interrupt_handler(self) -> Iterator[bool]:
        """
        Process pending network device registrations and queued packet sends.
        """
        # Process pending network device registrations. Generator-style like _uprobe_interrupt_handler.
        # Processes each pending (name, backing_class) and attempts kernel registration.
        check = self._plan_pending
        if check:
            self._plan_pending = False
            try:
                yield from self._apply_renames()
            except Exception as e:
                self._problem("", f"could not set up the guest's interface names: {type(e).__name__}: {e}")
        if not self._pending_netdevs and not check:
            return False

        # Don't try the names that other devices have: it can only fail.
        try:
            found, _ = yield from self._list_interfaces()
        except Exception as e:
            self.logger.debug(f"Could not list the guest's interfaces: {e}")
            found = []
        others = {row["name"]: row for _, _, row in found if row["provider"] in ("qemu", "kernel")}
        if check:
            # QEMU's NICs start up like Penguin's own, if the config names them.
            for name, row in others.items():
                if row["provider"] == "qemu" and name in self._configured:
                    yield from self.set_netdev_state(name, True)
        # This can run for two guest processes at once, so another run may have
        # registered a name since the copy was made.
        for name in self._pending_netdevs[:]:
            if name not in self._pending_netdevs:
                continue
            if name in others:
                self._not_ours(name, others[name]["provider"], others[name]["driver"])
            else:
                yield from self._register_netdevs([name])
            if name in self._pending_netdevs:
                self._pending_netdevs.remove(name)

        if check:
            try:
                yield from self._check_plan()
            except Exception as e:
                self.logger.warning(f"Could not check the guest's interfaces: {type(e).__name__}: {e}")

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
    # The names are in penguin.guest_nics.

    def _is_runtime_created_iface(self, iface: str) -> bool:
        return bool(RUNTIME_CREATED_IFACE.search(iface))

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
