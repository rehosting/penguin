from penguin import Plugin, plugins, getColoredLogger
from typing import Optional, List, Iterator, Generator, Set, Dict, Type
from hyper.portal import PortalCmd
from hyper.consts import HYPER_OP as hop
import re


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
        # name -> net_device pointer, of those a snapshot this run booted from
        # holds (see hyper/restore.py)
        self._restored_netdevs = {}
        self._exist_ok = {}  # name -> bool

        self._netdev_ops = self._build_netdev_ops_lookup()
        plugins.portal.register_interrupt_handler(
            "netdevs", self._netdevs_interrupt_handler)

        netdevs = self.get_arg("conf").get("netdevs", [])
        for nd in netdevs:
            self.register_netdev(nd)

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

            if name in self._restored_netdevs:
                # The guest has it: set it up again, which rebinds its ops.
                result = self._restored_netdevs.pop(name)
                self._netdev_structs[name] = result
                yield from self._net_setup(name, result)
                continue

            buf = name.encode("latin-1", errors="ignore").ljust(16, b"\0")  # Pad to 16 bytes for kernel compatibility

            # Pass flag_size in the 'size' parameter (which maps to mem_region->header.size in C)
            result = yield PortalCmd(hop.HYPER_OP_REGISTER_NETDEV, 0, flag_size, None, buf)
            is_up = yield from self.set_netdev_state(name, True)
            if not is_up:
                self.logger.error(f"Failed to set netdev '{name}' UP state")

            if result == 0 or result is None:
                if self._exist_ok.get(name, False) or self._exist_ok.get("*", False):
                    result = yield from self.lookup_netdev(name)
                    if result == 0 or result is None:
                        self.logger.error(f"Failed to register or look up '{name}'")
                        return
                else:
                    self.logger.info(f"Failed to register netdev '{name}' (kernel returned 0)")
                    return
            self._netdev_structs[name] = result
            yield from self._net_setup(name, result)

    def save_state(self):
        """The net devices the guest holds."""
        return {"netdevs": self._netdev_structs} if self._netdev_structs else None

    def load_state(self, data) -> None:
        self._restored_netdevs = dict(data.get("netdevs", {}))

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
