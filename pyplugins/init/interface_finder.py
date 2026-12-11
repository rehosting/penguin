"""
Identify network interfaces referenced in the filesystem.
"""

import re

from penguin.init_plugin import InitPlugin, cached_analysis
from penguin.static_analyses import FileSystemHelper


class InterfaceFinder(InitPlugin):
    """
    Identify network interfaces in the filesystem.
    """

    # Linux interface names are capped at IFNAMSIZ-1 chars; anything longer is a
    # glued/runaway scrape, not a real device name.
    IFNAMSIZ: int = 15

    # The command-argument scrape captures the token after `ifconfig`/`ip link`
    # etc. in any string, so help/usage text yields unbounded English garbage
    # ("Specify", "command", "together", "bonding_masters", "afstats", ...). A
    # denylist can't enumerate English; instead allowlist by interface-name
    # shape. Real names start with a letter and contain a digit (eth0, vlan1,
    # enp0s25, and underscore-segmented driver names like rmnet_mhi0,
    # pcie_mhi0, sipa_dummy0); English words don't contain digits.
    # The name must also end in a letter or digit: a trailing '_' or '-' is a
    # cut-off scrape (`atm0_`), not a name.
    NETDEV_SHAPE = re.compile(r"^[a-z][a-z0-9_.\-]*\d(?:[a-z0-9_.\-]*[a-z0-9])?$")

    # Hyphenated names without a digit (lan-1 style uplinks). Named bridges and
    # bonds (br-lan, bond-mgmt) are runtime-created and rejected below.
    NETDEV_NAMED = re.compile(r"^(?:lan|wan)-[a-z0-9_]*[a-z0-9]$")

    # Families userspace creates at runtime (brctl addbr, ip link add type
    # bridge|bond|vlan|veth, vconfig, pppd, openvpn/tun, wireguard, tunnels,
    # ifb/imq shapers, l2tp/vpn) and container scaffolding. Kernel fallback
    # tunnels (tunl0, sit0, ip6tnl0, gre0, gretap0, erspan0, ip_vti0, ...) are
    # registered by the tunnel module itself when it loads. These come out of the
    # `netdevs` config as pre-created stubs, which skips the guard in
    # pyplugins/apis/net.py (RUNTIME_CREATED_IFACE): the firmware's own create
    # then fails with EEXIST, and bridge/bond ioctls on the stub fail. Dotted
    # VLAN sub-interfaces (eth0.2) are rejected too; their parent is kept.
    RUNTIME_CREATED = re.compile(
        r"^(?:(?:br|bridge|vlan)\d|br-|bond|ppp|tun|tap|wg|gre|ifb|imq"
        r"|l2tp|vpn|sit|ip6tnl|ip6gre|erspan|ip6erspan|ipip|vti|ip_vti|ip6_vti"
        r"|veth|docker|virbr)"
    )

    # Genuinely standalone interface names with no digit (not NIC prefixes like
    # eth/wlan/br, whose numbered forms already match the shape rule).
    NETDEV_BARE: set[str] = {
        "lo", "et", "lan", "wan", "dsl",
        "lte", "wwan", "sta", "mesh",
    }

    # Network words that *do* match the shape rule (trailing digit) but are not
    # interfaces.
    NETDEV_DENY: set[str] = {"inet", "inet6", "ipv4", "ipv6", "ipv4cfg", "ipv6cfg"}

    def _keep_iface(self, iface: str) -> bool:
        """Whether a scraped token is a plausible real interface name."""
        iface = str(iface)
        if not iface or len(iface) > self.IFNAMSIZ:
            return False
        if iface.isnumeric() or iface in self.NETDEV_DENY:
            return False
        if "." in iface or self.RUNTIME_CREATED.match(iface):
            return False
        if iface in self.NETDEV_BARE:
            return True
        return bool(self.NETDEV_SHAPE.match(iface) or self.NETDEV_NAMED.match(iface))

    @cached_analysis
    def interfaces(self) -> dict[str, list[str]] | None:
        """
        Find network interfaces using sysfs and command references.

        :return: Dict of interfaces found via sysfs and commands.
        """
        extract_dir = str(self.ctx.extracted_fs)

        # Find all network interfaces in the filesystem
        # '-' is allowed so named bridges (/sys/class/net/br-lan/...) aren't cut to 'br'.
        pattern = re.compile(r"/sys/class/net/([a-zA-Z0-9_-]+)", re.MULTILINE)
        sys_net_ifaces = FileSystemHelper.find_regex(pattern, extract_dir).keys()

        # Filter out scaffolding/placeholder/glued names
        sys_net_ifaces = [i for i in sys_net_ifaces if self._keep_iface(i)]

        # Now search for references to standard network commands: ifconfig, ip, brctl
        # We'll use these to identify interfaces
        interfaces = set()

        # Look for patterns that match network interface names in the context of commands
        # An optional opening quote is skipped so `ifconfig "eth1" up` yields eth1.
        # The quotes are written as \x22/\x27 because find_regex hands the pattern
        # to ripgrep inside a single-quoted shell argument.
        interface_regex = r"[\x22\x27]?([a-zA-Z0-9][a-zA-Z0-9_-]{2,15})"

        # Each pattern anchors on a word boundary so a command name embedded in
        # another word ("skip addr", "pass -i") doesn't start a match.
        # Separators are [ \t], not \s, so a match never runs onto the next line
        # (`... dev\neth28` must not yield eth28).
        ifconfig_matches = re.compile(rf"\bifconfig[ \t]+{interface_regex}")
        # iproute2: `ip [opts] link|addr set|show|list|flush [dev] <name>`. Match
        # the OBJECT and COMMAND so the capture lands on the interface name, not
        # the sub-command keyword ('set' in `ip link set eth0`). add/del/replace
        # and the route/neigh/rule objects take an address or selector there
        # (`ip -6 addr add fd00::1/64 ...` would yield 'fd00'), so they are left
        # to the `dev <name>` pattern below.
        ip_link_matches = re.compile(
            rf"\bip[ \t]+(?:-[^\s\x00]+[ \t]+)*(?:addr|address|link)[ \t]+"
            rf"(?:set|show|list|flush)?[ \t]*(?:dev[ \t]+)?{interface_regex}"
        )
        # `ip|route ... dev <name>` anywhere later on the same line, e.g.
        # `ip addr add 10.0.0.1/24 dev eth0`, `route add default dev eth0`.
        # The gap stops at NUL and is bounded, so in a binary it can't pair an
        # `ip ` in one string with a `dev X` in a later one.
        ip_dev_matches = re.compile(
            rf"\b(?:ip|route)[ \t]+[^\n\x00]{{0,120}}?\bdev[ \t]+{interface_regex}"
        )
        ifup_down_matches = re.compile(rf"\bif(?:up|down)[ \t]+{interface_regex}")
        ethtool_matches = re.compile(rf"\bethtool[ \t]+{interface_regex}")
        # No `route add|del <X>` pattern: in net-tools `route` that operand is the
        # target (default, -net, an address), and it also fires inside
        # `ip -6 route add fd00:1::/64 ...` yielding 'fd00'. Devices on route
        # lines come from the `dev <name>` pattern above.
        iwconfig_matches = re.compile(rf"\biw(?:config|priv)[ \t]+{interface_regex}")
        netstat_matches = re.compile(rf"\bnetstat[ \t]+-r[ \t]+{interface_regex}")
        ss_matches = re.compile(rf"\bss[ \t]+-i[ \t]+{interface_regex}")
        # Interfaces the firmware expects to exist already: the port in
        # `brctl addif <bridge> <port>` and the parent in `vconfig add <parent> <id>`.
        # (The bridge and VLAN devices themselves are created by the firmware.)
        brctl_port_matches = re.compile(rf"\bbrctl[ \t]+addif[ \t]+[^\s\x00]+[ \t]+{interface_regex}")
        vconfig_matches = re.compile(rf"\bvconfig[ \t]+add[ \t]+{interface_regex}")

        # Aggregate all patterns
        patterns = [
            ifconfig_matches, ip_link_matches, ip_dev_matches, ifup_down_matches,
            ethtool_matches, iwconfig_matches, netstat_matches,
            ss_matches, brctl_port_matches, vconfig_matches,
        ]

        for p in patterns:
            interfaces.update(FileSystemHelper.find_regex(p, extract_dir).keys())

        # Drop command keywords, placeholders, and glued/oversized captures.
        interfaces = [iface for iface in interfaces if self._keep_iface(iface)]

        result = {}
        if len(sys_net_ifaces):
            result["sysfs"] = list(sys_net_ifaces)

        if len(interfaces):
            result["commands"] = list(interfaces)

        if len(result):
            return result

    def static_result(self) -> dict[str, list[str]] | None:
        return self.interfaces
