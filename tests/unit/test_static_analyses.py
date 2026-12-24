import tempfile
import types
import unittest
from pathlib import Path

from penguin.init_plugin import InitContext
from penguin.plugin_manager import _import_plugin_classes

REPO_ROOT = Path(__file__).resolve().parents[2]
PseudofileFinder = dict(
    _import_plugin_classes(str(REPO_ROOT / "pyplugins/init/pseudofile_finder.py"))
)["PseudofileFinder"]
PseudofilesTailored = dict(
    _import_plugin_classes(str(REPO_ROOT / "pyplugins/init/pseudofile_patches.py"))
)["PseudofilesTailored"]
InterfaceFinder = dict(
    _import_plugin_classes(str(REPO_ROOT / "pyplugins/init/interface_finder.py"))
)["InterfaceFinder"]
NetdevsTailored = dict(
    _import_plugin_classes(str(REPO_ROOT / "pyplugins/init/netdevs.py"))
)["NetdevsTailored"]
EnvFinder = dict(
    _import_plugin_classes(str(REPO_ROOT / "pyplugins/init/env_finder.py"))
)["EnvFinder"]
LibrarySymbols = dict(
    _import_plugin_classes(str(REPO_ROOT / "pyplugins/init/library_symbols.py"))
)["LibrarySymbols"]


def make_plugin(cls, extracted_dir):
    """Instantiate an init plugin against an extracted-fs dir, without the
    plugin manager (enough for exercising its cached analyses)."""
    plugin = cls.__new__(cls)
    plugin.ctx = InitContext(
        fs_archive=Path(extracted_dir, "unused.tar.gz"),
        extracted_fs=extracted_dir,
        proj_dir=extracted_dir,
        static_dir=Path(extracted_dir, "static"),
        patch_dir=Path(extracted_dir, "static_patches"),
    )
    return plugin


class TestPseudofileFinder(unittest.TestCase):
    def test_does_not_model_proc_sys_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, "script.sh").write_text(
                "cat /proc/sys\n"
                "cat /proc/sys/\n"
                "cat /proc/sys/kernel/hostname\n"
                "cat /proc/vendor_knob\n"
            )

            result = make_plugin(PseudofileFinder, tmpdir).pseudofiles

        self.assertNotIn("/proc/sys", result["proc"])
        self.assertNotIn("/proc/sys/kernel/hostname", result["proc"])
        self.assertIn("/proc/vendor_knob", result["proc"])

    def test_does_not_model_static_dev_convenience_paths(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, "script.sh").write_text(
                "ls /dev/pts/\n"
                "ls /dev/fd/\n"
                "ls /dev/shm/\n"
                "cat /dev/vendor_knob\n"
            )

            result = make_plugin(PseudofileFinder, tmpdir).pseudofiles

        self.assertNotIn("/dev/pts", result["dev"])
        self.assertNotIn("/dev/pts/.placeholder", result["dev"])
        self.assertNotIn("/dev/fd", result["dev"])
        self.assertNotIn("/dev/fd/.placeholder", result["dev"])
        self.assertNotIn("/dev/shm", result["dev"])
        self.assertIn("/dev/vendor_knob", result["dev"])

    def test_drops_glued_paths_under_critical_devices(self):
        """penguin#830: a greedy scrape glues strings into a path nested under
        /dev/null; modeling it recreates /dev/null as a directory. Drop it."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Mimic packed binary strings with no separators between them.
            Path(tmpdir, "blob.bin").write_bytes(
                b"/dev/null/dev/ptmx/dev/ptsSSH_FX_OKhmac\x00"
                b"/dev/watchdog\x00"
                b"/dev/vendor_knob\x00"
            )

            result = make_plugin(PseudofileFinder, tmpdir).pseudofiles

        # Nothing under or equal to /dev/null may be modeled.
        self.assertFalse(
            [d for d in result["dev"] if d.startswith("/dev/null")],
            result["dev"],
        )
        # Real custom devices survive.
        self.assertIn("/dev/vendor_knob", result["dev"])

    def test_drops_children_of_leaf_device_nodes(self):
        """Any /dev/<leaf>/child forces <leaf> to become a directory, clobbering
        a real device node - not just /dev/null. Only known /dev directories may
        contain children."""
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, "script.sh").write_text(
                "echo x > /dev/null/x\n"
                "cat /dev/ttyS0/garbage\n"
                "cat /dev/watchdog/foo\n"
                "dd of=/dev/mtdblock0/bar\n"
                "cat /dev/net/tun\n"          # legit: /dev/net is a directory
                "cat /dev/vendor_knob\n"      # legit: single-component leaf
            )

            result = make_plugin(PseudofileFinder, tmpdir).pseudofiles

        for bad in ("/dev/null/x", "/dev/ttyS0/garbage", "/dev/watchdog/foo",
                    "/dev/mtdblock0/bar"):
            self.assertNotIn(bad, result["dev"])
        self.assertIn("/dev/net/tun", result["dev"])
        self.assertIn("/dev/vendor_knob", result["dev"])

    def test_drops_well_known_and_block_devices(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, "script.sh").write_text(
                "cat /dev/rtc0\n"
                "cat /dev/watchdog0\n"
                "dd if=/dev/sda1\n"
                "dd if=/dev/mmcblk0p1\n"
                "cat /dev/fb0\n"
                "logger -f /dev/log\n"
                "cat /dev/vendor_knob\n"
            )

            result = make_plugin(PseudofileFinder, tmpdir).pseudofiles

        for dev in ("/dev/rtc0", "/dev/watchdog0", "/dev/sda1",
                    "/dev/mmcblk0p1", "/dev/fb0", "/dev/log"):
            self.assertNotIn(dev, result["dev"])
        self.assertIn("/dev/vendor_knob", result["dev"])

    def test_drops_per_process_directories(self):
        """/proc/<pid>, /proc/self and the "PID" of usage text are one rule."""
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, "script.sh").write_text("".join(
                f"cat /proc/{d}\ncat /proc/{d}/ns/net\ncat /proc/{d}/vendor_file\n"
                for d in ("0", "1", "123", "4194304", "self", "PID")
            ))

            result = make_plugin(PseudofileFinder, tmpdir).pseudofiles

        self.assertEqual(result["proc"], [])

    def test_keeps_names_that_only_look_like_a_pid(self):
        """The kernel reads only digits with no leading zero as a pid."""
        keep = ["/proc/007/x", "/proc/100base/speed", "/proc/1_x", "/proc/3g",
                "/proc/802_11/x", "/proc/selftest/x", "/proc/vendor/1/knob"]
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, "script.sh").write_text("\n".join(keep))
            finder = make_plugin(PseudofileFinder, tmpdir)
            result = finder.pseudofiles

        self.assertEqual(result["proc"], keep)
        # str.isdigit() is true for these, but they are not pids.
        self.assertTrue(finder._modelable_proc("\u0661/x"))
        self.assertTrue(finder._modelable_proc("\u00b2/x"))

    def test_drops_binfmt_misc_mount_children(self):
        """penguin#830: a scraped sysctl under the binfmt_misc fs mount crashes
        register_sysctl() on old kernels; never model children of fs mounts."""
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, "blob.bin").write_bytes(
                b"/proc/sys/fs/binfmt_misc/WSLInterop/signal\x00"
                b"/proc/vendor_knob\x00"
            )

            result = make_plugin(PseudofileFinder, tmpdir).pseudofiles

        self.assertFalse(
            [p for p in result["proc"] if "binfmt_misc" in p],
            result["proc"],
        )
        self.assertIn("/proc/vendor_knob", result["proc"])

    def test_drops_glued_sysctls(self):
        """penguin#830: greedy scrapes glue trailing bytes onto real sysctls
        (hostname->hostname2006). Drop the mid-component extensions, keep real
        (even novel vendor) sysctls."""
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, "blob.bin").write_bytes(
                b"/proc/sys/kernel/hostname2006\x00"
                b"/proc/sys/net/core/somaxconnabi\x00"
                b"/proc/sys/net/ipv6flush\x00"
                b"/proc/sys/net/vendor_knob\x00"   # real novel sysctl - keep
            )

            result = make_plugin(PseudofileFinder, tmpdir).pseudofiles

        self.assertNotIn("/proc/sys/kernel/hostname2006", result["proc"])
        self.assertNotIn("/proc/sys/net/core/somaxconnabi", result["proc"])
        self.assertNotIn("/proc/sys/net/ipv6flush", result["proc"])
        self.assertIn("/proc/sys/net/vendor_knob", result["proc"])

    def test_drops_per_interface_conf_sysctls(self):
        """The kernel provides net/ipv[46]/conf|neigh/<iface>/* for every real
        interface; never model them (any iface name, incl. unexpanded vars)."""
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, "rc.net").write_text(
                "echo 1 > /proc/sys/net/ipv4/conf/br0/forwarding\n"
                "echo 0 > /proc/sys/net/ipv4/conf/wan/rp_filter\n"
                "echo 1 > /proc/sys/net/ipv6/conf/lan/disable_ipv6\n"
                "echo 0 > /proc/sys/net/ipv4/neigh/eth1/retrans_time\n"
                "cat /proc/sys/net/vendor_knob\n"
            )

            result = make_plugin(PseudofileFinder, tmpdir).pseudofiles

        self.assertFalse(
            [p for p in result["proc"]
             if "/conf/" in p or "/neigh/" in p],
            result["proc"],
        )
        self.assertIn("/proc/sys/net/vendor_knob", result["proc"])


class TestPseudofilesTailored(unittest.TestCase):
    def test_never_models_critical_node_children(self):
        """Backstop: even if a bad path reaches the patcher, it must not model a
        critical device or a child under one."""
        plugin = PseudofilesTailored.__new__(PseudofilesTailored)
        plugin.plugins = types.SimpleNamespace(
            PseudofileFinder=types.SimpleNamespace(
                pseudofiles={
                    "dev": [
                        "/dev/null",
                        "/dev/null/dev/ptmx",
                        "/dev/vendor_knob",
                    ],
                    "proc": [],
                }
            )
        )

        out = plugin.patch(ctx=None)
        modeled = set(out["pseudofiles"])
        self.assertNotIn("/dev/null", modeled)
        self.assertFalse([p for p in modeled if p.startswith("/dev/null/")])
        self.assertIn("/dev/vendor_knob", modeled)


class TestInterfaceFinder(unittest.TestCase):
    def test_excludes_command_keywords_and_placeholders(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, "script.sh").write_text(
                "ifconfig interface [up|down]\n"   # 'interface' is a doc placeholder
                "ip link set eth0 up\n"            # 'set' is a sub-command keyword
                "ifconfig eth0 up\n"               # eth0 is real
            )

            result = make_plugin(InterfaceFinder, tmpdir).interfaces or {}

        found = set(result.get("commands", []))
        self.assertNotIn("interface", found)
        self.assertNotIn("set", found)
        self.assertIn("eth0", found)

    def test_drops_named_bridges_and_veth(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, "script.sh").write_text(
                "ifconfig br-lan up\n"     # bridge, created by the guest - drop
                "ifconfig veth0 up\n"      # container veth - drop
                "ifconfig eth0 up\n"
            )

            result = make_plugin(InterfaceFinder, tmpdir).interfaces or {}

        found = set(result.get("commands", []))
        self.assertEqual(found, {"eth0"})

    def test_captures_device_after_ip_subcommand(self):
        """`ip link set eth0 up` must surface eth0, not the 'set' keyword."""
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, "script.sh").write_text(
                "ip link set eth0 up\n"
                "ip addr show wlan1\n"
            )

            result = make_plugin(InterfaceFinder, tmpdir).interfaces or {}

        found = set(result.get("commands", []))
        self.assertIn("eth0", found)
        self.assertIn("wlan1", found)
        self.assertNotIn("set", found)
        self.assertNotIn("show", found)

    def _commands(self, text):
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, "script.sh").write_text(text)
            result = make_plugin(InterfaceFinder, tmpdir).interfaces or {}
        return set(result.get("commands", []))

    # Words that usage/help text puts right after a network command.
    HELP_WORDS = [
        "Specify", "bonding_masters", "command", "endpoints", "failed", "for",
        "get", "implies", "inet6", "list", "must", "net", "option", "options",
        "parms", "remove", "replace", "restore", "results", "save", "subnet",
        "summary", "table", "together",
    ]

    def test_keep_iface_rejects_help_text_words(self):
        plugin = make_plugin(InterfaceFinder, "/nonexistent")
        for word in self.HELP_WORDS:
            self.assertFalse(plugin._keep_iface(word), word)

    def test_keep_iface_name_rules(self):
        plugin = make_plugin(InterfaceFinder, "/nonexistent")
        for name in ["eth0", "wlan0-1", "adm0", "ra0", "eth10", "lo", "lan-1"]:
            self.assertTrue(plugin._keep_iface(name), name)
        # Linux rules: at most 15 chars, no '/', no whitespace, not '.'/'..'.
        for name in ["l2tp", "vpn", "ppp", "pppoe"]:
            self.assertFalse(plugin._keep_iface(name), name)
        for name in ["", ".", "..", "eth0/1", "eth 0", "eth0\t",
                     "abcdefghijklmn01", "1234", "atm0_", "eth0-"]:
            self.assertFalse(plugin._keep_iface(name), repr(name))

    def test_help_text_yields_no_interfaces(self):
        text = "".join(f"ifconfig {w} x\nip route {w} x\nifup {w}\n"
                       for w in self.HELP_WORDS)
        text += "Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n"
        text += "ifconfig must be given an interface\n"
        self.assertEqual(self._commands(text), set())

    def test_ip_dev_later_on_line(self):
        found = self._commands(
            "ip addr add 10.0.0.1/24 dev eth1\n"
            "ip route add default via 10.0.0.254 dev wan0\n"
            "ip -6 addr add fd00::1/64 dev br-lan\n"
            "route add default dev ppp0\n"
        )
        # br-lan and ppp0 are created at runtime (brctl/pppd): not collected.
        self.assertEqual(found, {"eth1", "wan0"})

    def test_brctl_port_and_vconfig_parent(self):
        """Ports and VLAN parents must pre-exist; bridges/VLANs are made by the guest."""
        found = self._commands(
            "brctl addbr br0\n"
            "brctl addif br0 eth2\n"
            "vconfig add eth3 5\n"
            "iwpriv ra0 set SSID=test\n"
            "ip link set dev adm0 up\n"
        )
        self.assertEqual(found, {"eth2", "eth3", "ra0", "adm0"})

    def test_command_name_needs_word_boundary(self):
        found = self._commands("skip addr add eth5\nbypass -i eth6\n")
        self.assertEqual(found, set())

    # ---- Example corpus: invented, generic init-script / config snippets ----

    def _scan(self, files):
        """Run the finder over {relpath: text}; return (commands, sysfs) sets."""
        with tempfile.TemporaryDirectory() as tmpdir:
            for rel, text in files.items():
                path = Path(tmpdir, rel)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            result = make_plugin(InterfaceFinder, tmpdir).interfaces or {}
        return set(result.get("commands", [])), set(result.get("sysfs", []))

    # (line, expected command-context interfaces). Each line is scanned on its
    # own so an expectation can't be satisfied by a neighbouring line.
    POSITIVE_LINES = [
        # ifconfig, across common interface-name families
        ("ifconfig eth0 192.168.1.1 netmask 255.255.255.0 up", {"eth0"}),
        ("ifconfig eth1 0.0.0.0 promisc up", {"eth1"}),
        ("ifconfig wl0 up", {"wl0"}),
        ("ifconfig wlan0 down", {"wlan0"}),
        ("ifconfig ra0 up", {"ra0"}),
        ("ifconfig usb0 10.42.0.1 up", {"usb0"}),
        ("ifconfig rmnet0 up", {"rmnet0"}),
        ("ifconfig rmnet_data0 up", {"rmnet_data0"}),
        ("ifconfig eth10 up", {"eth10"}),
        ("ifconfig wlan0-1 up", {"wlan0-1"}),
        ("ifconfig eth0 hw ether 02:00:00:00:00:01", {"eth0"}),
        ("ifconfig eth0 inet6 add fd00::1/64", {"eth0"}),
        ("    ifconfig eth2 up  # indented, trailing comment", {"eth2"}),
        ("[ -n \"$x\" ] && ifconfig eth3 up || true", {"eth3"}),
        ('system("ifconfig eth4 up");', {"eth4"}),
        # VLAN sub-interface and alias: the parent is what must pre-exist
        ("ifconfig eth0.2 up", {"eth0"}),
        ("ifconfig eth0:1 10.0.0.1 netmask 255.255.255.0", {"eth0"}),
        # quoted literal names
        ('ifconfig "eth1" up', {"eth1"}),
        ("ifconfig 'wlan1' down", {"wlan1"}),
        ('ip link set "eth2" up', {"eth2"}),
        ('ip addr add 10.0.0.1/24 dev "eth5"', {"eth5"}),
        # ip link / ip addr
        ("ip link set eth0 up", {"eth0"}),
        ("ip link set dev wlan0 down", {"wlan0"}),
        ("ip link set eth1 master br0", {"eth1"}),
        ("ip link set dev eth1 address 02:00:00:00:00:02", {"eth1"}),
        ("ip link set eth0.2 up", {"eth0"}),
        ("ip -4 addr flush dev eth0", {"eth0"}),
        ("ip addr flush eth2", {"eth2"}),
        ("ip address show dev usb0", {"usb0"}),
        ("ip -o link show wlan1", {"wlan1"}),
        ("ip addr add 192.168.1.1/24 brd + dev eth3", {"eth3"}),
        ("ip -6 addr add fd00::1/64 dev eth0", {"eth0"}),
        ("ip -6 route add default via fe80::1 dev wwan0", {"wwan0"}),
        ("ip neigh flush dev eth4", {"eth4"}),
        ("ip addr del 10.0.0.1/24 dev eth1", {"eth1"}),
        # ip route / neigh / legacy route
        ("ip route add 10.0.0.0/8 via 192.168.1.254 dev eth1", {"eth1"}),
        ("ip route add default dev wwan0 metric 10", {"wwan0"}),
        ("route add -net 10.0.0.0 netmask 255.0.0.0 dev eth1", {"eth1"}),
        # brctl / vconfig / wireless tools
        ("brctl addif br0 eth0", {"eth0"}),
        ("brctl addif br-lan wl0.1", {"wl0"}),
        ("vconfig add eth0 2", {"eth0"}),
        ("iwconfig wlan0 essid testnet", {"wlan0"}),
        ("iwconfig wlan2 mode master", {"wlan2"}),
        ("iwpriv ra0 set SSID=testnet", {"ra0"}),
        ("iwpriv wlan1 set Channel=6", {"wlan1"}),
        ("iwpriv wifi0 getCountry", {"wifi0"}),
        # runtime-created device on the line, hardware parent kept
        ("ifconfig eth0.5 up", {"eth0"}),
        ("ip addr add 10.5.0.1/24 dev eth0.5", {"eth0"}),
        ("ip link set dev eth1 master br0", {"eth1"}),
        ("brctl addif br-lan eth2", {"eth2"}),
        # ifup/ifdown, ethtool
        ("ifup eth0", {"eth0"}),
        ("ifdown wlan0", {"wlan0"}),
        ("ifup lan", {"lan"}),
        ("ethtool eth0", {"eth0"}),
        # names that only look odd: collected because the context is a command
        ("ip link set dev adm0 up", {"adm0"}),
        # tc / bridge: `dev X` later on the line, like ip/route
        ("tc qdisc add dev eth0 root handle 1: htb default 10", {"eth0"}),
        ("tc filter add dev eth1 parent 1: protocol ip u32 match ip dst 10.0.0.1/32 flowid 1:10", {"eth1"}),
        ("bridge link set dev eth7 learning off", {"eth7"}),
        ("bridge vlan add dev eth2 vid 10 pvid untagged", {"eth2"}),
        # iw dev, wl -i
        ("iw dev wlan1 set type monitor", {"wlan1"}),
        ("iw dev wlan0 interface add mon0 type monitor", {"wlan0"}),
        ("wl -i eth5 radio on", {"eth5"}),
        ("wl -i wl0.1 ssid testnet", {"wl0"}),
        # DHCP clients
        ("udhcpc -i eth6 -p /var/run/udhcpc.pid", {"eth6"}),
        ("udhcpc -b -i wan0 -s /etc/udhcpc.script", {"wan0"}),
        ("udhcpc -i eth1 -p /var/run/udhcpc.pid", {"eth1"}),
        ("dhclient eth1", {"eth1"}),
        ("dhclient -v -6 eth2", {"eth2"}),
        # VLAN/macvlan parent from `ip link add ... link <parent>`
        ("ip link add link eth0 name eth0.10 type vlan id 10", {"eth0"}),
        ("ip link add eth3.20 link eth3 type vlan id 20", {"eth3"}),
        ("ip link add name mv0 link eth4 type macvlan mode bridge", {"eth4"}),
        # iproute2 abbreviations
        ("ip a s eth15", {"eth15"}),
        ("ip addr sh dev eth14", {"eth14"}),
        ("ip l set eth16 up", {"eth16"}),
        ("ip -4 a f dev eth13", {"eth13"}),
        ("ip li set dev wlan3 down", {"wlan3"}),
        # nvram defaults / ini-style keys
        ("wan_ifname=eth1", {"eth1"}),
        ("lan_ifnames=eth0 eth2 wl0", {"eth0", "eth2", "wl0"}),
        ('nvram set lan_ifnames="eth0 eth3"', {"eth0", "eth3"}),
        ("wl0_ifname = eth4", {"eth4"}),
        ("wan_ifnames='eth5'", {"eth5"}),
        ("lan_ifnames=vlan1 eth1 eth2", {"eth1", "eth2"}),     # vlan1: guest-made
        ("wan0_ifname=eth0.2", {"eth0"}),                     # dotted: parent
    ]

    def test_positive_example_lines(self):
        for line, expected in self.POSITIVE_LINES:
            with self.subTest(line=line):
                found, _ = self._scan({"etc/init.d/S40network": line + "\n"})
                self.assertEqual(found, expected)

    # Lines that must yield nothing: no interface, an interface created by the
    # script itself, a non-device operand, or a non-interface token.
    NEGATIVE_LINES = [
        # variable-substituted names are not resolved (see PR text)
        "ifconfig $LAN_IF up",
        "ifconfig ${WAN} up",
        'ifconfig "$LAN_IF" 192.168.1.1 up',
        'ifconfig "${WAN_IF}" down',
        "ip link set $IF up",
        'ip link set "$WAN_IF" up',
        "ip addr add $LAN_IP/24 dev $LAN_IF",
        "brctl addif br0 $port",
        "vconfig add $ETH 2",
        'ifconfig "$(nvram get lan_ifname)" up',
        "ifconfig `cat /tmp/wan_if` up",
        # interfaces the script creates itself
        "ifconfig br0 192.168.0.1 up",
        "ifconfig br-lan up",
        "ifconfig vlan1 up",
        "ifconfig ppp0 mtu 1492",
        "ifconfig bond0 up",
        "ifconfig tun0 10.8.0.1 pointopoint 10.8.0.2",
        "ifconfig tap0 up",
        "ip -6 route add default via fe80::1 dev ppp0",
        "ip neigh flush dev br0",
        "route add default dev ppp0",
        "ip addr add 192.168.1.1/24 dev br0",
        "ip route add 10.1.0.0/16 dev tun0 table 100",
        "ip link set dev vlan1 up",
        "ifconfig wg0 up",
        "ip link set gre1 up",
        "tc qdisc add dev ifb0 root",
        "ip link set imq0 up",
        "ifconfig pppoe-wan up",
        "ip link set dev bond-mgmt up",
        "ifconfig bridge0 up",
        "wlanconfig ath0 create wlandev wifi0",
        "ifconfig l2tp0 up",
        "ip link set l2tp-wan up",
        "ifconfig vpn0 up",
        "ip link set dev sit0 up",
        "ip addr add fd00::1/64 dev ip6tnl0",
        "ip link set ip6gre1 up",
        "ifconfig gretap0 up",
        "ip link set erspan0 down",
        "ifconfig ipip1 up",
        "ip route add 10.9.0.0/16 dev vti1",
        "ip link set ip_vti0 down",
        "ip link set ip6_vti0 down",
        "ifconfig tunl0 down",
        "brctl addbr br0",
        "ip link add br0 type bridge",
        "vconfig rem eth0.2",
        "brctl delif br0 eth3",
        # bare commands and non-device operands
        "ifconfig",
        "ifconfig -a",
        "ip link show",
        "ip addr show",
        "ip route del default",
        "ip rule add from 10.0.0.0/8 table 100",
        "route del default",
        "brctl stp br0 off",
        "brctl setfd br0 0",
        "vconfig set_name_type DEV_PLUS_VID_NO_PAD",
        "netstat -r",
        "ss -i",
        # addresses, MACs, versions, hex, file names after a command word
        "ip -6 addr add fd00::1/64",
        "ip -6 addr add 2001:db8::10/64",
        "ip -6 route add fd00:1::/64 via fe80::1",
        "route add -net 10.0.0.0 netmask 255.0.0.0 gw 192.168.1.1",
        "route add fd00 gw 192.168.1.1",
        "ip addr add 10.0.0.1/24",
        "ip neigh add 192.168.1.20 lladdr 02:00:00:00:00:03",
        "ifconfig 2001:db8::1",
        "ifconfig 00:11:22:33:44:55",
        "ifconfig 0x1f up",
        "ifconfig v1.2.3",
        "ifconfig libnet.so.1",
        "ifconfig config.txt",
        "ifconfig: version 1.60",
        "ifconfig: partition0 not found",
        # usage / help text
        "Usage: ifconfig [-a] [-v] [-s] <interface> [[<AF>] <address>]",
        "Usage: ip link set { dev DEVICE | group DEVGROUP } [ up | down ]",
        "       ip route { add | del | change } ROUTE dev NAME",
        "brctl addif <bridge> <device>\tadd interface to bridge",
        "vconfig add [interface-name] [vlan_id]",
        "iwpriv usage: iwpriv interface [private-command [private-arguments]]",
        "udhcpc: -i,--interface IFACE  Interface to use (default eth0)",
        # runtime-created names in the new contexts are still dropped
        "tc qdisc add dev imq0 root",
        "tc qdisc add dev ppp0 root handle 1: htb",
        "bridge link set dev br0 mcast_flood off",
        "bridge vlan add dev vlan2 vid 2",
        "iw dev tap0 set type monitor",
        "wl -i br0 ssid testnet",
        "udhcpc -i br0 -s /etc/udhcpc.script",
        "udhcpc -i ppp0",
        "dhclient tun0",
        "ip link add link vlan1 name vlan1.5 type vlan id 5",
        "ip link add br0 type bridge",
        "ip link add dummy0 type dummy",
        "ip l add veth0 type veth peer name veth1",
        "lan_ifname=br0",
        'lan_ifnames="br0 vlan1 ppp0"',
        "wan_ifname=pppoe-wan",
        # non-device operands and unresolved values in the new contexts
        "iw phy0 info",
        "iw phy phy0 interface add mon0 type monitor",
        "iw reg set US",
        "ip -6 a add fd00::1/64",
        "ip a add 10.0.0.1/24",
        "wan_ifname=$WAN_IF",
        'snprintf(buf, sizeof(buf), "%s_ifname=%s", prefix, name);',
        "lan_ifnames=",
        "dhclient -pf /var/run/dhclient.pid",
        "Usage: wl [-a|i <adapter>] <command> [args]",
        "udhcpc --interface=IFACE --script=PROG",
        # command names embedded in longer words
        "zip addr list",
        "etc dev eth9",
        "nowl -i eth10",
        "xudhcpc -i eth11",
        "myifconfig eth7 up",
        "chip link set eth8 up",
    ]

    def test_negative_example_lines(self):
        for line in self.NEGATIVE_LINES:
            with self.subTest(line=line):
                found, sysfs = self._scan({"etc/init.d/S40network": line + "\n"})
                self.assertEqual(found, set())
                self.assertEqual(sysfs, set())

    # Text that never mentions a network command: storage/partition names and
    # other prefix+digit words must not leak in from anywhere (#999's open
    # question on a bare-string scan).
    NON_NETWORK_TEXT = (
        "mount -t ext4 /dev/sda1 /mnt/data\n"
        "mount -t jffs2 /dev/mtdblock3 /overlay\n"
        "dev:    size   erasesize  name\n"
        'mtd0: 00040000 00010000 "bootloader"\n'
        "mtd_write write /tmp/fw.bin partition0\n"
        "echo partition0 > /tmp/active_slot\n"
        "fsck /dev/mmcblk0p2\n"
        "insmod adm0_switch.ko\n"
        "Version 2.6.36 build 0x1f3c\n"
        "inet6 addr: fe80::1/64 Scope:Link\n"
        "HWaddr 00:11:22:33:44:55\n"
        "ipv6_enable=1\n"
        "wan_proto=dhcp\n"
        "lan_ipaddr=192.168.1.1\n"
    )

    def test_non_network_text_yields_nothing(self):
        found, sysfs = self._scan({"etc/init.d/rcS": self.NON_NETWORK_TEXT,
                                   "etc/default.cfg": self.NON_NETWORK_TEXT})
        self.assertEqual(found, set())
        self.assertEqual(sysfs, set())

    def test_keep_iface_on_prefix_digit_words(self):
        """The shape filter alone can't tell these apart from interfaces; only
        the command context keeps them out. Pin that, so a future bare-string
        scan is known to need a prefix allowlist."""
        plugin = make_plugin(InterfaceFinder, "/nonexistent")
        for word in ["partition0", "sda1", "mtd0", "mmcblk0", "adm0"]:
            self.assertTrue(plugin._keep_iface(word), word)
        for word in ["fd00::1", "02:00:00:00:00:01", "2.6.36", "0x1f",
                     "inet6", "ipv6", "$LAN_IF", "${WAN}"]:
            self.assertFalse(plugin._keep_iface(word), word)

    def test_sysfs_examples(self):
        _, sysfs = self._scan({"etc/init.d/S41sysfs": (
            "cat /sys/class/net/eth0/address\n"
            "cat /sys/class/net/wlan0/operstate\n"
            "cat /sys/class/net/wlan0-1/operstate\n"
            "echo 1 > /sys/class/net/br-lan/bridge/multicast_snooping\n"
            "[ -d /sys/class/net/eth0.2 ] || vconfig add eth0 2\n"
            "cat /sys/class/net/lo/carrier\n"
            "echo +bond0 > /sys/class/net/bonding_masters\n"
            "ls /sys/class/net/$IF/\n"
            'snprintf(path, sizeof(path), "/sys/class/net/%s/carrier", ifname);\n'
            "ls /sys/class/net/\n"
        )})
        # eth0.2 is cut at the '.', which yields its parent eth0; br-lan is a
        # bridge (runtime-created) and bonding_masters is not a device.
        self.assertEqual(sysfs, {"eth0", "wlan0", "wlan0-1", "lo"})

    def test_init_script_example(self):
        """A whole generic network init script, mixing every context."""
        script = """#!/bin/sh
# Generic network bring-up (invented example)
LAN_IF=br0
WAN_IF=eth1

ifconfig lo 127.0.0.1 up
brctl addbr $LAN_IF
brctl addif $LAN_IF eth0
brctl addif $LAN_IF wlan0
vconfig add eth0 3
ifconfig eth0.3 up
ifconfig $LAN_IF 192.168.1.1 netmask 255.255.255.0 up
ip -6 addr add fd00::1/64 dev $LAN_IF
iwpriv ra0 set AuthMode=WPA2PSK
udhcpc -i $WAN_IF -s /usr/share/udhcpc/default.script &
ip route add default via 10.0.0.1 dev eth1
echo 1 > /proc/sys/net/ipv4/ip_forward
"""
        found, sysfs = self._scan({"etc/init.d/S40network": script})
        # lo is too short for the command capture; it always exists anyway.
        self.assertEqual(found, {"eth0", "wlan0", "ra0", "eth1"})
        self.assertEqual(sysfs, set())

    def _scan_bytes(self, data):
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, "bin").mkdir()
            Path(tmpdir, "bin", "netd").write_bytes(data)
            result = make_plugin(InterfaceFinder, tmpdir).interfaces or {}
        return set(result.get("commands", [])), set(result.get("sysfs", []))

    def test_dev_does_not_span_binary_strings(self):
        """An `ip `/`route ` in one NUL-terminated string must not pair with a
        `dev X` in a later string."""
        for data in [
            b"\0ip prio 100\0\0class add dev eth7\0",
            b"\0route \0x\0 dev mtd3\0",
            b"\0skip ip \0%s\0\0some text\0 dev cpu0\0",
            b"ip " + b"x" * 200 + b" dev eth9\n",   # too far on one line
        ]:
            with self.subTest(data=data[:40]):
                self.assertEqual(self._scan_bytes(data), (set(), set()))
        # Within one string it is still found.
        found, _ = self._scan_bytes(b"\0ip addr add 10.0.0.1/24 dev eth6\0")
        self.assertEqual(found, {"eth6"})
        found, _ = self._scan_bytes(b"\0ip prio 100\0tc class add dev eth7\0")
        self.assertEqual(found, {"eth7"})

    def test_no_match_across_newline(self):
        for text in [
            "ip route add default dev\neth28\n",
            "ifconfig\nwlan9x=1\n",
            "ip addr show\nusb0_mode=1\n",
            "brctl addif br0\neth3\n",
            "iwpriv\nra1 set x\n",
        ]:
            with self.subTest(text=text):
                self.assertEqual(self._commands(text), set())

    def test_runtime_created_dropped_parent_kept(self):
        found = self._commands(
            "ip addr add 192.168.1.1/24 dev br0\n"
            "route add default dev ppp0\n"
            "ip route add 10.1.0.0/16 dev tun0\n"
            "vconfig add eth0 1\n"
            "ip link set dev vlan1 up\n"
            "ifconfig eth0.5 up\n"
            "ip addr add 10.5.0.1/24 dev eth1.5\n"
            "brctl addif br0 eth2\n"
        )
        self.assertEqual(found, {"eth0", "eth1", "eth2"})

    # Contexts that name an interface but are not scanned today. Listed so the
    # gap is visible; a change that starts collecting one fails the test below
    # for that line, which should then move to POSITIVE_LINES.
    NOT_COLLECTED_YET = [
        ("dnsmasq --interface=eth1 --dhcp-range=192.168.1.100,192.168.1.200", {"eth1"}),
        ("interface=eth2", {"eth2"}),                      # dnsmasq.conf
        ("interface=wlan0\nbridge=br0\nssid=testnet", {"wlan0"}),  # hostapd.conf
        ("echo 1 > /proc/sys/net/ipv4/conf/eth0/proxy_arp", {"eth0"}),
        ("echo 0 > /proc/sys/net/ipv6/conf/eth1/disable_ipv6", {"eth1"}),
        ("route add default gw 192.168.1.1 eth0", {"eth0"}),
        ("ethtool -s eth1 speed 100 duplex full", {"eth1"}),
        ("pppd plugin rp-pppoe.so nic-eth1 persist", {"eth1"}),
        # Left out on purpose: deletion is mostly cleanup of devices the guest
        # created itself, so a stub for the name would collide with its create.
        # (`ip link del dev X` is still found by the `dev X` pattern.)
        ("ip link delete eth2", {"eth2"}),
        # Bare strings are only collected with the opt-in bare scan.
        ("\"eth1\"", {"eth1"}),
    ]

    def test_not_collected_yet(self):
        for line, expected in self.NOT_COLLECTED_YET:
            with self.subTest(line=line):
                found, sysfs = self._scan({"etc/config/net": line + "\n"})
                self.assertFalse(expected & (found | sysfs))

    def test_new_contexts_do_not_cross_lines_or_strings(self):
        for text in [
            "udhcpc -i\neth6\n",
            "udhcpc -b\n-i eth6\n",
            "wl -i\neth5 radio on\n",
            "iw dev\nwlan1 set type monitor\n",
            "dhclient\neth1\n",
            "tc qdisc add dev\neth0 root\n",
            "bridge link set dev\neth7\n",
            "ip link add link\neth1 name x\n",
            "ip a s\neth15\n",
            "wan_ifname=\neth0\n",
        ]:
            with self.subTest(text=text):
                self.assertEqual(self._commands(text), set())
        # An nvram list ends at the line end.
        self.assertEqual(self._commands("lan_ifnames=eth0\neth1 eth2\n"), {"eth0"})
        for data in [
            b"\0udhcpc -b\0-i eth3\0",
            b"\0tc qdisc add\0 dev eth4\0",
            b"\0wl -i\0eth5\0",
            b"\0dhclient\0eth6\0",
        ]:
            with self.subTest(data=data):
                self.assertEqual(self._scan_bytes(data), (set(), set()))
        found, _ = self._scan_bytes(b"\0lan_ifnames=eth0\0eth1\0wan_ifname=eth2\0")
        self.assertEqual(found, {"eth0", "eth2"})

    # ---- Opt-in bare-name scan (SCAN_BARE_NAMES / netdev_bare_scan) ----

    BARE_BLOB = (
        b"\x7fELF\0\0junk\0eth1\0eth2\0ra0\0"   # adjacent NUL-terminated strings
        b"%s: ioctl failed\0rai0\0wifi0\0adm0\0"
        b'cfg = "enp3s0"; alt = \'eno1\'\0'
    )
    BARE_EXPECTED = {"eth1", "eth2", "ra0", "rai0", "wifi0", "adm0", "enp3s0", "eno1"}

    # Delimited strings the bare scan must still ignore.
    BARE_NEGATIVE = (
        b"\0br0\0br-lan\0vlan1\0ppp0\0tun0\0tap0\0bond0\0wg0\0"  # runtime-created
        b"\0wl0\0wlan0\0usb0\0"            # not a hardware-driver prefix in the hybrid
        b"\0eth0_\0eth0-\0eth0.5\0eth0:1\0"   # trailing _/-, VLAN, alias
        b"\0eth1234\0eth\0eth%d\0"             # too many digits, no digit, format
        b"\0partition0\0sda1\0mtd0\0mmcblk0\0"  # storage names
        b"\0eth\n3\0\0eth4\nx\0"               # across a newline
        b"\0xeth5\0eth6x\0"                      # not the whole string
        b"use eth7 for wan\n"                     # whitespace-delimited prose
    )

    def _bare(self, data, options=None, attr=None):
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, "bin").mkdir()
            Path(tmpdir, "bin", "netd").write_bytes(data)
            plugin = make_plugin(InterfaceFinder, tmpdir)
            if options is not None:
                plugin.ctx.options.update(options)
            if attr is not None:
                plugin.SCAN_BARE_NAMES = attr
            result = plugin.interfaces or {}
        return set(result.get("strings", [])), set(result.get("commands", []))

    def test_bare_scan_off_by_default(self):
        self.assertFalse(InterfaceFinder.SCAN_BARE_NAMES)
        strings, commands = self._bare(self.BARE_BLOB)
        self.assertEqual((strings, commands), (set(), set()))
        for off in [False, "false", "0", 0]:
            with self.subTest(off=off):
                self.assertEqual(self._bare(self.BARE_BLOB, {"netdev_bare_scan": off})[0], set())

    def test_bare_scan_on(self):
        for kwargs in [{"options": {"netdev_bare_scan": True}},
                       {"options": {"netdev_bare_scan": "true"}},
                       {"attr": True}]:
            with self.subTest(**kwargs):
                strings, commands = self._bare(self.BARE_BLOB, **kwargs)
                self.assertEqual(strings, self.BARE_EXPECTED)
                self.assertEqual(commands, set())
        # The option overrides the class attribute.
        self.assertEqual(self._bare(self.BARE_BLOB, {"netdev_bare_scan": False}, attr=True)[0], set())

    def test_bare_scan_filters(self):
        strings, _ = self._bare(self.BARE_NEGATIVE, {"netdev_bare_scan": True})
        self.assertEqual(strings, set())

    def test_bare_scan_quoted_config_value(self):
        strings, _ = self._bare(b'option device "eth3"\nport=\'adm1\'\nname="br0"\n',
                                {"netdev_bare_scan": True})
        self.assertEqual(strings, {"eth3", "adm1"})

    def test_bare_scan_feeds_netdevs_patch(self):
        """NetdevsTailored merges every source, so bare names reach the config."""
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, "netd").write_bytes(b"\0adm0\0")
            Path(tmpdir, "rc").write_text("ifconfig eth1 up\n")
            finder = make_plugin(InterfaceFinder, tmpdir)
            finder.ctx.options["netdev_bare_scan"] = True
            tailored = NetdevsTailored.__new__(NetdevsTailored)
            tailored.plugins = types.SimpleNamespace(InterfaceFinder=finder)
            self.assertEqual(tailored.patch(finder.ctx), {"netdevs": ["adm0", "eth1"]})


class TestEnvFinder(unittest.TestCase):
    def _run(self, tmpdir):
        plugin = make_plugin(EnvFinder, tmpdir)
        plugin.plugins = types.SimpleNamespace(
            InitFinder=types.SimpleNamespace(inits=[])
        )
        return plugin.env

    def test_ignores_well_known_kernel_params(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # The finder captures the first KEY= that follows a /proc/cmdline
            # reference on a line, so give each key its own reference.
            Path(tmpdir, "rcS").write_text(
                "grep /proc/cmdline root=/dev/mtdblock1\n"
                "grep /proc/cmdline console=ttyS0\n"
                "grep /proc/cmdline vendor_mode=fast\n"
            )

            env = self._run(tmpdir)

        # Standard kernel params must not be surfaced as discovered knobs...
        self.assertNotIn("root", env)
        self.assertNotIn("console", env)
        # ...but a real vendor-specific knob still is.
        self.assertIn("vendor_mode", env)


class TestLibrarySymbolsNvram(unittest.TestCase):
    def test_rejects_pointer_walk_garbage(self):
        """When the NVRAM pointer walk runs off the table it reads toolchain
        banners and control-char keys - reject those, keep real defaults."""
        plausible = LibrarySymbols._plausible_nvram
        # real defaults survive
        self.assertTrue(plausible("ASUS_EULA", "0"))
        self.assertTrue(plausible("wl0_ssid", "ASUS"))
        self.assertTrue(plausible("_hidden", ""))
        # garbage from over-walking the table
        self.assertFalse(plausible("*nvram", "GCC: (Buildroot 2012.02) 4.5.3"))
        self.assertFalse(plausible("-1", "aeabi"))
        self.assertFalse(plausible(".swap", "x"))
        self.assertFalse(plausible("{", "x"))
        self.assertFalse(plausible("\x057-A", "A0"))
        self.assertFalse(plausible("\x17", "A0"))
        # real-looking key paired with a toolchain-banner value is still bogus
        self.assertFalse(plausible("enabled", "GCC: (Buildroot 2012.02) 4.5.3"))


if __name__ == "__main__":
    unittest.main()
