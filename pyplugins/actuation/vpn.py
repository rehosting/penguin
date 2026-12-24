"""
VPN Plugin (vpn.py) for Penguin
===============================

This module provides the VPN plugin, which enables vsock-based VPN bridging between the emulated guest
and the host. It manages port mappings, source IP spoofing, and dynamic forwarding of guest network
services to the host.

Features
--------

- Launches and manages host-side VPN and vsock bridge processes.
- Handles port mappings from guest to host, including privileged ports and user-defined mappings.
- Supports source IP spoofing for guest services.
- Dynamically bridges guest network binds to the host and exposes them.
- Logs and tracks active network bridges and listeners.
- Maintains an ``endpoints.txt`` listing (one ``host -> guest`` line per bridge)
  and a ``guest_ip`` file in the output directory, regenerated as bridges are
  established.
- Cleans up VPN processes on exit.

Arguments
---------

- log (bool, optional): Enable logging of VPN traffic.
- pcap (bool, optional): Enable PCAP capture of VPN traffic.
- verbose (bool, optional): Enable verbose logging.
- IGLOO_VPN_PORT_MAPS (str, optional): Comma-separated port mapping rules.
    This variable allows explicit mapping of guest services to host ports. The format is:
        <proto>:<host_port>:<guest_ip>:<guest_port>
    For example:
        IGLOO_VPN_PORT_MAPS="TCP:80:192.168.0.1:80,udp:20002:192.168.0.1:20002"
    This maps TCP port 80 on the host to TCP port 80 on the guest at 192.168.0.1, and UDP port 20002 on the host to UDP port 20002 on the guest at 192.168.0.1.
    A mapped host port is reserved: no other service of that protocol is given it. A service that binds 0.0.0.0 is reachable
    through the map of each address, and on another host port for 0.0.0.0 itself unless that has a map too.
    If not provided as an argument, the plugin will look for it in the environment variables. If neither is set, default port mapping logic is used.
- spoof (dict, optional): Source IP spoofing configuration.
- conf (dict): Configuration dictionary for the emulation environment.

Plugin Interface
----------------

- Registers for the "on_bind" event to dynamically bridge guest network binds.
- Publishes "on_bind" events for other plugins to react to new host-exposed services.
- Writes bridge information to a CSV file in the output directory.
- Writes the host VPN's own messages to ``vpn_host.log`` there, and reports a host port it could not open.

Overall Purpose
---------------

The VPN plugin enables flexible, dynamic, and secure exposure of guest network services to the host,
supporting advanced features like port mapping and source IP spoofing, and integrates with the
Penguin plugin system for event-driven networking.
"""

import atexit
import os
import re
import socket
import subprocess
import tempfile
import jc
import threading
from contextlib import closing, suppress
from os import environ as env
from os import geteuid
from os.path import join

from typing import Dict, Optional
from pydantic import Field
from penguin import Plugin, plugins, PluginArgs
from penguin.defaults import static_dir
from penguin.common import ignoring_graceful_stop

running_vpns = []


def kill_vpn() -> None:
    """
    Kill all running VPN processes registered in running_vpns.
    """
    for p in running_vpns:
        # Tolerate a process already reaped by uninit(): atexit must not raise.
        try:
            p.kill()
            p.wait()
        except (ProcessLookupError, OSError):
            pass


def guest_cmd(cmd: str, timeout: float = 30.0, uds_path: str | None = None) -> subprocess.CompletedProcess:
    """
    Run a command in the guest using guesthopper.

    Bounded on both ends: ``--timeout 20`` caps the command guest-side, and the
    subprocess ``timeout`` caps the host-side wait, so a guest agent that is not
    up yet or has wedged can't block the caller forever (this runs during bridge
    setup). A timeout is surfaced as a failed run, not an exception, so callers
    take their normal error path.

    Args:
        cmd (str): Command to run in the guest.
        timeout (float): Max seconds to wait host-side.
        uds_path (str, optional): This run's vsock UDS path. Pass it: guest_cmd.py's
            auto-discovery refuses when several ``*vsocket*`` files exist under
            /tmp (e.g. ``<uds_path>_<port>`` listeners such as penguest_vsock).
    Returns:
        subprocess.CompletedProcess: Result of the command execution.
    """
    try:
        sock_args = ["--socket", str(uds_path)] if uds_path else []
        return subprocess.run(
            ["python3", "/igloo_static/guesthopper/guest_cmd.py", "--timeout", "20", *sock_args, cmd],
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as e:
        return subprocess.CompletedProcess(
            e.cmd, returncode=124, stdout=e.stdout or b"", stderr=b"guest_cmd timed out",
        )


atexit.register(kill_vpn)

BRIDGE_FILE = "vpn_bridges.csv"

# Convenience files describing how to reach the bridged services, regenerated
# from the current bridge set as bridges are established. (The actionable "get
# me into the guest" script, connect.sh, is generated separately by penguin_run
# from the run's serial-console details.)
ENDPOINTS_FILE = "endpoints.txt"
GUEST_IP_FILE = "guest_ip"

# What the host VPN prints. This one means that a bridge is not reachable.
HOST_VPN_LOG = "vpn_host.log"
_ANSI_STYLE = re.compile(r"\x1b\[[0-9;]*m")
_BIND_FAILED = re.compile(r"unable to bind external address \S*:(\d+)/(tcp|udp): (.*)")


def _sanitize_label(text) -> str:
    """Scrub a guest-controlled string for inclusion in generated files.

    Process names come straight from the guest (settable via
    prctl(PR_SET_NAME)) and may contain newlines or control characters, so
    anything outside printable ASCII is replaced before it reaches a generated
    file.
    """
    return "".join(c if 0x20 <= ord(c) <= 0x7E else "?" for c in str(text))


# Port maps built from an optional environment variable
# e.g., IGLOO_VPN_PORT_MAPS="TCP:80:192.168.0.1:80,udp:20002:192.168.0.1:20002"


class VPN(Plugin):
    class Args(PluginArgs):
        IGLOO_VPN_PORT_MAPS: Optional[str] = Field(
            default=None,
            description="Comma-separated guest->host port mapping rules in the form <proto>:<host_port>:<guest_ip>:<guest_port>. Falls back to the IGLOO_VPN_PORT_MAPS environment variable when unset.",
        )
        log: bool = Field(
            default=False, description="If true, enable logging of VPN traffic to the output directory."
        )
        pcap: bool = Field(
            default=False, description="If true, enable PCAP capture of VPN traffic."
        )
        spoof: Optional[Dict] = Field(
            default=None, description="Source IP spoofing configuration keyed by <proto>:<guest_ip>:<guest_port> with 'source' and 'dev' entries."
        )
        interfaces: Optional[Dict] = Field(
            default=None,
            description=(
                "Owned interfaces the VPN guest agent stands up as tap-backed userspace TCP/IP "
                "stacks, keyed by guest interface name with {host_ip, guest_ip, prefix} values "
                "(any omitted -> WAN defaults 203.0.113.1/203.0.113.2/24). A service routed to "
                "one of these (see 'routes'/'default_interface') genuinely ingresses on that "
                "interface so the firmware's netfilter 'INPUT -i <iface>' chain is exercised. "
                "Unset -> only the default loopback ('LAN') path exists (the historical behavior)."
            ),
        )
        routes: Optional[Dict] = Field(
            default=None,
            description=(
                "Interface routing matrix, keyed exactly like 'spoof' (<proto>:<guest_ip>:<guest_port>) "
                "-> an interface name from 'interfaces'. Independent of 'spoof': spoof picks the "
                "source IP, routes picks the ingress interface."
            ),
        )
        default_interface: Optional[str] = Field(
            default=None,
            description=(
                "Interface (a key of 'interfaces') used for binds with no matching 'routes' entry. "
                "Unset -> unrouted binds use the default loopback path."
            ),
        )

    event_pipe: Optional[int] = None  # write end of the host VPN's event pipe while it runs

    def __init__(self, panda) -> None:
        """
        Initialize the VPN plugin, set up vsock bridge, VPN process, and port mappings.

        Args:
            panda: The Panda emulation object.
        Raises:
            ValueError: If PANDA is not running with vsock support or port map parsing fails.
        """
        if "vhost-vsock" not in str(panda.panda_args) and "vhost-user-vsock" not in str(
            panda.panda_args
        ):
            raise ValueError("VsockVPN error: PANDA running without vsock")

        plugins.register(self, "on_bind")

        self.outdir = self.get_arg("outdir")

        if self.get_arg_bool("verbose"):
            self.logger.setLevel("DEBUG")

        # TODO: add option on whether or not to pass -o to host vpn
        self.launch_host_vpn(self.get_arg("CID"),
                             self.get_arg("socket_path"),
                             self.get_arg("uds_path"),
                             self.get_arg_bool("log"),
                             self.get_arg_bool("pcap"))

        port_maps = self.get_arg("IGLOO_VPN_PORT_MAPS")
        self.seen_ips = set()  # IPs we've seen
        self.wild_ips = set()  # (sock_type, port, procname) tuples
        # (proto, host_port) pairs we've mapped. Keyed by protocol so a TCP and
        # a UDP service may share a host port number.
        self.mapped_ports = set()
        self.active_listeners = set()  # (proto, port)
        # (sock_type, ip, guest_port) -> {procname, ipvn, host_port}; recorded so
        # bridges can be re-established on the same host ports after a snapshot
        # restore (the restored guest is already past its binds).
        self.bridges_made = {}
        self._restore_data = None

        # Check if we have CONTAINER_{IP,NAME} in env
        self.exposed_ip = env.get("CONTAINER_IP", "127.0.0.1")
        with open(f"{self.outdir}/ipaddr.txt", "w") as f:
            f.write(self.exposed_ip + "\n")
        # Bare IP convenience file (same content as ipaddr.txt, stable name for
        # humans/scripts).
        with open(join(self.outdir, GUEST_IP_FILE), "w") as f:
            f.write(self.exposed_ip + "\n")
        self.container_name = env.get("CONTAINER_NAME", None)

        self.has_perms = geteuid() == 0
        if not self.has_perms:
            self.has_perms = self._can_bind_privileged()

        """
        Fixed maps:
            Map[(sock_type, guest_ip, guest_port)] = host_port
        """
        self.fixed_maps = {}

        # We prioritize the value in our config value over the environment
        # variable
        if not port_maps and "IGLOO_VPN_PORT_MAPS" in env:
            port_maps = env["IGLOO_VPN_PORT_MAPS"]

        if port_maps:
            self._load_fixed_maps(port_maps)

        """
        Source IP spoofing. E.g.,
            spoof:
              "tcp:192.168.1.1:5678":
                source: 10.10.10.1
                dev: eth1
              "udp:192.168.1.1:12345":
                source: 10.10.10.1
                dev: eth1
        """
        self.spoof = self.get_arg("spoof")
        if self.spoof and not self.get_arg("conf")["core"]["guest_cmd"]:
            self.logger.error("guest_cmd is disabled!")
            raise ValueError("Source address spoofing requires guest_cmd to be enabled")

        """
        Owned interfaces + interface routing matrix. E.g.
            interfaces:
              wan0: { host_ip: 203.0.113.1, guest_ip: 203.0.113.2, prefix: 24 }
            default_interface: wan0      # or per-service via routes
            routes:
              "tcp:192.168.1.1:443": wan0
        Each declared interface is handed to the guest agent (via the
        IGLOO_OWN_IFACES env var -> --own-iface flags) which stands up a
        tap-backed stack on it. _do_bridge tags each event line with the chosen
        interface so the host side routes the forward through it.
        """
        self.interfaces = self.get_arg("interfaces") or {}
        self.routes = self.get_arg("routes") or {}
        self.default_interface = self.get_arg("default_interface")
        for key, name in self.routes.items():
            if name not in self.interfaces:
                raise ValueError(
                    f"vpn.routes['{key}'] references undeclared interface '{name}'"
                )
        if self.default_interface and self.default_interface not in self.interfaces:
            raise ValueError(
                f"vpn.default_interface '{self.default_interface}' is not in vpn.interfaces"
            )
        if self.interfaces:
            specs = []
            for name, spec in self.interfaces.items():
                spec = spec or {}
                host = spec.get("host_ip", "") or ""
                guest = spec.get("guest_ip", "") or ""
                prefix = spec.get("prefix", "")
                prefix = "" if prefix in (None, "") else str(prefix)
                specs.append(f"{name}:{host}/{guest}/{prefix}")
            conf = self.get_arg("conf")
            conf["env"]["IGLOO_OWN_IFACES"] = ";".join(specs)
            self.logger.info(f"VPN owning interfaces: {conf['env']['IGLOO_OWN_IFACES']}")

        self.port_map_lock = threading.Lock()
        self.lock = threading.Lock()

        with open(join(self.outdir, BRIDGE_FILE), "w") as f:
            f.write("procname,ipvn,domain,guest_ip,guest_port,host_port\n")

        # Create the (empty) endpoints listing up front so it always exists; it
        # is regenerated as bridges are established.
        self._write_endpoints()

        threading.Thread(target=self._follow_host_vpn, args=(self.host_vpn.stdout,), daemon=True).start()

        # Whenever NetBinds detects a bind, we'll set up bridges
        plugins.subscribe(plugins.NetBinds, "on_bind", self.on_bind)

    def _load_fixed_maps(self, port_maps: str) -> None:
        """
        Parse fixed port mappings (comma-separated <proto>:<host_port>:<guest_ip>:<guest_port>)
        into self.fixed_maps.

        A mapped concrete IP is also recorded in seen_ips, so a service that
        binds the wildcard is bridged onto that IP (and its fixed host port)
        even if nothing binds the IP itself. The wildcard is not a concrete IP:
        recording it would make on_bind re-bridge a 0.0.0.0 bind onto itself,
        claiming the same fixed host port twice.
        """
        for arg in port_maps.split(","):
            if m := re.search(r"(tcp|udp):(\d+):(.*):(\d+)", arg, re.IGNORECASE):
                sock_type = m[1].lower()
                host_port = int(m[2])
                guest_ip = m[3]
                guest_port = int(m[4])
                if guest_ip != "0.0.0.0":
                    self.seen_ips.add(guest_ip)
                self.fixed_maps[(sock_type, guest_ip, guest_port)] = host_port
            else:
                raise ValueError(f"Couldn't parse port map: {arg}")
        self.logger.info(f"VPN loaded fixed port assingments: {self.fixed_maps}")

    def _open_event_pipe(self, CID: int) -> str:
        """
        Create the named pipe the host VPN reads new bridges from.

        It must not be a regular file: the host VPN reads that again at once
        when it reaches the end, which kept one host CPU busy for the whole
        run. We hold the pipe open for reading too, so the host VPN never sees
        an end of file, and lines sent before it opens the pipe are kept.

        Args:
            CID (int): Context ID for vsock.
        Returns:
            str: Path of the pipe.
        """
        self.event_dir = tempfile.TemporaryDirectory(prefix=f"/tmp/vpn_events_{CID}_")
        path = join(self.event_dir.name, "events")
        os.mkfifo(path, 0o600)
        self.event_pipe = os.open(path, os.O_RDWR | os.O_NONBLOCK)
        return path

    def _send_event(self, line: str) -> None:
        """
        Tell the host VPN about a bridge. A line is written whole or not at
        all (it is far below PIPE_BUF); never blocks the run.

        Args:
            line (str): The CSV line, ending in a newline.
        """
        if self.event_pipe is None:
            return  # the host VPN was already stopped
        try:
            os.write(self.event_pipe, line.encode())
        except BlockingIOError:
            self.logger.error(f"Host VPN is not reading its events; no bridge for {line.strip()}")

    def launch_host_vpn(self, CID: int, socket_path: str, uds_path: str, log: bool = False, pcap: bool = False) -> None:
        '''
        Launch vhost-device-vsock and VPN on host.

        Args:
            CID (int): Context ID for vsock.
            socket_path (str): Path to the vsock socket.
            uds_path (str): Path to the Unix domain socket for QEMU.
            log (bool, optional): Enable logging of VPN traffic.
            pcap (bool, optional): Enable PCAP capture of VPN traffic.
        '''
        # Launch a process that listens on the file socket and forwards to the uds
        # which QEMU connects to.
        # Both helpers ignore the graceful-stop SIGUSR1 sent to the whole
        # process group, so they are still up when uninit() stops them and
        # waits for the VPN's logged packets to flush.
        self.host_vsock_bridge = subprocess.Popen(ignoring_graceful_stop(
            [
                "vhost-device-vsock",
                "--guest-cid",
                str(CID),
                "--socket",
                socket_path,
                "--uds-path",
                uds_path,
            ]
        ))
        # Register for atexit cleanup immediately: __init__ validations below
        # (spoof/routes) can raise *after* this spawn, and uninit() does not run
        # when __init__ fails, so without this the bridge would be orphaned.
        running_vpns.append(self.host_vsock_bridge)

        # Launch VPN on host as panda starts. Init in the guest will launch the VPN in the guest
        event_path = self._open_event_pipe(CID)
        host_vpn_cmd = [
            join(static_dir, "vpn/vpn.x86_64"),
            "host",
            "-e",
            event_path,
            "-c",
            str(CID),
            "-u",
            uds_path,
        ]
        if log:
            host_vpn_cmd.extend(["-o", self.outdir])
        if pcap:
            pcap_path = join(self.outdir, "vpn.pcap")
            self.logger.info(f"VPN logging traffic to {pcap_path}")
            host_vpn_cmd.extend(["-l", pcap_path])
        self.host_vpn = subprocess.Popen(ignoring_graceful_stop(host_vpn_cmd),
                                         stdout=subprocess.PIPE, stderr=None)
        running_vpns.append(self.host_vpn)

    def _follow_host_vpn(self, output) -> None:
        """
        Copy the host VPN's output to its log, and act on a failed bind. Runs
        in a thread of its own until the host VPN exits.

        Args:
            output: The host VPN's standard output, a binary stream.
        """
        with open(join(self.outdir, HOST_VPN_LOG), "w", buffering=1) as log:
            for raw in output:
                line = _ANSI_STYLE.sub("", raw.decode(errors="replace"))
                with suppress(OSError):  # keep reading, or the host VPN would block
                    log.write(line)
                if m := _BIND_FAILED.search(line):
                    self._bind_failed(m[2], int(m[1]), m[3])

    def _bind_failed(self, sock_type: str, host_port: int, reason: str) -> None:
        """
        The host VPN could not open a host port we gave it: say so, and take
        the bridge out of the endpoints listing.
        """
        with self.port_map_lock:
            for (proto, ip, guest_port), info in self.bridges_made.items():
                if (proto, info["host_port"]) == (sock_type, host_port):
                    info["failed"] = True
                    self.logger.error(
                        f"{info['procname']} ({proto} {ip}:{guest_port}) is NOT reachable: "
                        f"host port {host_port} could not be opened: {reason}")
        with self.lock:
            self._write_endpoints()

    # Guards active_listeners, seen_ips and wild_ips: binds are announced from
    # several threads. Never held while bridging or publishing.
    bind_lock = threading.Lock()

    def on_bind(self, sock_type: str, ipvn: int, ip: str, port: int, procname: str) -> None:
        """
        Handle a new bind event from the guest, set up bridges and publish events.

        Args:
            sock_type (str): Socket type (e.g., 'tcp', 'udp').
            ipvn (int): IP version (4 or 6).
            ip (str): Guest IP address.
            port (int): Guest port.
            procname (str): Process name binding the port.
        """
        if port == 0:
            # Ephemeral ports - not sure how to handle these
            return

        # Update the sets and decide what to bridge in one step, so that of a
        # wildcard and an address announced at the same time, exactly one call
        # bridges the pair.
        rebridge = []  # what this bind adds besides itself
        with self.bind_lock:
            listener_key = (sock_type, ip, port)
            if listener_key in self.active_listeners:
                # Already forwarding this proto+ip+port
                return
            self.active_listeners.add(listener_key)

            if ipvn == 4:  # Only handling IPv4 wildcards like this for now
                if ip == "0.0.0.0":
                    self.wild_ips.add((sock_type, port, procname))
                    # This service on each previously seen ip
                    rebridge = [(sock_type, seen_ip, port, procname) for seen_ip in self.seen_ips]
                elif ip not in self.seen_ips:
                    self.seen_ips.add(ip)
                    # Each previously seen wildcard service on this ip
                    rebridge = [(proto, ip, wild_port, name) for proto, wild_port, name in self.wild_ips]

        this_bind = (sock_type, ip, port, procname)
        for bind in [this_bind, *rebridge] if ip == "0.0.0.0" else [*rebridge, this_bind]:
            self._bridge_and_publish(*bind, ipvn)

    def _bridge_and_publish(self, sock_type: str, ip: str, port: int, procname: str, ipvn: int) -> None:
        """Bridge one service and tell the other plugins. A service that can't
        be bridged is reported and doesn't stop the ones after it."""
        try:
            host_port = self.bridge(sock_type, ip, port, procname, ipvn)
        except RuntimeError as e:
            self.logger.error(f"{procname} ({sock_type} {ip}:{port}) is NOT reachable: {e}")
            return
        plugins.publish(self, "on_bind", sock_type, ip, port, host_port, self.exposed_ip, procname)

    def save_state(self):
        """Capture the active bridges (and IP-discovery state) so they can be
        re-established on the same host ports after a snapshot restore."""
        with self.bind_lock:
            seen_ips, wild_ips = sorted(self.seen_ips), [list(w) for w in self.wild_ips]
        return {
            "bridges": [
                {"sock_type": k[0], "ip": k[1], "guest_port": k[2],
                 "procname": v["procname"], "ipvn": v["ipvn"],
                 "host_port": v["host_port"]}
                for k, v in dict(self.bridges_made).items()
            ],
            "seen_ips": seen_ips,
            "wild_ips": wild_ips,
        }

    def load_state(self, data) -> None:
        """Stash bridge state captured at snapshot time; replayed in on_restore."""
        self._restore_data = data or None

    def on_restore(self, tag: str) -> None:
        """Re-establish bridges after a snapshot restore.

        The restored guest is already past its binds, so NetBinds won't re-emit
        on_bind events. We replay the recorded bridges, pinning each to the same
        host port via fixed_maps so host-side URLs stay stable across restore.
        Live connections are not (and cannot be) replayed.
        """
        data = self._restore_data
        if not data:
            return
        bridges = data.get("bridges", [])
        with self.bind_lock:
            self.seen_ips.update(data.get("seen_ips", []))
            self.wild_ips.update(tuple(w) for w in data.get("wild_ips", []))
            self.active_listeners.update((b["sock_type"], b["ip"], b["guest_port"]) for b in bridges)
        self.logger.info("Re-establishing %d VPN bridge(s) after restore of '%s'",
                         len(bridges), tag)
        for b in bridges:
            key = (b["sock_type"], b["ip"], b["guest_port"])
            # Pin the same host port so URLs are stable across restore.
            self.fixed_maps[key] = b["host_port"]
            try:
                host_port = self.bridge(b["sock_type"], b["ip"], b["guest_port"],
                                        b["procname"], b["ipvn"])
            except Exception as e:
                self.logger.warning("failed to re-establish bridge %s: %s", key, e)
                continue
            # Re-notify downstream consumers (e.g. service probes/automation)
            # that the bridged service is available again. The restored guest is
            # past its binds so NetBinds won't re-emit on_bind; replaying it here
            # keeps on_bind subscribers symmetric across a snapshot restore.
            plugins.publish(self, "on_bind", b["sock_type"], b["ip"],
                            b["guest_port"], host_port, self.exposed_ip,
                            b["procname"])

    def map_bound_socket(self, sock_type: str, ip: str, guest_port: int, procname: str) -> int:
        """
        Map a guest socket to a host port, handling privileged ports and collisions.

        Args:
            sock_type (str): Socket type.
            ip (str): Guest IP address.
            guest_port (int): Guest port.
            procname (str): Process name.
        Returns:
            int: Host port mapped to the guest socket.
        """
        host_port = guest_port
        # procname, listening, port, reason
        reason = ""
        if mapped_host_port := self.fixed_maps.get((sock_type, ip, guest_port), None):
            host_port = mapped_host_port
            if not self._is_port_available(host_port, sock_type):
                raise RuntimeError(
                    f"User requested to map host port {host_port} but it is not free"
                )
            reason = "via fixed mapping"
        elif guest_port < 1024 and not self.has_perms:
            host_port = self._find_free_port(guest_port, sock_type)
            reason = f"{guest_port} is privileged and user cannot bind"
        elif self._is_reserved(guest_port, sock_type):
            host_port = self._find_free_port(guest_port, sock_type)
            reason = f"{guest_port} is reserved by a fixed mapping"
        elif not self._is_port_available(guest_port, sock_type):
            host_port = self._find_free_port(guest_port, sock_type)
            reason = f"{guest_port} is already in use"

        if self.exposed_ip:
            connect_to = f"{self.exposed_ip}:{host_port}"
        elif self.container_name:
            connect_to = f"container {self.container_name}:{host_port}"
        else:
            connect_to = f"container on port {host_port}"

        listen_on = f"{sock_type} {ip}:{guest_port}"

        self.logger.info(
            f"{procname: >16} binds {listen_on: <20} reach it at {connect_to: <20} {reason if reason else ''}"
        )

        return host_port

    def ensure_dev_has_ip(self, ip: str, dev: str, ipvn: int) -> None:
        """
        Ensure the specified device has the given IP address.

        Args:
            ip (str): IP address to assign.
            dev (str): Device name.
            ipvn (int): IP version (4 or 6).
        Raises:
            RuntimeError: If unable to query or assign the IP address.
        """
        # No `ip addr` parser in jc, and ifconfig only shows multiple addresses when you assign an alias
        cmd = "/igloo/utils/busybox ip route show"
        result = guest_cmd(cmd, uds_path=self.get_arg("uds_path"))
        parsed = jc.parse("ip-route", result.stdout.decode("latin-1"))
        self.logger.debug(f"{cmd} exited with status {result.returncode}: {result.stderr}")
        if result.returncode != 0:
            self.logger.error(f"{cmd} exited with status {result.returncode}: {parsed}")
            raise RuntimeError(f"Failed to query ip addresses with {cmd}")
        for row in parsed:
            if row["dev"] == dev and row["src"] == ip:
                self.logger.debug(f"Device {dev} already has IP {ip}, skipping add")
                return
        self.logger.debug(f"Adding {ip} to {dev}")
        cmd = f"/igloo/utils/busybox ip addr add {ip}/{24 if ipvn == 4 else 64} dev {dev}"
        result = guest_cmd(cmd, uds_path=self.get_arg("uds_path"))
        if result.returncode != 0:
            self.logger.error(f"{cmd} exited with status {result.returncode}: {result.stderr}")
            raise RuntimeError(f"Failed to add IP {ip} to device {dev}!")

    def _do_bridge(self, sock_type: str, ip: str, guest_port: int, procname: str, ipvn: int, host_port: int) -> None:
        """
        Set up the bridge for a guest socket, handle spoofing, and log the bridge.

        Args:
            sock_type (str): Socket type.
            ip (str): Guest IP address.
            guest_port (int): Guest port.
            procname (str): Process name.
            ipvn (int): IP version.
            host_port (int): Host port.
        """
        guest_addr = f"{sock_type}:{ip}:{guest_port}"
        source_ip = ip
        # Resolve spoofing OUTSIDE self.lock: ensure_dev_has_ip does guest RPCs
        # (guest_cmd), and holding the lock across them would let one slow/hung
        # guest agent stall every other bridge's file/endpoint updates. A failure
        # is logged and the bridge is still recorded (without the spoof source).
        if self.spoof and (spoof := self.spoof.get(guest_addr)) is not None:
            source_ip = spoof["source"]
            self.logger.debug(f"Will spoof source address for {guest_addr} with {source_ip}")
            try:
                self.ensure_dev_has_ip(source_ip, spoof["dev"], ipvn)
            except RuntimeError as e:
                self.logger.error(f"spoof setup failed for {guest_addr}: {e}")
                source_ip = ip

        # Interface matrix: route this service to an owned interface (real
        # ingress on that iface) or, if none matches, the loopback path
        # (empty field). Independent of spoof's source-IP choice above.
        iface = self.routes.get(guest_addr) or self.default_interface or ""

        with self.lock:
            self._send_event(f"{sock_type},{ip}:{guest_port},0.0.0.0:{host_port},{source_ip}:0,{iface}\n")

            with open(join(self.outdir, BRIDGE_FILE), "a") as f:
                f.write(f"{procname},ipv{ipvn},{sock_type},{ip},{guest_port},{host_port}\n")

            # Keep the endpoints listing current while the guest runs.
            self._write_endpoints()

    def _write_endpoints(self) -> None:
        """Regenerate endpoints.txt from the current bridges: one
        ``proto host_ip:host_port -> guest_ip:guest_port (proc)`` line per
        bridge. Dumb, derived, and regenerable -- the authoritative record is
        vpn_bridges.csv."""
        rows = sorted(
            (
                (key[0], _sanitize_label(key[1]), key[2],
                 info["host_port"], _sanitize_label(info["procname"]))
                for key, info in dict(self.bridges_made).items()
                if not info.get("failed")
            ),
            key=lambda r: (r[0], r[2]),
        )
        with open(join(self.outdir, ENDPOINTS_FILE), "w") as f:
            for sock_type, guest_ip, guest_port, host_port, procname in rows:
                f.write(
                    f"{sock_type} {self.exposed_ip}:{host_port} -> "
                    f"{guest_ip}:{guest_port} ({procname})\n"
                )

    def bridge(self, sock_type: str, ip: str, guest_port: int, procname: str, ipvn: int) -> int:
        """
        Bridge a guest socket to the host, set up event and return host port.

        Args:
            sock_type (str): Socket type.
            ip (str): Guest IP address.
            guest_port (int): Guest port.
            procname (str): Process name.
            ipvn (int): IP version.
        Returns:
            int: Host port mapped to the guest socket.
        """
        with self.port_map_lock:
            made = self.bridges_made.get((sock_type, ip, guest_port))
            if made is not None and not made.get("failed"):
                # A wildcard service was already bridged for this address. A
                # fixed host port could not be given out a second time.
                return made["host_port"]
            host_port = self.map_bound_socket(sock_type, ip, guest_port, procname)
            self.mapped_ports.add((sock_type, host_port))
            self.bridges_made[(sock_type, ip, guest_port)] = {
                "procname": procname, "ipvn": ipvn, "host_port": host_port,
            }

        # Set up the event for the host vpn in the background - lets us run commands in the guest if we'd like
        threading.Thread(
            target=self._do_bridge, args=(sock_type, ip, guest_port, procname, ipvn, host_port)
        ).start()

        return host_port

    def _find_free_port(self, requested_port: int, sock_type: str = "tcp") -> int:
        '''
        Find a free port on the host, preferring deterministic offsets.

        Logic:
        1. Check strides of 1000 (port, port+1000, port+2000...)
        2. If failed, increment offset by 1 and check strides again (port+1, port+1001...)
        3. Enforce privileged port permissions.
        4. Fallback to random OS-assigned port.

        Args:
            requested_port (int): Guest port to map from.
            sock_type (str): Protocol the port must be free for ('tcp' or 'udp').
        Returns:
            int: Free host port.
        '''
        MAX_PORT = 65535
        STRIDE = 1000
        # How many small increments to try? (e.g., try base ports x to x+65)
        MAX_OFFSET_ATTEMPTS = 66

        if requested_port > MAX_PORT:
            return self._random_unreserved_port(sock_type)

        # Outer loop: The "shift" (0, 1, 2...)
        for small_offset in range(MAX_OFFSET_ATTEMPTS):
            # Inner loop: The "stride" (0, 1000, 2000...)
            # We calculate how many 1000s fit into the remaining port space
            base_port = requested_port + small_offset

            if base_port > MAX_PORT:
                break

            current_port = base_port
            while current_port <= MAX_PORT:
                # Check 1: Privileged Port Guard
                # If port is < 1024 and we lack perms, skip it immediately.
                if current_port < 1024 and not self.has_perms:
                    current_port += STRIDE
                    continue

                # Check 2: Availability
                # We use a helper to try and bind.
                # Check if the port is available for binding.
                # This ensures the port is free and not currently in use.
                if not self._is_reserved(current_port, sock_type) and self._is_port_available(current_port, sock_type):
                    return current_port

                current_port += STRIDE

        # Fallback: Ask OS for a random ephemeral port
        return self._random_unreserved_port(sock_type)

    def _is_reserved(self, port: int, sock_type: str) -> bool:
        """Whether a fixed mapping names this host port, so that only the
        service it names may have it."""
        return any(key[0] == sock_type and host_port == port for key, host_port in list(self.fixed_maps.items()))

    def _random_unreserved_port(self, sock_type: str) -> int:
        """A host port chosen by the OS that no fixed mapping names."""
        while self._is_reserved(port := self._get_random_port(sock_type), sock_type):
            pass
        return port

    @staticmethod
    def _can_bind_privileged() -> bool:
        """
        Check if the process can bind to a privileged port.
        Tries multiple obscure privileged ports to distinguish between
        permission errors and port collisions.

        Returns:
            bool: True if binding is permitted, False otherwise.
        """
        # Try a few unlikely ports to rule out accidental collisions
        # 43 (WHOIS), 79 (FINGER), 113 (IDENT), 514 (SHELL)
        for port in [43, 79, 113, 514]:
            try:
                with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
                    s.bind(("localhost", port))
                    return True
            except PermissionError:
                return False
            except OSError:
                # Likely EADDRINUSE, try next
                continue
        # If we couldn't bind to ANY of them, we assume we can't
        return False

    @staticmethod
    def _socket_kind(sock_type: str) -> int:
        """Host socket type used to probe a port for the given protocol."""
        return socket.SOCK_DGRAM if sock_type == "udp" else socket.SOCK_STREAM

    def _is_port_available(self, port: int, sock_type: str = "tcp") -> bool:
        """
        Check if a port is available for binding with the given protocol.

        TCP and UDP have separate port spaces, so a port held by one protocol
        is still free for the other.

        Args:
            port (int): Port to check.
            sock_type (str): Protocol to check ('tcp' or 'udp').
        Returns:
            bool: True if port is available for binding, False otherwise.
        """
        # First check our mapped ports
        if (sock_type, port) in self.mapped_ports:
            return False
        # Then try what the host VPN will do: bind every address, with
        # SO_REUSEADDR for TCP only.
        with closing(socket.socket(socket.AF_INET, self._socket_kind(sock_type))) as sock:
            if sock_type != "udp":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("0.0.0.0", port))
                return True
            except OSError:
                return False

    @classmethod
    def _get_random_port(cls, sock_type: str = "tcp") -> int:
        """
        Bind to port 0 to let the OS assign an ephemeral port.

        Args:
            sock_type (str): Protocol to allocate for ('tcp' or 'udp').
        Returns:
            int: The ephemeral port assigned by the OS.
        """
        with closing(socket.socket(socket.AF_INET, cls._socket_kind(sock_type))) as s:
            s.bind(("0.0.0.0", 0))
            return s.getsockname()[1]

    def uninit(self) -> None:
        """
        Cleanup and terminate VPN and vsock bridge processes.
        """
        self.logger.debug("Killing VPN")
        if hasattr(self, "host_vsock_bridge"):
            self.host_vsock_bridge.kill()

        if hasattr(self, "host_vpn"):
            self.host_vpn.terminate()
            try:
                self.host_vpn.wait(timeout=2)  # Wait for logged packets to flush
            except subprocess.TimeoutExpired:
                self.logger.warning("Host VPN did not exit within 2 s of SIGTERM; killing it")
            self.host_vpn.kill()
            try:
                self.host_vpn.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.logger.warning("Host VPN did not exit after SIGKILL")
        if self.event_pipe is not None:
            with self.lock:
                os.close(self.event_pipe)
                self.event_pipe = None
            self.event_dir.cleanup()
        # Drop both from the atexit registry now that they're handled here (both
        # were registered at launch); kill_vpn tolerates already-dead procs.
        handled = {id(getattr(self, "host_vsock_bridge", None)), id(getattr(self, "host_vpn", None))}
        running_vpns[:] = [x for x in running_vpns if id(x) not in handled]
        self.logger.debug("Killed VPN")
