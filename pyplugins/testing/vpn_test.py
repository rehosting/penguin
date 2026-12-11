'''
This plugin checks that a specific connection to busybox's httpd server
is possible over a VPN connection established by penguin's VPN plugin.

Look for netbinds.yaml in the patches directory for the test that uses this plugin.

This validates that architectures + emulator + kernel all produce valid VPN
connections.

It also checks that a TCP and a UDP service on the same guest port (8000) are
both bridged, on the same host port, and that the UDP one answers
(rehosting/penguin#513).
'''

from penguin import plugins, Plugin
import threading
import requests
import time
import socket


SHARED_PORT = 8000  # guest httpd's TCP port; the guest also binds it on UDP


class VPNTest(Plugin):
    def __init__(self) -> None:
        self.outdir = self.get_arg("outdir")
        plugins.subscribe(plugins.VPN, "on_bind", self.on_bind)
        self.success = False
        self.udp_echo_success = False
        self.udp_share_success = False
        # host ports of the TCP and UDP bridges for guest port SHARED_PORT
        self.shared_host_ports = {}

    def on_bind(self, proto: str, guest_ip: str, guest_port: int, host_port: int, host_ip: str, procname: str) -> None:
        if guest_port == 8000 and proto == "tcp":
            if not hasattr(self, 't'):
                self.logger.info(
                    f"Starting VPN test thread to {host_ip}:{host_port}")
                self.t = threading.Thread(
                    target=self.scan_thread, args=(host_ip, host_port))
                self.t.start()
        if guest_port == 4444 and proto == "udp":
            if not hasattr(self, 'udp_t'):
                self.logger.info(
                    f"Starting UDP echo test thread to {host_ip}:{host_port}")
                self.udp_t = threading.Thread(
                    target=self.udp_echo_thread, args=(host_ip, host_port))
                self.udp_t.start()
        if guest_port == SHARED_PORT and proto in ("tcp", "udp"):
            self.record_shared_port(proto, host_port)
        if guest_port == SHARED_PORT and proto == "udp":
            if not hasattr(self, 'udp_share_t'):
                self.logger.info(
                    f"Starting same-port UDP echo test thread to {host_ip}:{host_port}")
                self.udp_share_t = threading.Thread(
                    target=self.udp_echo_thread,
                    args=(host_ip, host_port, "udp_share_test.txt", "udp_share_success"))
                self.udp_share_t.start()

    def record_shared_port(self, proto: str, host_port: int) -> None:
        """Record which host port each protocol's SHARED_PORT bridge got.

        TCP and UDP have separate port spaces, so with the host port free for
        both, both bridges should land on the same host port number."""
        self.shared_host_ports.setdefault(proto, host_port)
        if len(self.shared_host_ports) < 2:
            return
        tcp, udp = self.shared_host_ports["tcp"], self.shared_host_ports["udp"]
        verdict = "same" if tcp == udp else "different"
        with open(f"{self.outdir}/vpn_shared_port.txt", "w") as f:
            f.write(f"TCP and UDP {SHARED_PORT} bridged on {verdict} host port "
                    f"(tcp={tcp} udp={udp})\n")

    def scan_thread(self, host_ip: str, host_port: int) -> None:
        while True:
            try:
                response = requests.get(
                    f"http://{host_ip}:{host_port}/igloo/boot/preinit", timeout=1)
                if "#!/igloo/boot/sh" in response.text:
                    self.success = True
                    with open(f"{self.outdir}/vpn_test.txt", "w") as f:
                        f.write("VPN connection successful!\n")
                    self.logger.info("VPN connection successful!")
                    return
            except Exception as e:
                self.logger.info(
                    f"VPN test connection failed: {e} retrying...")
            time.sleep(1)

    def udp_echo_thread(self, host_ip: str, host_port: int,
                        result_file: str = "udp_echo_test.txt",
                        flag: str = "udp_echo_success") -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(1)
        test_msg = b"ping"
        try:
            for _ in range(10):
                try:
                    sock.sendto(test_msg, (host_ip, host_port))
                    data, addr = sock.recvfrom(65535)
                    if b"NETCAT_UDP_ECHO_OK" in data:
                        setattr(self, flag, True)
                        with open(f"{self.outdir}/{result_file}", "w") as f:
                            f.write(f"UDP echo successful! ({len(data)} bytes)\n")
                        self.logger.info(f"UDP echo successful on {host_port} ({len(data)} bytes)")
                        return
                except Exception as e:
                    self.logger.info(f"UDP echo test failed: {e} retrying...")
                time.sleep(1)
        finally:
            sock.close()

    def uninit(self):
        if not self.success:
            with open(f"{self.outdir}/vpn_test.txt", "w") as f:
                f.write("VPN connection failed.\n")
            self.logger.info("VPN connection failed.")
        for flag, result_file in (("udp_echo_success", "udp_echo_test.txt"),
                                  ("udp_share_success", "udp_share_test.txt")):
            if not getattr(self, flag):
                with open(f"{self.outdir}/{result_file}", "w") as f:
                    f.write("UDP echo failed.\n")
                self.logger.info(f"UDP echo failed ({result_file}).")
