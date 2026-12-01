"""Host port choice for services forwarded out of the guest.

Shared by the plugins that expose a guest listener on a host port (vpn, and
igloo_bridge on kernels without vsock), so a service lands on the same host
port whichever one carries it.
"""

import socket
from contextlib import closing
from typing import Collection, Optional, Tuple

MAX_PORT = 65535
STRIDE = 1000
# How many small increments to try (base ports x to x+65)
MAX_OFFSET_ATTEMPTS = 66


def can_bind_privileged() -> bool:
    """Whether this process may bind ports below 1024.

    Tries a few unlikely privileged ports to tell a permission error from a
    collision: 43 (WHOIS), 79 (FINGER), 113 (IDENT), 514 (SHELL).
    """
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


def is_port_available(port: int, taken: Collection[int] = ()) -> bool:
    """Whether ``port`` is free to bind and not already handed out."""
    if port in taken:
        return False
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("localhost", port))
            return True
        except OSError:
            return False


def random_port() -> int:
    """An ephemeral port the OS picks."""
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("localhost", 0))
        return s.getsockname()[1]


def find_free_port(requested_port: int, has_perms: bool,
                   taken: Collection[int] = ()) -> int:
    """A free host port near ``requested_port``, preferring deterministic offsets.

    1. Strides of 1000 (port, port+1000, port+2000, ...).
    2. Then the same strides from port+1, port+2, ... (up to +65).
    3. Ports below 1024 only with ``has_perms``.
    4. Otherwise an OS-assigned port.
    """
    if requested_port > MAX_PORT:
        return random_port()

    for small_offset in range(MAX_OFFSET_ATTEMPTS):
        base_port = requested_port + small_offset
        if base_port > MAX_PORT:
            break
        current_port = base_port
        while current_port <= MAX_PORT:
            if current_port < 1024 and not has_perms:
                current_port += STRIDE
                continue
            if is_port_available(current_port, taken):
                return current_port
            current_port += STRIDE

    return random_port()


def choose_host_port(guest_port: int, has_perms: bool, taken: Collection[int] = (),
                     fixed: Optional[int] = None) -> Tuple[int, str]:
    """The host port for a guest listener on ``guest_port``, and why it is not
    ``guest_port`` ("" when it is).

    ``fixed`` is a port the user asked for; it must be free.
    """
    if fixed is not None:
        if not is_port_available(fixed, taken):
            raise RuntimeError(
                f"User requested to map host port {fixed} but it is not free")
        return fixed, "via fixed mapping"
    if guest_port < 1024 and not has_perms:
        return (find_free_port(guest_port, has_perms, taken),
                f"{guest_port} is privileged and user cannot bind")
    if not is_port_available(guest_port, taken):
        return (find_free_port(guest_port, has_perms, taken),
                f"{guest_port} is already in use")
    return guest_port, ""


def reach_message(procname: str, sock_type: str, ip: str, guest_port: int,
                  host_port: int, exposed_ip: Optional[str],
                  container_name: Optional[str], reason: str = "") -> str:
    """The "<proc> binds <proto ip:port> reach it at <where>" line."""
    if exposed_ip:
        connect_to = f"{exposed_ip}:{host_port}"
    elif container_name:
        connect_to = f"container {container_name}:{host_port}"
    else:
        connect_to = f"container on port {host_port}"
    listen_on = f"{sock_type} {ip}:{guest_port}"
    return (f"{procname: >16} binds {listen_on: <20} reach it at "
            f"{connect_to: <20} {reason if reason else ''}")
