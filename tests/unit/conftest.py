import os
import random
import socket
import sys
from contextlib import closing

import pytest

# `penguin` and `pengutils` are expected to be importable as installed
# (editable) packages: `pip install -e src -e pengutils`. See the pytest CI
# job and tests/unit/README.
#
# `pyplugins/` is deliberately *not* packaged (plugins are loaded by path at
# runtime), so the repo root still has to be on sys.path for the tests that
# `import pyplugins.<...>` directly.
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))


@pytest.fixture
def unused_ports():
    """``unused_ports(n)``: the first of ``n`` neighbouring port numbers that
    are free for both TCP and UDP.

    The ports are below the kernel's ephemeral range. A number from ``bind(0)``
    is only known to be free for that protocol, and once released, the kernel
    may give it to any other process, such as a parallel test."""
    try:
        with open("/proc/sys/net/ipv4/ip_local_port_range") as f:
            top = int(f.read().split()[0])
    except OSError:
        top = 32768

    def is_free(port):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with closing(socket.socket(socket.AF_INET, kind)) as s:
                try:
                    s.bind(("0.0.0.0", port))
                except OSError:
                    return False
        return True

    def pick(n=1):
        for _ in range(1000):
            port = random.SystemRandom().randrange(10000, max(top, 20000) - n)
            if all(is_free(port + i) for i in range(n)):
                return port
        raise RuntimeError(f"no {n} unused neighbouring ports")
    return pick


@pytest.fixture(scope="session")
def igloo_ko_isf():
    """Path to a real ``igloo.ko`` ISF for the flake.nix-pinned driver release.

    Resolves (and, if needed, downloads once to a local cache) via
    :func:`penguin.testing.resolve_igloo_ko_isf`; skips the test when offline with
    nothing cached. Pass it to ``load_pyplugin(..., real_isf=<this>)`` so the real
    ``hyper.consts`` builds against real enum values through ``dwarffi``.
    """
    from penguin.testing import resolve_igloo_ko_isf
    path = resolve_igloo_ko_isf()
    if not path:
        pytest.skip("no igloo.ko ISF available (offline; set "
                    "PENGUIN_TEST_IGLOO_KO_ISF or PENGUIN_TEST_ISF_CACHE)")
    return path


# igloo_driver's portal/portal_abi.h enums, as an ISF fragment, for a pinned
# driver that predates them. Penguin reads these values from the driver's ISF
# at load (hyper.consts); the copies here are test data only, so host tests of
# the errno contract can run before the pin carries the enums. The errnos are
# per architecture: "generic" is x86/arm/aarch64, "mips" is MIPS.
_PORTAL_ERRNOS = {
    "generic": {"PORTAL_ENOENT": 2, "PORTAL_EIO": 5, "PORTAL_EAGAIN": 11,
                "PORTAL_ENOMEM": 12, "PORTAL_EEXIST": 17, "PORTAL_ENOTDIR": 20,
                "PORTAL_EINVAL": 22, "PORTAL_ENAMETOOLONG": 36,
                "PORTAL_EOPNOTSUPP": 95, "PORTAL_MAX_ERRNO": 4095},
}
_PORTAL_ERRNOS["mips"] = dict(_PORTAL_ERRNOS["generic"],
                              PORTAL_ENAMETOOLONG=78, PORTAL_EOPNOTSUPP=122)


def portal_abi_isf_fragment(arch: str = "generic") -> dict:
    """An ISF dict with the portal contract enums for ``arch``. dwarffi lets
    the first ISF in a list win, so put it first to override a real one."""
    def enum(consts):
        return {"base": "int", "size": 4, "constants": dict(consts)}
    return {
        "metadata": {"format": "6.2.0"},
        "base_types": {"int": {"kind": "int", "size": 4, "signed": True,
                               "endian": "little"}},
        "user_types": {},
        "symbols": {},
        "enums": {
            "portal_errno": enum(_PORTAL_ERRNOS[arch]),
            "portal_pseudofile_abi": enum({"PORTAL_PSEUDOFILE_ABI": 1}),
            "portal_event_bit": enum({"PORTAL_EVENT_NETDEV_BIT": 1}),
        },
    }


@pytest.fixture(scope="session")
def portal_isf(igloo_ko_isf):
    """The pinned driver's ISF (a list, for ``real_isf=``), plus the portal
    contract enums when that driver predates them."""
    from dwarffi.dffi import DFFI
    if DFFI([igloo_ko_isf]).get_type("portal_errno") is not None:
        return [igloo_ko_isf]
    return [portal_abi_isf_fragment(), igloo_ko_isf]


@pytest.fixture(scope="session")
def portal_abi_fragment():
    """portal_abi_isf_fragment, for tests that build their own ISF list."""
    return portal_abi_isf_fragment
