"""The penguin wrapper must not auto-pick a subnet that overlaps a host route.

Docker/podman accept an explicit --subnet that overlaps a host route, and the
bridge route then shadows the host's real network (e.g. its LAN). These tests
source the wrapper and drive its helpers, or run it end to end against a fake
container engine; no real engine or network is touched.
"""
import ipaddress
import os
import random
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
WRAPPER = REPO / "penguin"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


def _bash(script, *args, env=None, stdin=None, cwd=None):
    """Source the wrapper, then run `script` ($1 = wrapper, $2.. = args)."""
    return subprocess.run(
        ["bash", "-c", 'w="$1"; shift; source "$w"; ' + script, "_", str(WRAPPER), *args],
        env=dict(os.environ, **(env or {})), input=stdin, cwd=cwd,
        capture_output=True, text=True, timeout=60)


def _conflict(cand, routes):
    r = _bash('subnet_route_conflict "$1"', cand,
              env={"PENGUIN_HOST_ROUTES": "\n".join(routes)})
    return r.stdout.strip() if r.returncode == 0 else None


def _free(routes, start=0):
    r = _bash('free_auto_subnets "$1"', str(start), stdin="".join(f"{x}\n" for x in routes))
    assert r.returncode == 0, r.stderr
    return r.stdout.split()


@pytest.mark.parametrize("cand,routes,hit", [
    # A /22 LAN covers four /24 candidates, not just the one with its octet.
    ("192.168.4.0/24", ["192.168.4.0/22"], "192.168.4.0/22"),
    ("192.168.7.0/24", ["192.168.4.0/22"], "192.168.4.0/22"),
    ("192.168.8.0/24", ["192.168.4.0/22"], None),
    ("192.168.3.0/24", ["192.168.4.0/22"], None),
    # A wider route containing the candidate, and a narrower one inside it.
    ("192.168.200.0/24", ["192.168.0.0/16"], "192.168.0.0/16"),
    ("192.168.200.0/24", ["192.168.200.128/25"], "192.168.200.128/25"),
    # Host routes and interface addresses (bare = /32).
    ("192.168.9.0/24", ["10.0.0.0/8", "192.168.9.77"], "192.168.9.77"),
    ("192.168.9.0/24", ["10.0.0.0/8", "192.168.10.1"], None),
    ("192.168.1.0/24", [], None),
    # Explicit --subnet values need not be a 192.168 /24.
    ("10.20.0.0/16", ["10.20.30.0/24"], "10.20.30.0/24"),
    ("10.0.0.0/8", ["0.0.0.0/1"], "0.0.0.0/1"),
    # Junk on either side never matches.
    ("192.168.1.0/24", ["fd00::/64", "not-a-route", "192.168.1.0/99", "300.1.2.3"], None),
    ("fd00::/64", ["192.168.0.0/16"], None),
])
def test_subnet_route_conflict(cand, routes, hit):
    assert _conflict(cand, routes) == hit


def test_free_auto_subnets_matches_ipaddress():
    """The single-pass candidate filter agrees with a brute-force overlap check."""
    rng = random.Random(1234)
    for _ in range(40):
        routes = []
        for _ in range(rng.randrange(0, 12)):
            plen = rng.choice([8, 12, 15, 16, 17, 20, 22, 23, 24, 25, 30, 32])
            base = rng.choice([0xC0A80000, 0x0A000000, rng.getrandbits(32)])
            addr = (base | rng.getrandbits(16)) & 0xFFFFFFFF
            net = ipaddress.ip_network((addr, plen), strict=False)
            routes.append(str(net.network_address) if plen == 32 and rng.random() < 0.5 else str(net))
        start = rng.randrange(256)
        nets = [ipaddress.ip_network(r) for r in routes]
        want = [f"192.168.{o % 256}.0/24" for o in range(start, start + 256)
                if not any(ipaddress.ip_network(f"192.168.{o % 256}.0/24").overlaps(n) for n in nets)]
        assert _free(routes, start) == want, routes


def test_free_auto_subnets_order_and_wrap():
    assert _free([], 254)[:4] == ["192.168.254.0/24", "192.168.255.0/24",
                                  "192.168.0.0/24", "192.168.1.0/24"]
    assert len(_free([])) == 256
    assert _free(["192.168.0.0/16"]) == []
    assert _free(["192.168.0.0/17"]) == [f"192.168.{o}.0/24" for o in range(128, 256)]


# `ip -4 route show table all` + `ip -4 -o addr show`, iproute2 and busybox
# spacing, with every line shape the parser has to cope with.
IP_OUTPUT = """\
default via 192.0.2.1 dev eth0 proto dhcp src 192.0.2.10 metric 100
default via 192.0.2.1 dev eth0  src 192.0.2.10  metric 100
0.0.0.0/0 via 192.0.2.1 dev eth0 table 100
192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.10 metric 100
192.168.4.0/22 dev wlan0 proto kernel scope link src 192.168.5.20
172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown
192.168.100.0/24 proto static metric 20
\tnexthop via 192.0.2.2 dev eth0 weight 1
\tnexthop via 192.0.2.3 dev eth0 weight 1
unreachable 198.51.100.0/24 proto static
blackhole 203.0.113.0/24
prohibit 203.0.113.128/25
100.101.102.103 dev tailscale0 table 52
throw 127.0.0.0/8 table 52
local 192.0.2.10 dev eth0 table local proto kernel scope host src 192.0.2.10
broadcast 192.0.2.255 dev eth0 table local proto kernel scope link src 192.0.2.10
local 127.0.0.0/8 dev lo table local proto kernel scope host src 127.0.0.1
fd00::/64 dev eth0 proto kernel metric 256
2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\\       valid_lft forever preferred_lft forever
3: wg0    inet 10.9.0.2 peer 10.9.0.1/32 scope global wg0\\       valid_lft forever preferred_lft forever
4: eth1    inet6 fe80::1/64 scope link \\       valid_lft forever preferred_lft forever
"""


def test_ip_route_destinations():
    r = _bash("ip_route_destinations", stdin=IP_OUTPUT)
    assert r.returncode == 0, r.stderr
    assert r.stdout.split() == [
        "192.0.2.0/24", "192.168.4.0/22", "172.17.0.0/16", "192.168.100.0/24",
        "198.51.100.0/24", "203.0.113.0/24", "203.0.113.128/25",
        "100.101.102.103", "127.0.0.0/8", "192.0.2.10", "192.0.2.255", "127.0.0.0/8",
        "192.0.2.10/24", "10.9.0.2",
    ]


def test_proc_net_route_destinations(tmp_path):
    # Little-endian hex: 0002000A = 10.0.2.0, 0004A8C0 = 192.168.4.0, 00FCFFFF = /22.
    f = tmp_path / "route"
    f.write_text(
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
        "eth0\t00000000\t0102000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
        "eth0\t0002000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
        "wlan0\t0004A8C0\t00000000\t0001\t0\t0\t0\t00FCFFFF\t0\t0\t0\n"
        "eth0\t08080808\t0102000A\t0007\t0\t0\t0\tFFFFFFFF\t0\t0\t0\n")
    r = _bash('proc_net_route_destinations "$1"', str(f))
    assert r.returncode == 0, r.stderr
    assert r.stdout.split() == ["10.0.2.0/24", "192.168.4.0/22", "8.8.8.8/32"]


def test_host_ipv4_routes_uses_ip(tmp_path):
    """With an `ip` on PATH, both the route and address listings are read."""
    fake = tmp_path / "ip"
    fake.write_text('#!/bin/sh\ncase "$*" in\n'
                    '  *"route show table all"*) echo "192.168.4.0/22 dev wlan0 proto kernel";;\n'
                    '  *addr*) echo "2: eth0    inet 192.168.77.5/24 brd 192.168.77.255";;\n'
                    'esac\n')
    fake.chmod(0o755)
    env = {"PATH": f"{tmp_path}:{os.environ['PATH']}"}
    r = _bash("unset PENGUIN_HOST_ROUTES; host_ipv4_routes", env=env)
    assert r.returncode == 0, r.stderr
    assert r.stdout.split() == ["192.168.4.0/22", "192.168.77.5/24"]


def test_host_ipv4_routes_falls_back_without_table_all(tmp_path):
    """An `ip` that rejects `table all` still contributes the main table."""
    fake = tmp_path / "ip"
    fake.write_text('#!/bin/sh\ncase "$*" in\n'
                    '  *"table all"*) echo "Error: bad table" >&2; exit 1;;\n'
                    '  *"route show"*) echo "192.168.4.0/22 dev wlan0";;\n'
                    'esac\n')
    fake.chmod(0o755)
    env = {"PATH": f"{tmp_path}:{os.environ['PATH']}"}
    r = _bash("unset PENGUIN_HOST_ROUTES; host_ipv4_routes", env=env)
    assert r.returncode == 0, r.stderr
    assert r.stdout.split() == ["192.168.4.0/22"]


def _fake_engine(tmp_path, refuse=()):
    """A docker stand-in that logs its argv and, like docker, accepts any
    subnet it is given except those in `refuse` (simulating its own networks)."""
    engine = tmp_path / "docker"
    log = tmp_path / "engine.log"
    cases = "".join(f'  *--subnet={s}*) exit 1;;\n' for s in refuse)
    engine.write_text(f'#!/bin/sh\necho "$*" >> "{log}"\ncase "$*" in\n{cases}esac\nexit 0\n')
    engine.chmod(0o755)
    return engine, log


def _created(log):
    if not log.exists():
        return []
    return [w.split("=", 1)[1] for line in log.read_text().splitlines()
            if line.startswith("network create") for w in line.split()
            if w.startswith("--subnet=")]


def test_auto_discover_skips_routed_candidates(tmp_path):
    engine, log = _fake_engine(tmp_path)
    # Every 192.168.x.0/24 is routed except 192.168.42.0/24.
    routes = [f"192.168.{o}.0/24" for o in range(256) if o != 42]
    r = _bash('ENGINE="$1"; auto_create_subnet_network && echo "$subnet"', str(engine),
              env={"PENGUIN_HOST_ROUTES": "\n".join(routes)})
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "192.168.42.0/24"
    # Only the free candidate was ever handed to the engine.
    assert _created(log) == ["192.168.42.0/24"]


def test_auto_discover_moves_past_engine_refusals(tmp_path):
    # The engine refuses subnets its own networks use; route-free ones remain.
    engine, log = _fake_engine(tmp_path, refuse=["192.168.10.0/24", "192.168.11.0/24"])
    routes = [f"192.168.{o}.0/24" for o in range(256) if o not in (10, 11, 12)]
    r = _bash('ENGINE="$1"; auto_create_subnet_network && echo "$subnet"', str(engine),
              env={"PENGUIN_HOST_ROUTES": "\n".join(routes)})
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "192.168.12.0/24"
    assert sorted(_created(log)) == ["192.168.10.0/24", "192.168.11.0/24", "192.168.12.0/24"]


def test_auto_discover_fails_when_everything_is_routed(tmp_path):
    engine, log = _fake_engine(tmp_path)
    r = _bash('ENGINE="$1"; auto_create_subnet_network', str(engine),
              env={"PENGUIN_HOST_ROUTES": "192.168.0.0/16"})
    assert r.returncode == 1
    assert not log.exists()


def _run_wrapper(tmp_path, args, env, cwd=None):
    engine, log = _fake_engine(tmp_path)
    full_env = {k: v for k, v in os.environ.items() if k != "PENGUIN_SUBNET"}
    full_env.update(env, PENGUIN_CONTAINER_ENGINE=str(engine))
    # Run through bash rather than the `#!/usr/bin/env bash` shebang: the nix
    # build sandbox (CI unit tests) has no /usr/bin/env.
    r = subprocess.run(["bash", str(WRAPPER), "--image", "example/penguin:test", "--name", "t", *args, "--help"],
                       env=full_env, cwd=cwd or tmp_path, stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, timeout=60)
    return r, _created(log)


def test_wrapper_run_auto_avoids_routes(tmp_path):
    routes = "\n".join(f"192.168.{o}.0/24" for o in range(256) if o != 99)
    r, created = _run_wrapper(tmp_path, [], {"PENGUIN_HOST_ROUTES": routes})
    assert r.returncode == 0, r.stderr
    assert created == ["192.168.99.0/24"]
    assert "WARNING" not in r.stderr


def test_wrapper_run_auto_exhausted_errors(tmp_path):
    r, created = _run_wrapper(tmp_path, [], {"PENGUIN_HOST_ROUTES": "192.168.0.0/16"})
    assert r.returncode == 1
    assert created == []
    assert "no available 192.168.x.0/24 subnet" in r.stderr


@pytest.mark.parametrize("how", ["flag", "env", "file"])
def test_wrapper_explicit_subnet_overlap_warns(tmp_path, how):
    """--subnet, PENGUIN_SUBNET and .penguin-subnet are all explicit choices:
    an overlap is warned about, not refused."""
    env = {"PENGUIN_HOST_ROUTES": "192.168.4.0/22"}
    args = []
    if how == "flag":
        args = ["--subnet", "192.168.5.0/24"]
    elif how == "env":
        env["PENGUIN_SUBNET"] = "192.168.5.0/24"
    else:
        (tmp_path / ".penguin-subnet").write_text("192.168.5.0/24\n")
    r, created = _run_wrapper(tmp_path, args, env)
    assert r.returncode == 0, r.stderr
    assert created == ["192.168.5.0/24"]
    assert "overlaps host route 192.168.4.0/22" in r.stderr


def test_wrapper_explicit_subnet_clear_no_warning(tmp_path):
    r, created = _run_wrapper(tmp_path, ["--subnet", "192.168.8.0/24"],
                              {"PENGUIN_HOST_ROUTES": "192.168.4.0/22"})
    assert r.returncode == 0, r.stderr
    assert created == ["192.168.8.0/24"]
    assert "WARNING" not in r.stderr


def test_sourcing_does_not_run_main():
    r = _bash("echo sourced")
    assert r.returncode == 0
    assert r.stdout.strip() == "sourced"


@pytest.mark.parametrize("how", ["exec", "symlink", "bash", "stdin", "bash-c", "installer"])
def test_wrapper_runs_main_however_invoked(tmp_path, how):
    """The source guard must not stop main for any way the wrapper is run,
    including the heredoc the penguin_install scripts generate."""
    if how in ("exec", "symlink", "installer") and not os.path.exists("/usr/bin/env"):
        pytest.skip("shebang exec needs /usr/bin/env (absent in the nix build sandbox)")
    text = WRAPPER.read_text()
    if how == "exec":
        cmd = [str(WRAPPER)]
    elif how == "symlink":
        (tmp_path / "penguin").symlink_to(WRAPPER)
        cmd = [str(tmp_path / "penguin")]
    elif how == "bash":
        cmd = ["bash", str(WRAPPER)]
    elif how == "stdin":
        cmd = ["bash", "-s", "--"]
    elif how == "bash-c":
        cmd = ["bash", "-c", text, "penguin"]
    else:
        # What `penguin_install[.local] | sh` does: a quoted heredoc of the
        # wrapper (trailing newlines stripped) into a file, then chmod +x.
        dest = tmp_path / "bin" / "penguin"
        dest.parent.mkdir()
        installer = f"cat << 'EOF' > {dest}\n{text.rstrip(chr(10))}\nEOF\nchmod +x {dest}\n"
        subprocess.run(["sh", "-c", installer], check=True, timeout=30)
        assert dest.read_text().rstrip("\n") == text.rstrip("\n")
        cmd = [str(dest)]
    r = subprocess.run([*cmd, "--wrapper-help"], input=text if how == "stdin" else None,
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    assert r.stdout.startswith("Usage: penguin")
