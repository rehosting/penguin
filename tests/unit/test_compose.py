"""
Unit tests for penguin.compose — pure logic only, no QEMU required.
"""
import os
import signal
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import yaml

from penguin.common import RunFailed
from penguin.compose import (
    DEFAULT_TELNET_PORT_BASE,
    DEFAULT_TELNET_PORT_BLOCK_SIZE,
    DEFAULT_VSOCK_CID_BASE,
    MCAST_BASE_PORT,
    MCAST_GROUP,
    ComposeConfig,
    DeviceConfig,
    DeviceNetAttachment,
    NetworkSpec,
    _build_compose_patch,
    _deep_merge,
    _generate_mac,
    _prepare_device_run,
    _runtime_endpoint_spec,
    load_compose,
    run_compose,
    scaffold_compose,
)
from penguin.utils_cli import _resolve_compose_dir, list_instances


MINIMAL_COMPOSE = """\
version: 1

networks:
  lan:
    subnet: 192.168.1.0/24

devices:
  router:
    project: {router_dir}
    networks:
      lan:
        iface: eth0
        ip: 192.168.1.1/24
        mac: "52:54:00:aa:01:01"

  client:
    project: {client_dir}
    networks:
      lan:
        iface: eth0
        ip: 192.168.1.100/24
"""

MINIMAL_CONFIG = """\
core:
  arch: mipsel
  kernel: /igloo_static/kernels/vmlinux.mipsel
  fs: ./base/fs.tar.gz
  timeout: 60
"""


def _make_project_dir(tmpdir, name):
    """Create a minimal project directory with config.yaml."""
    proj = os.path.join(tmpdir, name)
    os.makedirs(os.path.join(proj, "base"), exist_ok=True)
    with open(os.path.join(proj, "config.yaml"), "w") as f:
        f.write(MINIMAL_CONFIG)
    return proj


class TestGenerateMac(unittest.TestCase):
    def test_format(self):
        mac = _generate_mac("/path/to/compose.yaml", "router", "lan")
        parts = mac.split(":")
        self.assertEqual(len(parts), 6)
        for p in parts:
            self.assertEqual(len(p), 2)
            int(p, 16)  # must be valid hex

    def test_locally_administered(self):
        mac = _generate_mac("/path/to/compose.yaml", "router", "lan")
        first = int(mac.split(":")[0], 16)
        self.assertTrue(first & 0x02, "locally-administered bit must be set")
        self.assertFalse(first & 0x01, "multicast bit must be clear")

    def test_deterministic(self):
        a = _generate_mac("/compose.yaml", "router", "lan")
        b = _generate_mac("/compose.yaml", "router", "lan")
        self.assertEqual(a, b)

    def test_unique_per_device(self):
        a = _generate_mac("/compose.yaml", "router", "lan")
        b = _generate_mac("/compose.yaml", "client", "lan")
        self.assertNotEqual(a, b)

    def test_unique_per_network(self):
        a = _generate_mac("/compose.yaml", "router", "lan")
        b = _generate_mac("/compose.yaml", "router", "mgmt")
        self.assertNotEqual(a, b)


class TestDeepMerge(unittest.TestCase):
    def test_simple_override(self):
        base = {"a": 1, "b": 2}
        result = _deep_merge(base, {"b": 99, "c": 3})
        self.assertEqual(result, {"a": 1, "b": 99, "c": 3})

    def test_nested_merge(self):
        base = {"core": {"arch": "mipsel", "timeout": 60}}
        result = _deep_merge(base, {"core": {"timeout": 120}})
        self.assertEqual(result["core"], {"arch": "mipsel", "timeout": 120})

    def test_non_dict_replaces(self):
        base = {"a": [1, 2, 3]}
        result = _deep_merge(base, {"a": [4, 5]})
        self.assertEqual(result["a"], [4, 5])


class TestRuntimeEndpointSpec(unittest.TestCase):
    def test_default_endpoint_blocks_are_unique(self):
        with patch.dict(os.environ, {}, clear=True):
            first = _runtime_endpoint_spec(0)
            second = _runtime_endpoint_spec(1)
        self.assertEqual(first.telnet_port_base, DEFAULT_TELNET_PORT_BASE)
        self.assertEqual(first.telnet_port_count, DEFAULT_TELNET_PORT_BLOCK_SIZE)
        self.assertEqual(first.vsock_cid, DEFAULT_VSOCK_CID_BASE)
        self.assertEqual(
            second.telnet_port_base,
            DEFAULT_TELNET_PORT_BASE + DEFAULT_TELNET_PORT_BLOCK_SIZE,
        )
        self.assertEqual(second.vsock_cid, DEFAULT_VSOCK_CID_BASE + 1)

    def test_endpoint_blocks_honor_env_overrides(self):
        env = {
            "PENGUIN_COMPOSE_TELNET_BASE": "30000",
            "PENGUIN_COMPOSE_TELNET_BLOCK_SIZE": "10",
            "PENGUIN_COMPOSE_VSOCK_CID_BASE": "40",
        }
        with patch.dict(os.environ, env, clear=True):
            spec = _runtime_endpoint_spec(2)
        self.assertEqual(spec.telnet_port_base, 30020)
        self.assertEqual(spec.telnet_port_count, 10)
        self.assertEqual(spec.vsock_cid, 42)


class TestBuildComposePatch(unittest.TestCase):
    def _make_device(self, name="router", ip=None, mac=None):
        return DeviceConfig(
            name=name,
            proj_dir="/proj",
            config_path="/proj/config.yaml",
            networks=[DeviceNetAttachment(
                network_name="lan",
                iface="eth0",
                ip=ip,
                mac=mac,
            )],
        )

    def _make_networks(self):
        return {"lan": NetworkSpec(name="lan", port=MCAST_BASE_PORT)}

    def test_qemu_args_present(self):
        device = self._make_device(mac="52:54:00:aa:01:01")
        patch = _build_compose_patch(device, self._make_networks(), "/compose.yaml")
        args = patch["core"]["extra_qemu_args"]
        self.assertIn("-netdev socket,id=compose.0", args)
        self.assertIn(f"mcast={MCAST_GROUP}:{MCAST_BASE_PORT}", args)
        self.assertIn("-device virtio-net-pci", args)
        self.assertIn("52:54:00:aa:01:01", args)

    def test_auto_mac_when_none(self):
        device = self._make_device()
        patch = _build_compose_patch(device, self._make_networks(), "/compose.yaml")
        args = patch["core"]["extra_qemu_args"]
        self.assertIn("-device virtio-net-pci", args)
        # MAC auto-generated — just check it's plausible (xx:xx:xx:xx:xx:xx)
        import re
        self.assertTrue(re.search(r'mac=[0-9a-f]{2}(:[0-9a-f]{2}){5}', args))

    def test_no_static_files_without_ip(self):
        device = self._make_device()
        patch = _build_compose_patch(device, self._make_networks(), "/compose.yaml")
        self.assertNotIn("static_files", patch)

    def test_static_files_with_ip(self):
        device = self._make_device(ip="192.168.1.1/24")
        patch = _build_compose_patch(device, self._make_networks(), "/compose.yaml")
        self.assertIn("static_files", patch)
        sf = patch["static_files"]["/igloo/init.d/zz_compose_net"]
        self.assertEqual(sf["type"], "inline_file")
        self.assertIn("ip link set eth0 up", sf["contents"])
        self.assertIn("ip addr add 192.168.1.1/24 dev eth0", sf["contents"])
        self.assertIn("#!/igloo/utils/sh", sf["contents"])

    def test_config_overrides_applied(self):
        device = self._make_device()
        device.config_overrides = {"core": {"timeout": 999}}
        patch = _build_compose_patch(device, self._make_networks(), "/compose.yaml")
        self.assertEqual(patch["core"]["timeout"], 999)
        # extra_qemu_args should still be present alongside timeout
        self.assertIn("extra_qemu_args", patch["core"])

    def test_multiple_networks(self):
        networks = {
            "lan": NetworkSpec(name="lan", port=MCAST_BASE_PORT),
            "mgmt": NetworkSpec(name="mgmt", port=MCAST_BASE_PORT + 1),
        }
        device = DeviceConfig(
            name="router",
            proj_dir="/proj",
            config_path="/proj/config.yaml",
            networks=[
                DeviceNetAttachment("lan", "eth0", ip=None, mac="52:54:00:aa:01:01"),
                DeviceNetAttachment("mgmt", "eth1", ip=None, mac="52:54:00:aa:01:02"),
            ],
        )
        patch = _build_compose_patch(device, networks, "/compose.yaml")
        args = patch["core"]["extra_qemu_args"]
        self.assertIn("compose.0", args)
        self.assertIn("compose.1", args)
        self.assertIn(f":{MCAST_BASE_PORT}", args)
        self.assertIn(f":{MCAST_BASE_PORT + 1}", args)


class TestLoadCompose(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.router_dir = _make_project_dir(self.tmpdir, "router")
        self.client_dir = _make_project_dir(self.tmpdir, "client")
        self.compose_path = os.path.join(self.tmpdir, "compose.yaml")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _write_compose(self, content):
        with open(self.compose_path, "w") as f:
            f.write(content)

    def test_parse_minimal(self):
        self._write_compose(MINIMAL_COMPOSE.format(
            router_dir=self.router_dir, client_dir=self.client_dir
        ))
        cfg = load_compose(self.compose_path)
        self.assertIsInstance(cfg, ComposeConfig)
        self.assertEqual(cfg.version, 1)
        self.assertIn("lan", cfg.networks)
        self.assertIn("router", cfg.devices)
        self.assertIn("client", cfg.devices)

    def test_port_assignment(self):
        self._write_compose(MINIMAL_COMPOSE.format(
            router_dir=self.router_dir, client_dir=self.client_dir
        ))
        cfg = load_compose(self.compose_path)
        self.assertEqual(cfg.networks["lan"].port, MCAST_BASE_PORT)

    def test_ports_unique_across_networks(self):
        content = f"""\
version: 1
networks:
  alpha:
  beta:
  gamma:
devices:
  dev:
    project: {self.router_dir}
    networks:
      alpha:
        iface: eth0
      beta:
        iface: eth1
      gamma:
        iface: eth2
"""
        self._write_compose(content)
        cfg = load_compose(self.compose_path)
        ports = [cfg.networks[n].port for n in cfg.networks]
        self.assertEqual(len(ports), len(set(ports)), "ports must be unique")

    def test_missing_project_raises(self):
        content = """\
version: 1
networks:
  lan:
devices:
  router:
    project: ./nonexistent
    networks:
      lan:
        iface: eth0
"""
        self._write_compose(content)
        with self.assertRaises(ValueError, msg="Should raise on missing project dir"):
            load_compose(self.compose_path)

    def test_unknown_network_raises(self):
        content = f"""\
version: 1
networks:
  lan:
devices:
  router:
    project: {self.router_dir}
    networks:
      badnet:
        iface: eth0
"""
        self._write_compose(content)
        with self.assertRaises(ValueError):
            load_compose(self.compose_path)

    def test_missing_iface_raises(self):
        content = f"""\
version: 1
networks:
  lan:
devices:
  router:
    project: {self.router_dir}
    networks:
      lan:
        ip: 192.168.1.1/24
"""
        self._write_compose(content)
        with self.assertRaises(ValueError):
            load_compose(self.compose_path)

    def test_mac_in_attachment(self):
        self._write_compose(MINIMAL_COMPOSE.format(
            router_dir=self.router_dir, client_dir=self.client_dir
        ))
        cfg = load_compose(self.compose_path)
        router_net = cfg.devices["router"].networks[0]
        self.assertEqual(router_net.mac, "52:54:00:aa:01:01")

    def test_no_mac_in_attachment(self):
        self._write_compose(MINIMAL_COMPOSE.format(
            router_dir=self.router_dir, client_dir=self.client_dir
        ))
        cfg = load_compose(self.compose_path)
        client_net = cfg.devices["client"].networks[0]
        self.assertIsNone(client_net.mac)  # auto-generated later

    def test_relative_project_path(self):
        """project: path is relative to compose.yaml location."""
        content = """\
version: 1
networks:
  lan:
devices:
  router:
    project: ./router
    networks:
      lan:
        iface: eth0
"""
        self._write_compose(content)
        cfg = load_compose(self.compose_path)
        self.assertEqual(cfg.devices["router"].proj_dir, self.router_dir)


class TestComposeOutputDirs(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.router_dir = _make_project_dir(self.tmpdir, "router")
        self.client_dir = _make_project_dir(self.tmpdir, "client")
        self.compose_path = os.path.join(self.tmpdir, "compose.yaml")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _write_compose(self, extra=""):
        with open(self.compose_path, "w") as f:
            f.write(MINIMAL_COMPOSE.format(
                router_dir=self.router_dir,
                client_dir=self.client_dir,
            ))
            if extra:
                f.write(extra)

    def _run_compose(self, output=None, force=False, end_reason="guest_exit"):
        with patch("penguin.compose._run_device", return_value=({"nopanic": 1}, end_reason, None)):
            return run_compose(
                self.compose_path,
                output,
                timeout=1,
                force=force,
                verbose=False,
            )

    def test_default_output_rotates_and_updates_latest(self):
        self._write_compose()

        self._run_compose()
        base = os.path.join(self.tmpdir, "results")
        self.assertTrue(os.path.isdir(os.path.join(base, "0")))
        self.assertTrue(os.path.isfile(os.path.join(base, "0", "compose_summary.yaml")))
        self.assertTrue(os.path.islink(os.path.join(base, "latest")))
        self.assertEqual(os.readlink(os.path.join(base, "latest")), "./0")

        self._run_compose()
        self.assertTrue(os.path.isdir(os.path.join(base, "1")))
        self.assertTrue(os.path.isfile(os.path.join(base, "1", "compose_summary.yaml")))
        self.assertEqual(os.readlink(os.path.join(base, "latest")), "./1")

    def test_configured_output_base_rotates(self):
        self._write_compose("""\

output:
  base_dir: ./custom_compose_results
""")

        self._run_compose()
        base = os.path.join(self.tmpdir, "custom_compose_results")
        self.assertTrue(os.path.isdir(os.path.join(base, "0")))
        self.assertEqual(os.readlink(os.path.join(base, "latest")), "./0")

    def test_explicit_output_is_exact_path(self):
        self._write_compose()
        output = os.path.join(self.tmpdir, "my_results")

        self._run_compose(output=output)

        self.assertTrue(os.path.isfile(os.path.join(output, "compose_summary.yaml")))
        self.assertFalse(os.path.exists(os.path.join(output, "0")))

    def test_explicit_output_requires_force_when_existing(self):
        self._write_compose()
        output = os.path.join(self.tmpdir, "my_results")
        os.makedirs(output)
        marker = os.path.join(output, "marker")
        with open(marker, "w") as f:
            f.write("old")

        with self.assertRaises(RuntimeError):
            self._run_compose(output=output)

        self._run_compose(output=output, force=True)
        self.assertTrue(os.path.isfile(os.path.join(output, "compose_summary.yaml")))
        self.assertFalse(os.path.exists(marker))

    def test_returns_each_devices_end_reason(self):
        self._write_compose()
        self.assertEqual(self._run_compose(end_reason="sigterm"),
                         {"router": "sigterm", "client": "sigterm"})

    def _summary(self):
        with open(os.path.join(self.tmpdir, "results", "latest", "compose_summary.yaml")) as f:
            return yaml.safe_load(f)["devices"]

    def _failed_reasons(self):
        """The end reasons of a compose run in which a device failed."""
        with self.assertRaises(RunFailed) as e:
            run_compose(self.compose_path, None, timeout=1, force=False, verbose=False)
        return sorted(e.exception.end_reasons)

    def _run_with_one_bad_device(self, bad):
        """run_compose where the router does ``bad`` and the client times out."""
        def run_device(idx, device, *a):
            return bad() if device.name == "router" else ({"nopanic": 1}, "timeout", None)
        self._write_compose()
        with patch("penguin.compose._run_device", side_effect=run_device):
            return self._failed_reasons()

    def test_a_failed_device_is_in_the_summary(self):
        from penguin.manager import EmulationFailed

        def died():
            raise EmulationFailed("the emulation process exited with status 1", "emulator_error")

        def bad_config():
            raise RuntimeError("no init found")

        def plugin_raised():
            return {"nopanic": 1}, "plugin_error", "TypeError: x"

        for bad, reason, error, scores in [
                (died, "emulator_error", "the emulation process exited with status 1", {}),
                (bad_config, "setup_error", "no init found", {}),
                (plugin_raised, "plugin_error", "TypeError: x", {"nopanic": 1})]:
            with self.subTest(reason=reason):
                self.assertEqual(self._run_with_one_bad_device(bad), sorted([reason, "timeout"]))
                self.assertEqual(self._summary(), {
                    "router": {"scores": scores, "end_reason": reason, "error": error},
                    "client": {"scores": {"nopanic": 1}, "end_reason": "timeout", "error": None}})

    def test_a_device_whose_emulator_dies_fails(self):
        # Through the real _run_device and PandaRunner, with a dead child.
        from penguin import manager
        child = SimpleNamespace(pid=42, returncode=1, wait=lambda timeout=None: 1)
        config = {"core": {"kernel": "k"}, "env": {"igloo_init": "/init"}}
        self._write_compose()
        with patch("penguin.penguin_config.load_config", return_value=config), \
                patch.object(manager, "GRACEFUL_STOP", manager.GracefulStop()) as stop, \
                patch.object(stop, "install", lambda: True), \
                patch.object(manager.subprocess, "Popen", return_value=child):
            self.assertEqual(self._failed_reasons(), ["emulator_error", "emulator_error"])
        for device in self._summary().values():
            self.assertIn("exited with status 1", device["error"])

    def test_an_invalid_device_config_fails_that_device_only(self):
        # load_config exits the process, which left no compose_summary.yaml.
        self._write_compose()
        with patch("penguin.penguin_config.load_config", side_effect=SystemExit(1)):
            self.assertEqual(self._failed_reasons(), ["setup_error", "setup_error"])
        self.assertIn("config is not valid", self._summary()["router"]["error"])

    def test_utils_resolve_base_dir_uses_latest(self):
        self._write_compose()
        self._run_compose()
        self._run_compose()

        base = os.path.join(self.tmpdir, "results")

        self.assertEqual(
            _resolve_compose_dir(base),
            os.path.realpath(os.path.join(base, "1")),
        )

    def test_utils_resolve_project_root_uses_results_latest(self):
        self._write_compose()
        self._run_compose()
        self._run_compose()

        with patch("penguin.utils_cli.os.getcwd", return_value=self.tmpdir):
            self.assertEqual(
                _resolve_compose_dir(None),
                os.path.realpath(os.path.join(self.tmpdir, "results", "1")),
            )


class TestComposeCli(unittest.TestCase):
    def setUp(self):
        from penguin.manager import GracefulStop
        self.tmpdir = tempfile.mkdtemp()
        self.router_dir = _make_project_dir(self.tmpdir, "router")
        self.client_dir = _make_project_dir(self.tmpdir, "client")
        # A fresh stop state, and no real signal handlers in the test process.
        self.stop = GracefulStop()
        self.stop.install = lambda: True
        p = patch("penguin.__main__.GRACEFUL_STOP", self.stop)
        p.start()
        self.addCleanup(p.stop)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _compose_run_status(self, run_compose_effect):
        """Exit status of `penguin compose run` when run_compose does this."""
        from click.testing import CliRunner
        from penguin.__main__ import cli

        compose_project = os.path.join(self.tmpdir, "compose_project")
        os.makedirs(compose_project, exist_ok=True)
        with open(os.path.join(compose_project, "compose.yaml"), "w") as f:
            f.write("version: 1\n")
        with patch("penguin.__main__._startup_checks"), \
                patch("penguin.__main__.run_compose", side_effect=run_compose_effect):
            result = CliRunner().invoke(cli, ["compose", "run", compose_project])
        return result.exit_code

    def test_compose_run_exits_0_when_every_device_ended_by_itself(self):
        status = self._compose_run_status(
            lambda *a, **kw: {"router": "timeout", "client": "guest_exit"})
        self.assertEqual(status, 0)

    def test_compose_run_exits_1_when_a_device_failed(self):
        def failed(*a, **kw):
            raise RunFailed("emulator_error", "timeout")
        self.assertEqual(self._compose_run_status(failed), 1)

    def test_compose_run_exits_0_after_a_logged_plugin_error(self):
        status = self._compose_run_status(
            lambda *a, **kw: {"router": "plugin_error", "client": "timeout"})
        self.assertEqual(status, 0)

    def test_compose_run_exits_like_penguin_run_when_stopped(self):
        # Like `penguin run`: 143 for SIGTERM (also with the results written),
        # 130 for Ctrl+C, and the first stop signal counts.
        for received, code in [([signal.SIGTERM], 143),
                               ([signal.SIGUSR1], 143),
                               ([signal.SIGINT], 130),
                               ([signal.SIGTERM, signal.SIGINT], 143)]:
            with self.subTest(received=received):
                self.stop.stop_signal = None

                def stopped(*a, **kw):
                    for sig in received:
                        self.stop.stop_signal = self.stop.stop_signal or sig
                    return {"router": "sigterm", "client": "sigterm"}
                self.assertEqual(self._compose_run_status(stopped), code)

    def test_compose_run_exits_143_when_one_device_was_stopped_directly(self):
        # A stop signal sent to one emulation process (not to penguin) is
        # known from that device's end_reason.
        status = self._compose_run_status(
            lambda *a, **kw: {"router": "timeout", "client": "sigusr1"})
        self.assertEqual(status, 143)

    def test_compose_run_exits_130_on_ctrl_c_with_nothing_running(self):
        def interrupted(*a, **kw):
            raise KeyboardInterrupt
        self.assertEqual(self._compose_run_status(interrupted), 130)

    def test_compose_shortcut_exits_143_when_stopped(self):
        from click.testing import CliRunner
        from penguin.__main__ import cli

        def stopped(*a, **kw):
            self.stop.stop_signal = signal.SIGTERM
            return {"router": "sigterm", "client": "sigterm"}
        compose_path = os.path.join(self.tmpdir, "compose.yaml")
        with patch("penguin.__main__._startup_checks"), \
                patch("penguin.__main__.scaffold_compose", return_value=compose_path), \
                patch("penguin.__main__.run_compose", side_effect=stopped):
            result = CliRunner().invoke(cli, ["compose", self.router_dir, self.client_dir])
        self.assertEqual(result.exit_code, 143, result.output)

    def test_single_project_dir_is_rejected(self):
        from click.testing import CliRunner
        from penguin.__main__ import cli

        with patch("penguin.__main__._startup_checks"), \
                patch("penguin.__main__.scaffold_compose") as scaffold, \
                patch("penguin.__main__.run_compose") as run:
            result = CliRunner().invoke(cli, ["compose", self.router_dir])

        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("single-device project", result.output)
        self.assertIn("penguin run", result.output)
        scaffold.assert_not_called()
        run.assert_not_called()

    def test_compose_init_scaffolds_without_running(self):
        from click.testing import CliRunner
        from penguin.__main__ import cli

        compose_path = os.path.join(self.tmpdir, "compose.yaml")
        with patch("penguin.__main__._startup_checks"), \
                patch("penguin.__main__.scaffold_compose", return_value=compose_path) as scaffold, \
                patch("penguin.__main__.run_compose") as run:
            result = CliRunner().invoke(
                cli, ["compose", "init", self.router_dir, self.client_dir]
            )

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn(compose_path, result.output)
        scaffold.assert_called_once_with(
            [self.router_dir, self.client_dir], name=None
        )
        run.assert_not_called()

    def test_compose_init_requires_two_projects(self):
        from click.testing import CliRunner
        from penguin.__main__ import cli

        with patch("penguin.__main__._startup_checks"), \
                patch("penguin.__main__.scaffold_compose") as scaffold, \
                patch("penguin.__main__.run_compose") as run:
            result = CliRunner().invoke(
                cli, ["compose", "init", self.router_dir]
            )

        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("two-or-more project directories", result.output)
        scaffold.assert_not_called()
        run.assert_not_called()

    def test_compose_run_uses_existing_compose_project(self):
        from click.testing import CliRunner
        from penguin.__main__ import cli

        compose_project = os.path.join(self.tmpdir, "compose_project")
        os.makedirs(compose_project)
        compose_path = os.path.join(compose_project, "compose.yaml")
        with open(compose_path, "w") as f:
            f.write("version: 1\n")

        output = os.path.join(self.tmpdir, "out")
        with patch("penguin.__main__._startup_checks"), \
                patch("penguin.__main__.scaffold_compose") as scaffold, \
                patch("penguin.__main__.run_compose") as run:
            result = CliRunner().invoke(
                cli,
                [
                    "compose", "run", compose_project,
                    "--timeout", "10", "--output", output, "--force",
                ],
            )

        self.assertEqual(result.exit_code, 0, result.output)
        scaffold.assert_not_called()
        run.assert_called_once_with(
            compose_path, output, timeout=10, force=True, verbose=False
        )

    def test_shortcut_scaffolds_and_runs_project_dirs(self):
        from click.testing import CliRunner
        from penguin.__main__ import cli

        compose_path = os.path.join(self.tmpdir, "compose.yaml")
        with patch("penguin.__main__._startup_checks"), \
                patch("penguin.__main__.scaffold_compose", return_value=compose_path) as scaffold, \
                patch("penguin.__main__.run_compose") as run:
            result = CliRunner().invoke(
                cli, ["compose", self.router_dir, self.client_dir, "--timeout", "10"]
            )

        self.assertEqual(result.exit_code, 0, result.output)
        scaffold.assert_called_once_with([self.router_dir, self.client_dir])
        run.assert_called_once_with(
            compose_path, None, timeout=10, force=False, verbose=False
        )


class TestScaffoldCompose(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        # Layout: tmpdir/projects/<name>/ — scaffold base = tmpdir
        self.projects_dir = os.path.join(self.tmpdir, "projects")
        os.makedirs(self.projects_dir)
        self.router_dir = _make_project_dir(self.projects_dir, "router")
        self.client_dir = _make_project_dir(self.projects_dir, "client")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_happy_path(self):
        compose_path = scaffold_compose([self.router_dir, self.client_dir])
        self.assertTrue(os.path.isabs(compose_path))
        self.assertTrue(os.path.isfile(compose_path))

        scaffold_dir = os.path.dirname(compose_path)
        # Default name is the device basenames joined with '_'.
        self.assertEqual(
            scaffold_dir,
            os.path.join(self.tmpdir, "compose_projects", "router_client"),
        )

        import yaml as _yaml
        with open(compose_path) as f:
            data = _yaml.safe_load(f)

        self.assertEqual(data["version"], 1)
        self.assertIn("lan", data["networks"])
        self.assertEqual(data["networks"]["lan"]["subnet"], "192.168.1.0/24")
        self.assertEqual(set(data["devices"].keys()), {"router", "client"})

        router = data["devices"]["router"]
        client = data["devices"]["client"]
        self.assertEqual(router["networks"]["lan"]["ip"], "192.168.1.1/24")
        self.assertEqual(router["networks"]["lan"]["iface"], "eth0")
        self.assertEqual(client["networks"]["lan"]["ip"], "192.168.1.2/24")
        self.assertEqual(client["networks"]["lan"]["iface"], "eth0")

        # Project paths should be relative
        self.assertFalse(os.path.isabs(router["project"]))
        self.assertFalse(os.path.isabs(client["project"]))
        # And resolve back to the real project dirs
        self.assertEqual(
            os.path.realpath(os.path.join(scaffold_dir, router["project"])),
            self.router_dir,
        )
        self.assertEqual(
            os.path.realpath(os.path.join(scaffold_dir, client["project"])),
            self.client_dir,
        )

    def test_custom_name(self):
        compose_path = scaffold_compose(
            [self.router_dir, self.client_dir], name="my_setup"
        )
        self.assertEqual(
            os.path.dirname(compose_path),
            os.path.join(self.tmpdir, "compose_projects", "my_setup"),
        )

    def test_rejects_invalid_name(self):
        for bad in ("", ".", "..", "../etc", "has space", "with/slash", "back\\slash"):
            with self.assertRaises(ValueError, msg=f"should reject {bad!r}"):
                scaffold_compose([self.router_dir, self.client_dir], name=bad)

    def test_rejects_too_long_name(self):
        from penguin.compose import MAX_COMPOSE_NAME_LEN
        # exactly at the limit succeeds; one over fails.
        ok_name = "a" * MAX_COMPOSE_NAME_LEN
        compose_path = scaffold_compose(
            [self.router_dir, self.client_dir], name=ok_name
        )
        self.assertEqual(os.path.basename(os.path.dirname(compose_path)), ok_name)

        too_long = "a" * (MAX_COMPOSE_NAME_LEN + 1)
        with self.assertRaises(ValueError) as cm:
            scaffold_compose([self.router_dir, self.client_dir], name=too_long)
        self.assertIn(str(MAX_COMPOSE_NAME_LEN), str(cm.exception))

    def test_rejects_too_long_default_name(self):
        from penguin.compose import MAX_COMPOSE_NAME_LEN
        # Build enough projects that the joined default name exceeds the cap.
        # Each basename is "longproj_NN" plus underscore separators.
        many = []
        for i in range(20):
            many.append(_make_project_dir(self.projects_dir, f"longproj_{i:02d}"))
        with self.assertRaises(ValueError) as cm:
            scaffold_compose(many)
        msg = str(cm.exception)
        # Hint that --name is the way out, and surface the cap.
        self.assertIn("--name", msg)
        self.assertIn(str(MAX_COMPOSE_NAME_LEN), msg)

    def test_refuses_existing_scaffold_dir(self):
        os.makedirs(os.path.join(self.tmpdir, "compose_projects", "router_client"))
        with self.assertRaises(RuntimeError):
            scaffold_compose([self.router_dir, self.client_dir])

    def test_duplicate_basenames_error(self):
        # Two different project paths with the same basename "router"
        other = os.path.join(self.tmpdir, "elsewhere")
        os.makedirs(other)
        dup = _make_project_dir(other, "router")
        with self.assertRaises(ValueError):
            scaffold_compose([self.router_dir, dup])

    def test_missing_config_yaml_errors(self):
        bare = os.path.join(self.tmpdir, "bare_proj")
        os.makedirs(bare)
        with self.assertRaises(ValueError):
            scaffold_compose([self.router_dir, bare])


class TestFlattenedDeviceLayout(unittest.TestCase):
    """Compose bookkeeping must land under .compose/<device>/, not <device>/."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.proj_dir = _make_project_dir(self.tmpdir, "router")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_prepare_device_run_writes_into_meta_dir(self):
        device = DeviceConfig(
            name="router",
            proj_dir=self.proj_dir,
            config_path=os.path.join(self.proj_dir, "config.yaml"),
            networks=[DeviceNetAttachment(
                network_name="lan",
                iface="eth0",
                ip="192.168.1.1/24",
                mac="52:54:00:aa:01:01",
            )],
        )
        networks = {"lan": NetworkSpec(name="lan", port=MCAST_BASE_PORT)}

        run_dir = os.path.join(self.tmpdir, "run0")
        device_meta_dir = os.path.join(run_dir, ".compose", "router")
        device_out_dir = os.path.join(run_dir, "router")
        os.makedirs(device_out_dir)

        derived = _prepare_device_run(
            device, networks, "/compose.yaml", device_meta_dir,
        )

        # Bookkeeping must be in .compose/router/, not in router/
        self.assertTrue(os.path.isfile(
            os.path.join(device_meta_dir, "patch_compose_net.yaml")
        ))
        self.assertTrue(os.path.isfile(
            os.path.join(device_meta_dir, "derived_config.yaml")
        ))
        self.assertEqual(
            derived, os.path.join(device_meta_dir, "derived_config.yaml"),
        )
        # Device out dir stays clean of compose metadata
        self.assertFalse(os.path.exists(
            os.path.join(device_out_dir, "patch_compose_net.yaml")
        ))
        self.assertFalse(os.path.exists(
            os.path.join(device_out_dir, "derived_config.yaml")
        ))

    def test_utils_list_instances_reads_flattened_meta_dir(self):
        import yaml as _yaml

        run_dir = os.path.join(self.tmpdir, "results", "0")
        device_meta_dir = os.path.join(run_dir, ".compose", "router")
        device_out_dir = os.path.join(run_dir, "router")
        os.makedirs(device_meta_dir)
        os.makedirs(device_out_dir)
        with open(os.path.join(run_dir, "compose.yaml"), "w") as f:
            f.write("version: 1\n")
        with open(os.path.join(run_dir, "compose_summary.yaml"), "w") as f:
            f.write("devices: {}\n")
        with open(os.path.join(device_out_dir, ".ran"), "w") as f:
            f.write("")
        with open(os.path.join(device_meta_dir, "derived_config.yaml"), "w") as f:
            _yaml.safe_dump({"core": {"extra_qemu_args": ""}}, f)
        with open(os.path.join(device_meta_dir, "instance.yaml"), "w") as f:
            _yaml.safe_dump({
                "name": "router",
                "output": "/stale/container/path/router",
                "telnet_port": 20000,
                "vsock_cid": 16,
                "networks": [{
                    "name": "lan",
                    "iface": "eth0",
                    "ip": "192.168.1.1/24",
                    "mcast": "230.0.0.1:11000",
                }],
            }, f)

        with patch("penguin.utils_cli._scan_qemu_processes", return_value=[]):
            devices = list_instances(run_dir)

        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["name"], "router")
        self.assertEqual(devices[0]["status"], "ok")
        self.assertEqual(devices[0]["output"], device_out_dir)
        self.assertEqual(devices[0]["telnet_port"], 20000)

        # It ran, but the guest's files could not be put in place.
        with open(os.path.join(device_out_dir, ".end_error"), "w") as f:
            f.write("host_path missing\n")
        with patch("penguin.utils_cli._scan_qemu_processes", return_value=[]):
            self.assertEqual(list_instances(run_dir)[0]["status"], "failed")


if __name__ == "__main__":
    unittest.main()
