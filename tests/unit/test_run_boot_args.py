"""Boot arguments run_config assembles: RTC, CPU count, console log level."""
from unittest.mock import MagicMock

import pytest

import test_kvm_runner_final as runner
from penguin import manager, penguin_run


@pytest.fixture
def boot(monkeypatch):
    """Run run_config up to plugin start; return (QEMU argv, logger, metadata)."""
    case = runner.TestKVMRunnerSelection()
    case.setUp()
    logger, metadata = MagicMock(), {}
    monkeypatch.setattr(penguin_run, "getColoredLogger", lambda *_: logger)
    monkeypatch.setattr(penguin_run, "_write_runtime_metadata", lambda _, m: metadata.update(m))

    def run(**core):
        qemu = case._configure("qemu")
        case.mock_load_config.return_value["core"].update(core)
        case._run()
        return qemu.panda_args, logger, metadata

    yield run
    case.doCleanups()


def _infos(logger):
    return [c.args[0] for c in logger.info.call_args_list]


def test_rtc_follows_the_guest_clock(boot):
    argv, _, _ = boot()
    assert argv[argv.index("-rtc") + 1] == "base=2023-01-01T00:00:00,clock=vm"


@pytest.mark.parametrize("smp, cpus", [(1, 1), (4, 4), (None, 1)])
def test_cpu_count_is_logged_and_recorded(boot, smp, cpus):
    argv, logger, metadata = boot(smp=smp)
    assert f"Guest CPUs: {cpus}" in _infos(logger)
    assert metadata["cpus"] == cpus
    if cpus == 1:
        assert "-smp" not in argv
    else:
        assert argv[argv.index("-smp") + 1] == str(cpus)


@pytest.mark.parametrize("cmdline", [
    "quiet user_debug=31",
    "loglevel=8 quiet initcall_debug",      # the later one wins
    "user_debug=31",                        # the default level (7) hides KERN_DEBUG
    "quiet mtdcore.dyndbg=+p",
])
def test_hidden_debug_messages_warn(cmdline):
    logger = MagicMock()
    penguin_run.check_kernel_quiet(cmdline, logger)
    logger.warning.assert_called_once()
    assert "ignore_loglevel" in logger.warning.call_args.args[0]


@pytest.mark.parametrize("cmdline", [
    "quiet",
    "quiet user_debug=31 ignore_loglevel",
    "quiet loglevel=8 user_debug=31",
    "quiet debug initcall_debug",
])
def test_visible_or_absent_debug_messages_do_not_warn(cmdline):
    logger = MagicMock()
    penguin_run.check_kernel_quiet(cmdline, logger)
    logger.warning.assert_not_called()


def test_a_timeout_argument_overrides_the_config(boot):
    boot(timeout=300)
    conf = penguin_run.load_config.return_value
    assert conf["core"]["timeout"] == 300
    with pytest.raises(runner._StopAfterSelection):
        penguin_run.run_config("/fake/proj", "/fake/config.yaml", "/fake/out", timeout=20)
    assert conf["core"]["timeout"] == 20


def test_an_ordinary_run_restores_no_snapshot(boot):
    argv, _, _ = boot()
    assert "-loadvm" not in argv


@pytest.mark.parametrize("given, expected", [
    ({}, dict(init=None, timeout=None, show_output=False, verbose=False, resolved_kernel=None)),
    (dict(init="/sbin/init", timeout=90, show_output=True, verbose=True, resolved_kernel="/k/vmlinux"),) * 2,
    (dict(timeout=90),
     dict(init=None, timeout=90, show_output=False, verbose=False, resolved_kernel=None)),
    (dict(resolved_kernel="/k/vmlinux"),
     dict(init=None, timeout=None, show_output=False, verbose=False, resolved_kernel="/k/vmlinux")),
])
def test_the_runner_and_the_emulation_agree_on_the_options(tmp_path, monkeypatch, given, expected):
    """PandaRunner passes its options to penguin_run on the command line, by
    position; penguin_run.main must read back what was given."""
    conf = tmp_path / "config.yaml"
    conf.write_text("")
    (tmp_path / ".ran").touch()
    cmds = []

    def spawn(cmd, env=None):
        cmds.append(cmd)
        return MagicMock(returncode=0)

    guard = MagicMock(stop_signal=None, spawn=spawn)
    monkeypatch.setattr(manager, "GRACEFUL_STOP", guard)
    manager.PandaRunner().run(str(conf), str(tmp_path), str(tmp_path), **given)

    seen = {}

    def run_config(proj_dir, config, out_dir, logger, init, timeout, show_output, verbose,
                   resolved_kernel):
        seen.update(init=init, timeout=timeout, show_output=show_output, verbose=verbose,
                    resolved_kernel=resolved_kernel, dirs=(proj_dir, config, out_dir))

    monkeypatch.setattr(penguin_run, "run_config", run_config)
    monkeypatch.setattr(penguin_run, "_defer_stop_signals", lambda: None)
    monkeypatch.setattr("sys.argv", cmds[0][2:])
    penguin_run.main()
    assert seen.pop("dirs") == (str(tmp_path), str(conf), str(tmp_path))
    assert seen == expected
