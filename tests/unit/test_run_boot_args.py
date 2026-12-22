"""Boot arguments run_config assembles: RTC, CPU count, console log level."""
from unittest.mock import MagicMock

import pytest

import test_kvm_runner_final as runner
from penguin import penguin_run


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
