"""A long NVRAM value reaches igloo_nvram_set's subscribers whole
(pyplugins/apis/events.py). No QEMU or guest."""

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from unittest.mock import Mock

import pytest

from penguin.testing import drive

EVENTS = Path(__file__).resolve().parents[2] / "pyplugins/apis/events.py"
NVRAM_SET, STRSTR = 109, 104


@pytest.fixture
def report(monkeypatch):
    """report(magic, *strings): what a subscriber gets, and the logger."""
    consts = ModuleType("hyper.consts")
    consts.igloo_hypercall_constants = Mock()
    monkeypatch.setitem(sys.modules, "hyper.consts", consts)
    spec = importlib.util.spec_from_file_location("events_under_test", EVENTS)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    def report(magic, *strings):
        def read_str(addr, max_len=4072):
            return strings[addr][:max_len]
            yield

        plugins = mod.plugins = Mock()
        plugins.mem.read_str = read_str
        events = mod.Events.__new__(mod.Events)
        events.panda, events.logger = Mock(), Mock()
        events._portalcall_handlers, events.callbacks = set(), {magic: "event"}
        subscriber = Mock(return_value=0)
        plugins.plugin_cbs = {events: {"event": [subscriber]}}
        events._setup_portalcall_handler(magic, mod.EVENTS[magic][1])
        handler = plugins.portalcall.portalcall.return_value.call_args.args[0]
        assert drive(handler(*range(len(strings)))) == 0
        return subscriber.call_args.args[1:], events.logger
    return report


def test_long_nvram_value_is_whole(report):
    args, logger = report(NVRAM_SET, "/nvram/cert", "v" * 20000)
    assert args == ("/nvram/cert", "v" * 20000)
    logger.warning.assert_not_called()


def test_a_cut_nvram_value_is_reported(report):
    args, logger = report(NVRAM_SET, "/nvram/cert", "v" * 70000)
    assert args == ("/nvram/cert", "v" * 65536)
    logger.warning.assert_called_once()


def test_other_strings_keep_the_default_limit(report):
    args, _logger = report(STRSTR, "h" * 5000, "needle")
    assert args == ("h" * 4072, "needle")
