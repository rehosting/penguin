"""Exercise registration against policy-capable and v1 driver layouts."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
import sys
import threading

import pytest
from penguin.testing import load_module


@pytest.fixture
def api(igloo_ko_isf, monkeypatch):
    path = Path(__file__).resolve().parents[2] / 'pyplugins/apis/syscalls.py'
    mod, mgr = load_module(str(path), real_isf=igloo_ko_isf)
    obj = mod.Syscalls.__new__(mod.Syscalls)
    obj._row_layout = {'delivery': True, 'subscription_id': True}
    obj._ring_cfg = {}
    obj._hook_info = {}
    obj._pending_hooks = []
    obj._registering = {}
    obj._exec_routes = {}
    obj._row_loggers = {}
    obj._unregister_subs = {}
    obj._hook_lock = threading.RLock()
    obj._ring = Mock(lock=threading.RLock(), mode=2, held=[], next_seq=1)
    plugins = Mock()
    plugins.kffi.new.return_value = b'hook'
    monkeypatch.setattr(mod, 'plugins', plugins)
    return mod, obj


def test_event_defaults_and_resolution(api):
    mod, obj = api
    resolve = mod.resolve_delivery
    assert resolve('exec') == resolve('syscall') == 'ring'
    assert resolve('bind') == resolve('crash') == 'ring+flush'
    assert resolve('bind', 'ring') == 'ring'
    assert resolve('bind', None, 'ring') == 'ring+flush'
    assert resolve('exec', 'sync', 'ring+flush', 'ring') == 'sync'
    assert resolve('exec', 'ring', intervention=True) == 'sync'
    with pytest.raises(ValueError):
        obj.syscall(delivery='host')
    with pytest.raises(ValueError):
        obj.configure_log_ring(delivery='flush')


def test_live_hook_not_promoted_to_record_even_with_buffered_logger(api):
    mod, obj = api
    obj.configure_log_ring(mode='host')
    obj.syscall('on_sys_open_enter', comm_filter='my_program')(lambda: None)
    config, _ = obj._pending_hooks.pop()
    next(obj._register_syscall_hook(config))
    data = mod.plugins.kffi.new.call_args.args[1]
    assert data['on_enter'] and not data['on_return']
    assert data['comm_filter_enabled'] and data['comm_filter'] == 'my_program'
    assert not data.get('read_only') and not data.get('log_row')
    assert data['subscription_id'] == 1
    assert 'delivery' not in data


def register(api, **kwargs):
    mod, obj = api
    obj.syscall('on_all_sys_return', log_row=Mock(structured_rows=True), **kwargs)(lambda: None)
    config, _ = obj._pending_hooks.pop()
    next(obj._register_syscall_hook(config))
    return mod.plugins.kffi.new.call_args.args[1]


@pytest.mark.parametrize('delivery,wire', [(None, 0), ('ring', 0), ('ring+flush', 1), ('sync', 2)])
def test_registration(api, delivery, wire):
    mod, obj = api
    data = register(api, read_only=True, delivery=delivery)
    assert data['delivery'] == wire and data['read_only'] and data['log_row']
    obj._row_layout['delivery'] = False
    old = register(api, read_only=True, delivery=delivery)
    assert 'delivery' not in old
    assert old['read_only'] == (wire == 0)
    assert old['log_row']


def test_config_floor_verification_and_intervention(api):
    mod, obj = api
    obj.configure_log_ring(mode='host', delivery='ring+flush')
    assert register(api, read_only=True, delivery='ring')['delivery'] == 1
    assert register(api, read_only=True, delivery='sync')['delivery'] == 2
    verify = register(api, read_only=True, log_row_fast=False)
    assert not verify['read_only'] and verify['delivery'] == 2
    intervention = register(api, read_only=False, delivery='ring')
    assert not {'read_only', 'log_row', 'delivery'}.intersection(intervention)


@pytest.mark.parametrize('fast', [False, True])
@pytest.mark.parametrize('mode', [2, 3])
def test_piggyback_sync_not_queued(api, fast, mode, monkeypatch):
    mod, obj = api
    obj._ring.mode = mode
    obj._on_syscall_records = Mock()
    obj._hook_info[42] = {'log_row_fast': fast}
    rec = SimpleNamespace(seq=7)
    fake = SimpleNamespace(RING_MODES=(2, 3), parse_records=lambda buf: [rec])
    monkeypatch.setitem(sys.modules, 'apis.log_ring', fake)
    sce = SimpleNamespace(log_row=123, log_row_len=32)
    assert obj._piggyback_record(0, sce, obj._hook_info[42]) == (fast, None if fast else 7)
    obj._ring.before_sync_locked.assert_called_once_with(7, verifying=not fast)
    obj._ring.merge.assert_not_called()
    if fast:
        obj._on_syscall_records.assert_called_once_with([rec])
        obj._ring.note_sync.assert_called_once_with(7)
    else:
        obj._on_syscall_records.assert_not_called()
        obj._ring.note_sync.assert_not_called()


@pytest.mark.parametrize('capable,mode,wire', [(True, 'ring', 0), (True, 'ring+flush', 1),
                                               (True, 'sync', None), (False, 'ring', None)])
def test_exec_registration_without_syscall_logger(api, monkeypatch, capable, mode, wire):
    mod, obj = api
    obj._row_layout['exec_event'] = capable
    obj._ring.consumers = {}
    obj._send_ring_config = Mock(return_value=iter(()))
    source = mod.plugins.Execs
    source.lock_delivery.side_effect = lambda supported: mode if supported else 'sync'
    monkeypatch.setitem(sys.modules, 'apis.log_ring', SimpleNamespace(REC_EXEC=3))
    obj.syscall('on_sys_execve_enter', _exec_event=True)(lambda: None)
    config, _ = obj._pending_hooks.pop()
    next(obj._register_syscall_hook(config))
    data = mod.plugins.kffi.new.call_args.args[1]
    assert data['subscription_id'] == 1
    assert data['on_enter'] and not data['on_return'] and data['scope_filter_enabled']
    assert not config['read_only'] and 'log_row' not in data
    if wire is None:
        assert 'exec_event' not in data and not obj._ring.consumers
        assert not data.get('read_only') and not obj._exec_routes
        obj._send_ring_config.assert_not_called()
    else:
        # Snapshots only for an observe-only hook; routed by its ID from
        # before the guest can capture one.
        assert data['exec_event'] and data['delivery'] == wire and data['read_only']
        assert obj._ring.consumers == {3: obj._on_exec_records}
        assert obj._exec_routes == {1: source.on_records}
        obj._send_ring_config.assert_called_once()
