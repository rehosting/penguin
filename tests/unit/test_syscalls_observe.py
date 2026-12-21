"""Captured syscall subscriptions, including coexistence with the row logger."""
import struct
from collections import defaultdict
from functools import wraps
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import test_delivery_policy
import test_syscalls_logger_rows
from test_syscalls_logger_rows import _DB, _logger, _raw_record

api = test_delivery_policy.api
ring_module = test_syscalls_logger_rows.ring_module


@pytest.fixture
def observer(api):
    mod, obj = api
    obj.panda = Mock(bits=32)
    obj._hooks = {}
    obj._hook_proto_cache = {}
    obj._row_loggers = {}
    obj._row_info_by_id = {}
    obj._row_declined_count = 0
    obj._row_declined_names = set()
    obj._row_layout.update(nospec=1, ok=0)
    obj._handle_to_hook_ptr = {}
    obj._func_to_hook_ptrs = defaultdict(list)
    obj._name_to_hook_ptrs = defaultdict(list)
    obj._get_proto = Mock(return_value=mod.SyscallPrototype('sys_read', [
        ('int', 'fd'), ('char *', 'buf'), ('size_t', 'count')]))
    return mod, obj


def install(obj, hook=0x77):
    gen = obj._syscall_interrupt_handler()
    next(gen)
    with pytest.raises(StopIteration):
        gen.send(hook)


def test_reject_deferred_callback_bodies(observer):
    _, obj = observer

    def yielding(event):
        yield event

    async def coroutine(event):
        return event

    @wraps(yielding)
    def wrapped(event):
        return yielding(event)

    class AsyncSubscriber:
        async def __call__(self, event):
            yield event

    for callback in (yielding, coroutine, wrapped, AsyncSubscriber()):
        with pytest.raises(TypeError, match='non-yielding'):
            obj.observe('open')(callback)
    assert not obj._pending_hooks


def test_defaults_and_filters(observer):
    mod, obj = observer
    obj.observe('open', pid_filter=9, arg_filters=[42], comm_filter='sh', scope_filter=False)(list().append)
    install(obj)
    data = mod.plugins.kffi.new.call_args.args[1]
    assert data['name'] == 'open' and data['on_enter'] and not data['on_return']
    assert data['delivery'] == 1 and data['read_only'] and data['log_row']
    assert data['filter_pid'] == 9 and data['comm_filter'] == 'sh' and not data['scope_filter_enabled']
    assert data['arg_filters'][0] != data['arg_filters'][1]
    with pytest.raises(ValueError):
        obj.observe('open', phase='exit')
    with pytest.raises(TypeError):
        obj.observe('open', timely='ring')


@pytest.mark.parametrize('observer_first', [True, False])
def test_shared_spec_and_dispatch(observer, ring_module, tmp_path, observer_first):
    mod, obj = observer
    _, logger = _logger(tmp_path)
    logger.DB = _DB()
    seen = []
    obj.observe('*', phase='return', timely=False, retval_filter=mod.ValueFilter.error())(seen.append)
    install(obj)
    data = mod.plugins.kffi.new.call_args.args[1]
    assert data['on_all'] and data['on_return'] and not data['on_enter'] and data['delivery'] == 0
    rows = obj._row_loggers[data['subscription_id']]
    proto = obj._get_proto.return_value
    for p in (proto, mod.SyscallPrototype('sys_execveat', [('int', 'fd'), ('const char *', 'filename'),
                                                           ('const char *const *', 'argv'), ('int *', 'ptr')]),
              mod.SyscallPrototype('sys_renameat', [('int', 'olddfd'), ('char *', 'old'), ('int', 'newdfd')])):
        assert rows.log_row_spec(p) == logger.log_row_spec(p)
    obj._row_info_by_id[1] = (rows if observer_first else logger).log_row_info(proto)
    obj._row_loggers[0x78] = logger
    raw = bytearray(_raw_record(ring_module))
    raw[ring_module.HDR_LEN] = data['subscription_id']
    other = bytearray(raw)
    other[ring_module.HDR_LEN] = 0x78
    obj._on_syscall_records(ring_module.parse_records(raw + other + raw))
    assert obj._row_declined_count == 0
    assert logger.DB.rows[0]['arg0_repr'] == 'fd=0x3(/tmp)'
    assert seen == [mod.SyscallSnapshot('sys_read', 'return', (3, 16, 1), -2, 41, 42, 123456789, 2**40)] * 2
    with pytest.raises(AttributeError):
        seen[0].retval = 0
    assert not hasattr(seen[0], 'regs') and not hasattr(seen[0], 'hook')


@pytest.mark.parametrize('status', [None, 1, 2, 3], ids=['old-driver', 'nospec', 'unsupported', 'oversize'])
def test_live_fallback(observer, status):
    mod, obj = observer
    if status is None:
        obj._row_layout = False
    seen = []
    obj.observe('read')(seen.append)
    install(obj)
    obj._send_row_spec = Mock(return_value=iter(()))
    event = SimpleNamespace(hook=SimpleNamespace(address=0x77), syscall_name=b'sys_read',
                            args=[-1, 16, 1], argc=3, pid=42, tgid=41, time_ns=7, retval=123,
                            log_row_status=status, subscription_id=obj._hook_info[0x77].get('subscription_id', 0))
    mod.plugins.kffi.read_type_panda.return_value = event
    assert list(obj._syscall_event(0)) == []
    event.args[0] = 0
    assert seen == [mod.SyscallSnapshot('sys_read', 'enter', (0xffffffff, 16, 1), None, 41, 42, 7, None)]
    assert obj._send_row_spec.call_count == (status == 1)
    mod.plugins.kffi.read_type.assert_not_called()


def test_live_hook_still_receives_registers_and_can_write_back(observer, monkeypatch):
    mod, obj = observer
    seen = []
    obj.observe('*', phase='return')(seen.append)
    install(obj)
    regs = object()
    monkeypatch.setattr(mod, 'get_pt_regs_wrapper', lambda panda, raw: regs)

    @obj.syscall('read', on_return=True)
    def live(context, proto, event, *args):
        assert context is regs and args == (3, 16, 1)
        event.retval = 7

    install(obj, 0x78)

    class Event(SimpleNamespace):
        def __bytes__(self):
            return self.retval.to_bytes(4, 'little')

    event = Event(hook=SimpleNamespace(address=0x77), syscall_name=b'sys_read', args=[3, 16, 1], argc=3,
                  subscription_id=obj._hook_info[0x77]['subscription_id'],
                  pid=42, tgid=41, time_ns=7, retval=0xfffffffe, log_row_status=2, regs=SimpleNamespace(address=9))
    mod.plugins.kffi.read_type_panda.return_value = event
    mod.plugins.kffi.read_type.return_value = iter(())
    obj.panda.arch.get_arg.return_value = 123
    obj.panda.direct_syscall_event_writeback = True
    mod.plugins.mem.addr_mask = 0xffffffff
    assert list(obj._syscall_event(0)) == []
    event.hook.address = 0x78
    event.subscription_id = obj._hook_info[0x78]['subscription_id']
    assert list(obj._syscall_event(0)) == []
    assert seen[0].retval == -2 and len(seen) == 1
    mod.plugins.mem.write_bytes_panda.assert_called_once_with(0, 123, bytes(event))
    assert event.retval == 7


def test_vm_snapshot_keeps_observers_live_with_subscription_ids(observer):
    mod, obj = observer
    obj._snapshot_enabled = True
    obj._ring = None
    with pytest.raises(RuntimeError, match="VM snapshot"):
        _ = obj.log_ring
    obj._row_layout['exec_event'] = True
    seen = []
    obj.observe('read')(seen.append)
    install(obj)
    data = mod.plugins.kffi.new.call_args.args[1]
    assert not {'delivery', 'log_row'}.intersection(data)
    mod.plugins.kffi.read_type_panda.return_value = SimpleNamespace(
        hook=SimpleNamespace(address=0x77), syscall_name=b'sys_read', args=[3, 16, 1], argc=3,
        pid=42, tgid=41, time_ns=7, retval=0, subscription_id=data['subscription_id'])
    assert list(obj._syscall_event(0)) == []
    assert seen[0].args == (3, 16, 1) and seen[0].seq is None

    source = mod.plugins.Execs
    source.lock_delivery.return_value = 'sync'
    obj.syscall('on_sys_execve_enter', _exec_event=True)(lambda: None)
    install(obj, 0x78)
    source.lock_delivery.assert_called_once_with(False)
    assert 'exec_event' not in mod.plugins.kffi.new.call_args.args[1]
    assert obj._ring is None and not obj._row_loggers


def test_legacy_pointer_only_layout_never_requests_records(observer):
    mod, obj = observer
    obj._row_layout.pop('subscription_id')
    obj._ring = None
    seen = []
    obj.observe('read', timely=False)(seen.append)
    install(obj)
    data = mod.plugins.kffi.new.call_args.args[1]
    assert not {'subscription_id', 'read_only', 'delivery', 'log_row'}.intersection(data)
    assert obj._ring is None and not obj._row_loggers
    mod.plugins.kffi.read_type_panda.return_value = SimpleNamespace(
        hook=SimpleNamespace(address=0x77), syscall_name=b'sys_read', args=[3, 16, 1], argc=3,
        pid=42, tgid=41, time_ns=7, retval=0)
    assert list(obj._syscall_event(0)) == []
    assert seen[0].args == (3, 16, 1) and seen[0].seq is None


def test_unregister_in_batch_and_reuse_address(observer, ring_module):
    mod, obj = observer
    obj.logger = Mock()
    obj._ring.stats = {}
    obj._last_subscription_id = 1 << 40  # including on a 32-bit guest
    obj._row_info_by_id[1] = obj._hook_proto_cache[0x77] = obj._get_proto.return_value
    before, after = [], []

    @obj.observe('read')
    def first(event):
        before.append(event)
        obj.unregister(first)

    def record(enter=False):
        raw = bytearray(_raw_record(ring_module))
        raw[ring_module.HDR_LEN + 19] = int(enter)
        generation = mod.plugins.kffi.new.call_args.args[1]['subscription_id']
        struct.pack_into('<Q', raw, ring_module.HDR_LEN, generation)
        return ring_module.parse_records(raw)

    install(obj)
    old = record(enter=True)
    obj._on_syscall_records(old + old)
    # Both were captured before the guest unregistered: the live callback
    # stops at once, captured records are still delivered.
    assert len(before) == 2 and obj._row_cancelled_count == 0
    assert obj._row_loggers and not obj._hook_proto_cache and not obj._hook_info
    assert not obj._handle_to_hook_ptr and obj._pending_hooks == [('unregister', 0x77)]
    list(obj._syscall_interrupt_handler())
    # After the guest's reply: drained, then retired.
    obj._ring.drain.assert_called_with("unregister")
    assert not obj._row_loggers
    obj.observe('read', phase='return')(after.append)
    install(obj)  # allocator returned the same kernel address
    assert mod.plugins.kffi.new.call_args.args[1]['subscription_id'] == (1 << 40) + 2
    obj._on_syscall_records(old + record())
    assert len(before) == 2 and len(after) == 1 and after[0].phase == 'return'
    assert obj._row_declined_count == obj._row_cancelled_count == obj._ring.stats['cancelled'] == 1
    # A delayed live fallback captured under RCU must not hit the new handle either.
    mod.plugins.kffi.read_type_panda.return_value = SimpleNamespace(
        hook=SimpleNamespace(address=0x77), syscall_name=b'sys_read', subscription_id=(1 << 40) + 1, log_row_status=2)
    assert list(obj._syscall_event(0)) == [] and len(after) == 1


def test_generation_cannot_wrap(observer):
    mod, obj = observer
    obj._last_subscription_id = (1 << 64) - 1
    obj.observe('read')(list().append)
    with pytest.raises(OverflowError):
        next(obj._syscall_interrupt_handler())
    mod.plugins.kffi.new.assert_not_called()


@pytest.mark.parametrize('by', ['handle', 'function', 'name'])
def test_unregister_before_interrupt(observer, by):
    mod, obj = observer

    def listener(event):
        pass

    first = obj.observe('read')(listener)
    second = obj.observe('write')(listener)
    obj.unregister({'handle': first, 'function': listener, 'name': 'listener'}[by])
    if by == 'handle':
        install(obj)
        assert obj._handle_to_hook_ptr == {second: 0x77}
        assert mod.plugins.kffi.new.call_count == 1
    else:
        assert list(obj._syscall_interrupt_handler()) == []
        mod.plugins.kffi.new.assert_not_called()
    assert not obj._registering


def test_unregister_outstanding_and_detached_batch(observer):
    mod, obj = observer
    obj.observe('read')(list().append)
    obj.observe('write')(list().append)
    gen = obj._syscall_interrupt_handler()
    assert next(gen).op == mod.hop.HYPER_OP_REGISTER_SYSCALL_HOOK
    obj.unregister('append')
    undo = gen.send(0x77)
    assert undo.op == mod.hop.HYPER_OP_UNREGISTER_SYSCALL_HOOK and undo.addr == 0x77
    assert not obj._hooks and not obj._hook_info
    # Its consumer stays until the guest's reply, then the rings are drained.
    assert obj._row_loggers
    assert list(gen) == [] and not obj._registering and not obj._row_loggers
    assert mod.plugins.kffi.new.call_count == 1


def test_live_to_live_pointer_reuse(observer):
    mod, obj = observer
    handle = obj.syscall('read')(lambda *args: None)
    install(obj)
    old = obj._hook_info[0x77]['subscription_id']
    obj.unregister(handle)
    list(obj._syscall_interrupt_handler())
    obj.syscall('write')(lambda *args: pytest.fail('stale callback'))
    install(obj)
    assert obj._hook_info[0x77]['subscription_id'] != old and old != 0
    for generation in (old, 0):
        mod.plugins.kffi.read_type_panda.return_value = SimpleNamespace(
            hook=SimpleNamespace(address=0x77), syscall_name=b'sys_read', subscription_id=generation)
        assert list(obj._syscall_event(0)) == []
    obj._get_proto.assert_not_called()


@pytest.mark.parametrize('logger_first', [False, True])
def test_malformed_snapshot_metadata(observer, ring_module, tmp_path, logger_first):
    mod, obj = observer
    obj.logger = Mock()
    obj._ring.stats = defaultdict(int)
    seen = []
    obj.observe('read', phase='return')(seen.append)
    install(obj)
    generation = mod.plugins.kffi.new.call_args.args[1]['subscription_id']
    proto = obj._get_proto.return_value
    obj._row_info_by_id[1] = _logger(tmp_path)[1].log_row_info(proto) if logger_first else proto

    def record(flags, nargs):
        body = ring_module.SYSCALL_FIXED.pack(generation, -2, 1, nargs, flags, 0) + bytes(8 * nargs)
        return ring_module.HDR.pack(ring_module.REC_MAGIC_VER, ring_module.REC_SYSCALL,
                                    ring_module.HDR_LEN + len(body), 7, 8, 9, 10) + body

    raw = record(1, 3) + record(0, 2) + record(0, 4) + record(2, 3)  # compat return is valid
    obj._on_syscall_records(ring_module.parse_records(raw))
    assert obj._ring.stats['syscall_bad'] == obj._row_declined_count == 3
    assert len(seen) == 1 and seen[0].phase == 'return' and len(seen[0].args) == 3


def test_legacy_formatted_rows_keep_live_callback(observer, monkeypatch):
    mod, obj = observer
    regs = object()
    monkeypatch.setattr(mod, 'get_pt_regs_wrapper', lambda panda, raw: regs)
    legacy = Mock()
    legacy.log_row_spec.return_value = [('SYSCALL_LOG_DFD', 'dfd=', '', 1),
                                        ('SYSCALL_LOG_STR', 'path=', ''),
                                        ('SYSCALL_LOG_INT', 'flags=', '')]
    seen = []

    @obj.syscall('openat', read_only=True, log_row=legacy)
    def live(context, proto, event, *args):
        seen.append((context, proto, event.name, args))

    install(obj)
    data = mod.plugins.kffi.new.call_args.args[1]
    assert not {'log_row', 'read_only', 'delivery'}.intersection(data)
    assert not obj._row_loggers
    # A different hook using structured rows must not change this dispatch.
    obj.observe('*')(lambda snapshot: None)
    install(obj, 0x78)
    proto = mod.SyscallPrototype('sys_openat', [('int', 'dfd'), ('const char *', 'path'), ('int', 'flags')])
    obj._get_proto.return_value = proto
    event = SimpleNamespace(hook=SimpleNamespace(address=0x77), subscription_id=data['subscription_id'],
                            syscall_name=b'sys_openat', args=[3, 16, 1], argc=3, log_row_status=1,
                            regs=SimpleNamespace(address=9))
    mod.plugins.kffi.read_type_panda.return_value = event
    mod.plugins.kffi.read_type.return_value = iter(())
    assert list(obj._syscall_event(0)) == []
    assert seen == [(regs, proto, 'sys_openat', (3, 16, 1))]
    legacy.log_row_spec.assert_not_called()
    legacy.log_row.assert_not_called()


def test_builtin_loggers_opt_in_to_structured_records(observer, tmp_path):
    mod, obj = observer
    _, logger = _logger(tmp_path)
    return_rows = test_syscalls_logger_rows._module()._ReturnRows
    for hook, rows in enumerate((logger, return_rows(logger)), 0x77):
        obj.syscall('read', read_only=True, log_row=rows)(lambda *args: None)
        install(obj, hook)
        data = mod.plugins.kffi.new.call_args.args[1]
        assert data['log_row'] and data['read_only']
        assert obj._row_loggers[data['subscription_id']] is rows


def test_unregister_during_registration_publication(observer, monkeypatch):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    _, obj = observer
    handle = obj.observe('read')(list().append)
    publish = obj._publish_hook
    attempting = threading.Event()

    def cancel():
        attempting.set()
        obj.unregister(handle)

    def paused(*args):
        # Pending marker removed, active mapping not yet visible. A timer
        # must wait for the entire publication before looking up the handle.
        nonlocal future
        future = pool.submit(cancel)
        assert attempting.wait(5)
        assert not future.done()
        publish(*args)

    future = None
    monkeypatch.setattr(obj, '_publish_hook', paused)
    with ThreadPoolExecutor(max_workers=1) as pool:
        install(obj)
        future.result(timeout=5)
    assert not obj._registering and not obj._hooks
    assert obj._pending_hooks == [('unregister', 0x77)]
    # Retired after the guest's reply to the unregister.
    list(obj._syscall_interrupt_handler())
    assert not obj._row_loggers


def test_yielded_method_cannot_cache_over_new_registration(observer, monkeypatch):
    mod, obj = observer
    seen = []

    def old(self, *args):
        seen.append('old')

    old.__qualname__ = 'Owner.old'
    mod.plugins.Owner = SimpleNamespace(old=lambda *args: seen.append('old'))
    handle = obj.syscall('read', read_only=True)(old)
    install(obj)
    assert obj._hooks[0x77][2]
    mod.plugins.kffi.read_type_panda.return_value = SimpleNamespace(
        hook=SimpleNamespace(address=0x77), syscall_name=b'sys_read', args=[], argc=0,
        regs=SimpleNamespace(address=9), subscription_id=obj._hook_info[0x77]['subscription_id'])
    monkeypatch.setattr(mod, 'get_pt_regs_wrapper', lambda *args: object())
    mod.plugins.kffi.read_type.return_value = iter(['read registers'])
    gen = obj._syscall_event(0)
    assert next(gen) == 'read registers'
    obj.unregister(handle)
    list(obj._syscall_interrupt_handler())
    obj.syscall('write', read_only=True)(lambda *args: seen.append('new'))
    install(obj)
    replacement = obj._hooks[0x77]
    assert list(gen) == [] and seen == ['old']
    assert obj._hooks[0x77] is replacement
