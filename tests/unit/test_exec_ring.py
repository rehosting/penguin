"""Exec entry snapshots, negotiation and live fallback without a running guest."""
from collections import Counter
from functools import wraps
from pathlib import Path
import struct
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from penguin.plugin_manager import IGLOOPluginManager, Plugin
from penguin.testing import load_module, load_pyplugin

ROOT = Path(__file__).resolve().parents[2] / 'pyplugins'


@pytest.fixture
def source(igloo_ko_isf):
    return load_pyplugin(str(ROOT / 'apis/execs.py'), real_isf=igloo_ko_isf)


@pytest.fixture
def exec_observer():
    module, _ = load_module(str(ROOT / 'apis/exec_events.py'))
    return module.exec_observer


def test_snapshot_payload(source):
    ffi = source.manager.kffi.ffi
    source.manager.kffi.sizeof = ffi.sizeof
    source.manager.kffi.from_buffer = lambda typ, data: ffi.from_buffer(typ, bytearray(data))

    def proc(pid, name, offset_delta=0):
        size = ffi.sizeof('osi_proc')
        raw = bytearray(size)
        obj = ffi.from_buffer('osi_proc', raw)
        obj.pid, obj.ppid, obj.create_time = pid, pid - 1, pid * 100
        obj.uid, obj.euid, obj.egid = pid + 1, pid + 2, pid + 3
        obj.name_offset = size + offset_delta
        return bytes(obj) + name

    fields = (b'./a\xff', b'\0arg\0\0last\0\0', b'X=y\0Y\0\0X=z=w\0',
              proc(42, b'pre-exec'), proc(41, b'init'))

    def snapshot(fields, seq):
        body = struct.pack('<Q5H', 9, *map(len, fields)) + b''.join(fields)
        return SimpleNamespace(body=memoryview(body + bytes(-len(body) % 8)), seq=seq, time_ns=seq * 10)

    record = snapshot(fields, 7)
    stats = Counter()
    losses = []
    source.manager.syscalls.log_ring = SimpleNamespace(stats=stats, loss=lambda *a: losses.append(a))
    malformed = SimpleNamespace(body=record.body[:-8], seq=6, time_ns=60)
    old_layout = SimpleNamespace(body=record.body[8:], seq=8, time_ns=80)
    invalid = [
        snapshot(fields[:3] + (b'x', fields[4]), 1),
        snapshot(fields[:4] + (proc(41, b'init', -1),), 2),
        snapshot(fields[:4] + (proc(41, b'init', 1),), 3),
        snapshot(fields[:4] + (proc(41, b'init', 5),), 4),
        snapshot(fields[:4] + (proc(41, b'x' * 17),), 5),
        malformed,
        old_layout,
    ]
    source.plugin.on_records([*invalid, record])
    assert stats == {'exec_bad': len(invalid)}
    # Host-side losses are persisted (LogDrop), not only counted.
    assert losses == [('malformed', -1, 1)] * len(invalid)
    [(publisher, name, (event,), _)] = source.published
    assert publisher is source.plugin and name == 'exec_event'
    assert event.procname == './aÿ' and event.retval == 0
    # The record's seq and guest time travel with the event (ExecLog stores them).
    assert event.seq == 7 and event.time_ns == 70
    assert event.argv == ['', 'arg', '', 'last', '']
    assert event.envp == {'X': 'z=w', 'Y': '', '': ''}
    assert (event.proc.pid, event.proc.ppid, event.proc.create_time, event.proc.name) == (42, 41, 4200, 'pre-exec')
    assert (event.parent.euid, event.parent.egid, event.parent.name) == (43, 44, 'init')
    assert not hasattr(event, 'raw_args')
    assert not source.calls

    source.manager.publish = Mock(side_effect=RuntimeError('subscriber failed'))
    source.plugin.on_records([record])
    source.manager.publish.assert_called_once()
    assert stats == {'exec_bad': len(invalid)}


def result(value):
    yield from ()
    return value


@pytest.mark.parametrize('at', [False, True])
def test_live_fallback_publishes_once(source, at):
    assert [(h['name'], h['on_enter'], h['on_return'], h['kwargs']['_exec_event'])
            for h in source.manager.syscall_hooks] == [('execve', True, False, True), ('execveat', True, False, True)]
    source.manager.mem = SimpleNamespace(read_str=lambda addr: result('' if at else './cmd'),
                                         read_ptr_array=lambda addr: result(['cmd'] if addr == 2 else ['K=V']))
    source.manager.OSI = SimpleNamespace(get_proc=lambda pid=None: result(SimpleNamespace(ppid=1)),
                                         get_fd_name=lambda fd: result(f'fd:{fd}'))
    live = (object(), object(), SimpleNamespace(retval=0))
    args = live + ((7, 1, 2, 3, 0x1000) if at else (1, 2, 3))
    source.dispatch_syscall('execveat' if at else 'execve', *args)
    [(_, name, (event,), _)] = source.published
    assert name == 'exec_event' and event.raw_args == args
    assert event.procname == ('fd:7' if at else './cmd')
    assert event.argv == ['cmd'] and event.envp == {'K': 'V'}


def manager_for(src):
    mgr = object.__new__(IGLOOPluginManager)
    mgr.initialize(None, {})
    mgr.register(src, 'exec_event')
    return mgr


def test_default_subscribers_and_late_policy(source, igloo_ko_isf, tmp_path):
    src = source.plugin
    mgr = manager_for(src)
    # The default_plugins exec users plus optional ExecLog.
    for path in ('analysis/health', 'analysis/interfaces', 'interventions/mount', 'loggers/exec_logger'):
        loaded = load_pyplugin(str(ROOT / f'{path}.py'), real_isf=igloo_ko_isf,
                               args={'conf': {}}, outdir=str(tmp_path))
        [cb] = [cb for _, event, cb in loaded.subscriptions if event == 'exec_event']
        mgr.subscribe(src, 'exec_event', cb)
    assert src.lock_delivery(True) == 'ring'
    with pytest.raises(RuntimeError, match='subscribe before startup'):
        mgr.subscribe(src, 'exec_event')(lambda event: None)
    assert len(mgr.plugin_cbs[src]['exec_event']) == 4


@pytest.mark.parametrize('first', [True, False])
def test_unmarked_wins(source, first, exec_observer):
    mgr = manager_for(source.plugin)
    callbacks = [lambda event: None, lambda event: None]
    exec_observer(timely=True)(callbacks[0])
    for cb in callbacks if first else reversed(callbacks):
        mgr.subscribe(source.plugin, 'exec_event', cb)
    assert source.plugin.lock_delivery(True) == 'sync'


@pytest.mark.parametrize('trace,expected', [(True, 'ring'), ([], 'ring'), (['cmd'], 'sync')])
def test_indiv_debug_current_only_after_readiness(source, trace, expected):
    core = dict(guest_cmd=True, strace=trace, ltrace=False, gdbserver={})
    dbg = load_pyplugin(str(ROOT / 'analysis/indiv_debug.py'), args={'conf': {'core': core}})
    for _, event, cb in dbg.subscriptions:
        source.plugin.validate_subscription(event, cb)
    assert source.plugin.lock_delivery(True) == expected
    if expected == 'sync':
        dbg.plugin._guest_cmd = Mock()
        dbg.manager.signals = Mock()
        dbg.manager.signals.self_signal.return_value = result(None)
        evt = dict(procname='/bin/cmd', proc=SimpleNamespace(pid=3), retval=0)
        assert list(dbg.dispatch('exec_event', evt)[0]) == []
        dbg.manager.signals.self_signal.assert_not_called()
        assert dbg.plugin._initialize_debug() == 0
        assert list(dbg.dispatch('exec_event', evt)[0]) == []
        dbg.manager.signals.self_signal.assert_called_once_with('SIGSTOP')
        assert len(dbg.subscriptions) == 1


def test_flush_floor_and_legacy_lock(source, exec_observer):
    @exec_observer(timely=True)
    def callback(event):
        pass

    source.plugin.validate_subscription('exec_event', callback)
    assert source.plugin._requested == 'ring+flush'
    assert source.plugin.lock_delivery(False) == 'sync'
    source.plugin.validate_subscription('exec_event', lambda evt: None)
    assert source.plugin.lock_delivery(False) == 'sync'


def test_drain_precedes_subscriber_shutdown(source):
    mgr = manager_for(source.plugin)
    order = []

    class Publisher(Plugin):
        load_time = 1

        def drain_before_unload(self):
            order.append('drain')

    class Subscriber(Plugin):
        load_time = 2

        def uninit(self):
            order.append('uninit')

    mgr.plugins = dict(source=Publisher(), observer=Subscriber())
    mgr.unload_all()
    assert order == ['drain', 'uninit']


def test_timely_wins_and_allows_late_deferred(source, exec_observer):
    mgr = manager_for(source.plugin)

    @exec_observer(timely=True)
    def timely(event):
        pass

    @exec_observer
    def deferred(event):
        pass

    mgr.subscribe(source.plugin, 'exec_event', timely)
    assert source.plugin.lock_delivery(True) == 'ring+flush'
    mgr.subscribe(source.plugin, 'exec_event', deferred)
    assert len(mgr.plugin_cbs[source.plugin]['exec_event']) == 2


def test_late_timely_rejected(source, exec_observer):
    mgr = manager_for(source.plugin)
    assert source.plugin.lock_delivery(True) == 'ring'
    with pytest.raises(RuntimeError, match='subscribe before startup'):
        mgr.subscribe(source.plugin, 'exec_event', exec_observer(timely=True)(lambda event: None))
    assert not mgr.plugin_cbs[source.plugin]['exec_event']


def test_observer_requires_boolean(exec_observer):
    with pytest.raises(TypeError):
        exec_observer(timely='yes')
    with pytest.raises(TypeError):
        exec_observer(delivery='ring')


@pytest.mark.parametrize('kind', ['generator', 'coroutine', 'async_generator'])
@pytest.mark.parametrize('bound', [True, False])
def test_reject_deferred_callbacks(exec_observer, kind, bound):
    class Subscriber:
        def generator(self, event):
            yield event

        async def coroutine(self, event):
            pass

        async def async_generator(self, event):
            yield event

    callback = getattr(Subscriber() if bound else Subscriber, kind)
    for mark in (exec_observer, exec_observer(), exec_observer(timely=True)):
        with pytest.raises(TypeError, match='non-yielding'):
            mark(callback)
    assert not hasattr(callback, '_exec_delivery')


def test_mark_bound_subscription_only(source, exec_observer):
    mgr = manager_for(source.plugin)
    seen = []

    class Subscriber:
        def observe(self, event):
            seen.append(event)

    sub = Subscriber()
    mgr.subscribe(source.plugin, 'exec_event', exec_observer(sub.observe))
    assert source.plugin.lock_delivery(True) == 'ring'
    mgr.publish(source.plugin, 'exec_event', 42)
    assert seen == [42]
    assert not hasattr(sub.observe, '_exec_delivery')


def test_recheck_decorated_observer_at_subscription(source, exec_observer):
    mgr = manager_for(source.plugin)

    @wraps(exec_observer(timely=True)(lambda event: None))
    def wrapper(event):
        yield event

    with pytest.raises(TypeError, match='non-yielding'):
        mgr.subscribe(source.plugin, 'exec_event')(wrapper)
    assert not mgr.plugin_cbs[source.plugin]['exec_event']
    assert source.plugin.lock_delivery(True) == 'ring'


def test_exec_logger_persists_seq_and_time(tmp_path, igloo_ko_isf):
    """ExecLog stores a captured snapshot's seq and guest time, NULL for live events."""
    from penguin.testing import load_pyplugin
    from pengutils.events import Exec
    db = Mock()
    lp = load_pyplugin(str(ROOT / 'loggers/exec_logger.py'), outdir=tmp_path, real_isf=igloo_ko_isf,
                       doubles={'DB': db})
    parent = SimpleNamespace(euid=1, egid=2)
    on_event = getattr(lp.plugin.on_exec_event, '__wrapped__', lp.plugin.on_exec_event)
    on_event(dict(argv=['a'], envp={}, parent=parent, seq=7, time_ns=70))
    on_event(dict(argv=['b'], envp={}, parent=parent))
    rows = [c.args for c in db.add_event.call_args_list]
    assert [r[0] for r in rows] == [Exec, Exec]
    assert [(r[1]['seq'], r[1]['time_ns']) for r in rows] == [(7, 70), (None, None)]
