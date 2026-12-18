"""Prompt wire payloads through the built-in observers, without a guest."""

from collections import defaultdict
from pathlib import Path
import socket
import struct
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import yaml
from penguin.testing import load_module, load_pyplugin

ROOT = Path(__file__).resolve().parents[2] / 'pyplugins'


@pytest.fixture
def streams(tmp_path, igloo_ko_isf):
    def api(name):
        return load_module(str(ROOT / f'apis/{name}.py'), real_isf=igloo_ko_isf)[0]

    events, monitor = api('events').Events, api('signal_monitor').SignalMonitor
    sockets, signals = events.__new__(events), monitor.__new__(monitor)
    sockets._prompt_handlers, signals._prompt_handlers = {10: []}, {11: []}
    hc = api('hypercall').Hypercall()
    plugins = SimpleNamespace(hypercall=hc, plugin_cbs={sockets: defaultdict(list), signals: defaultdict(list)})
    loaded = {}
    for name in ('netbinds', 'health', 'crashes'):
        module = load_pyplugin(str(ROOT / f'analysis/{name}.py'), outdir=str(tmp_path),
                               args={'announce_debounce_s': 0, 'signals': ['SIGSEGV']},
                               doubles={'signals': SimpleNamespace(signal_name_to_num=lambda _: 11)})
        loaded[name] = module.plugin
        for _, event, callback in module.subscriptions:
            source = signals if event == 'signal_deliver' else sockets
            plugins.plugin_cbs[source][event].append(callback)
    lr = api('log_ring')
    ring = lr.LogRing(None, Mock(), '<')
    install = api('prompt_events').install_observers(plugins, ring, 123, lambda op, addr: addr)
    return SimpleNamespace(**loaded, sockets=sockets, signals=signals, plugins=plugins, lr=lr,
                           ring=ring, install=install)


def negotiate(s, mask=3, accepted=True):
    assert next(s.install) == mask
    with pytest.raises(StopIteration):
        s.install.send(accepted)


def deliver(s, *payloads):
    raw = b''.join(s.lr.HDR.pack(0xA501, typ, 32 + len(body), seq, 0, 41, 42) + body
                   for seq, (typ, body) in enumerate(payloads, 1))
    s.ring.deliver(s.lr.parse_records(raw), 'flush')


def bind(family, ip, release=False):
    addr = socket.inet_pton(socket.AF_INET if family == 4 else socket.AF_INET6, ip)
    return 4, struct.pack('<BBBxH2x16s16s', family, 1, release, 1234, addr, b'task\xff')


CRASH = 5, struct.pack('<QI4x16s', 0x123456789, 11, b'task\xff')


@pytest.mark.parametrize('family,ip,endian', [(4, '192.0.2.1', 'little'), (6, '2001:db8::1', 'big')])
def test_capture_lifecycle_and_crash(streams, tmp_path, family, ip, endian):
    s = streams
    s.health.panda.endianness = endian
    negotiate(s)
    deliver(s, (4, bytes(40)), bind(family, ip), (5, bytes(8)), CRASH, bind(family, ip, True), CRASH)
    assert s.ring.stats['bind_bad'] == s.ring.stats['crash_bad'] == 1
    assert s.netbinds.pending_procname is None
    row, = s.netbinds.bind_rows
    assert (row['pid'], row['tgid'], row['procname']) == (42, 41, 'taskÿ')
    assert s.netbinds.sockets[(family, 'tcp', ip, 1234)]['pending_close'] is not None
    assert s.health.binds == {(family, '53764:42' if endian == 'little' else '1234:42')}
    crash, = yaml.safe_load((tmp_path / 'crashes.yaml').read_text())['crashes']
    assert (crash['pid'], crash['proc'], crash['pc'], crash['count']) == (41, 'task�', '0x123456789', 2)
    s.ring.logger.exception.assert_not_called()


def test_live_veto_and_late_registration(streams):
    s = streams
    s.plugins.plugin_cbs[s.signals]['signal_deliver'].append(lambda cpu, event: setattr(event, 'drop', True))
    negotiate(s, mask=1)
    assert set(s.ring.consumers) == {4}
    s.signals.validate_subscription('signal_deliver', Mock())
    with pytest.raises(RuntimeError, match='before startup'):
        s.sockets.validate_subscription('igloo_ipv6_setup', Mock())
    with pytest.raises(RuntimeError, match='before startup'):
        s.plugins.hypercall.register(10, Mock())


def test_raw_veto_and_refused_activation(streams):
    s = streams
    s.plugins.hypercall.register(10, Mock())
    negotiate(s, mask=2, accepted=False)
    assert not s.ring.consumers and not s.plugins.hypercall.buffered_numbers
    s.signals.validate_subscription('signal_deliver', Mock())
    s.sockets.validate_subscription('igloo_ipv4_bind', Mock())


def test_unloaded_and_failing_subscribers(streams):
    s = streams
    negotiate(s)
    s.crashes._penguin_uninit_done = object()
    s.netbinds.on_socket_record = Mock(side_effect=RuntimeError('failed'))
    deliver(s, CRASH, bind(4, '192.0.2.1'))
    assert not s.crashes.records and len(s.health.binds) == 1
    s.ring.logger.exception.assert_called_once()
