"""Internal, captured-only consumers of prompt socket and signal records."""

import socket
import struct
from typing import NamedTuple

from apis.log_ring import REC_SIGNAL, REC_SOCKET

_SOCKET = struct.Struct('<BBBBHH16s16s')
_SIGNAL = struct.Struct('<QII16s')
_SOCKET_EVENTS = tuple(f'igloo_ipv{family}_{kind}' for family in (4, 6)
                       for kind in ('setup', 'bind', 'release'))


class SocketRecord(NamedTuple):
    family: int
    stream: bool
    release: bool
    port: int
    ip: str
    comm: str
    tid: int
    tgid: int


class CrashRecord(NamedTuple):
    pc: int
    sig: int
    comm: str
    pid: int
    drop: bool = False
    regs: None = None


def socket_observer(callback):
    """Opt a built-in setup/bind/release listener into on_socket_record."""
    callback._socket_observer = callback
    return callback


def crash_observer(callback):
    """Accept an immutable snapshot with no CPU, guest pointers or registers."""
    callback._crash_observer = callback
    return callback


def _socket(record):
    family, stream, release, pad, port, reserved, addr, comm = _SOCKET.unpack(record.body)
    if (family not in (4, 6) or stream > 1 or release > 1 or pad or reserved
            or (release and not port) or (family == 4 and any(addr[4:]))):
        raise ValueError('invalid socket record')
    ip = socket.inet_ntop(socket.AF_INET, addr[:4]) if family == 4 else socket.inet_ntop(socket.AF_INET6, addr)
    return SocketRecord(family, bool(stream), bool(release), port, ip,
                        comm.split(b'\0', 1)[0].decode('latin-1'), record.tid, record.tgid)


def _signal(record):
    pc, sig, reserved, comm = _SIGNAL.unpack(record.body)
    if not pc or not sig or reserved:
        raise ValueError('invalid signal record')
    return CrashRecord(pc, sig, comm.split(b'\0', 1)[0].decode('utf-8', 'replace'), record.tgid)


def _consumer(ring, kind, source, callbacks):
    def consume(records):
        for record in records:
            try:
                event = _socket(record) if kind == 'bind' else _signal(record)
            except (struct.error, ValueError):
                ring.stats[f'{kind}_bad'] += 1
                continue
            ring.stats[f'{kind}_records'] += 1
            if getattr(source, '_penguin_uninit_done', None) is not None:
                continue
            name = 'signal_deliver'
            if kind == 'bind':
                # Setup + bind are one atomic event. Never replay setup,
                # which expects a live guest pointer.
                action = 'release' if event.release else 'bind'
                name = f'igloo_ipv{event.family}_{action}'
            for cb in callbacks[name]:
                if getattr(cb.__self__, '_penguin_uninit_done', None) is not None:
                    continue
                try:
                    if kind == 'bind':
                        cb.__self__.on_socket_record(event)
                    else:
                        cb(None, event)
                except Exception:
                    ring.logger.exception('Error delivering %s record %d', kind, record.seq)
    return consume


def install_observers(plugins, ring, op, command):
    """Negotiate LOG_RING_OBSERVE. The raw events are broadcasts, not
    per-hook callbacks: even a single live consumer vetoes its entire stream.
    Inspect loaded publishers only, without instantiating optional plugins.
    """
    mask = 0
    installed = []
    hc = plugins.hypercall
    for source, events in list(plugins.plugin_cbs.items()):
        kind = getattr(type(source), '_prompt_stream', None)
        if kind == 'bind':
            names, marker, typ, bit = _SOCKET_EVENTS, '_socket_observer', REC_SOCKET, 1
        elif kind == 'crash':
            names, marker, typ, bit = ('signal_deliver',), '_crash_observer', REC_SIGNAL, 2
        else:
            continue
        callbacks = {name: tuple(events.get(name, ())) for name in names}
        if not any(callbacks.values()):
            continue
        # Check exact bound methods, not wrappers that copied a marker.
        if any(not hasattr(cb, '__func__') or getattr(cb, marker, None) is not cb.__func__
               for group in callbacks.values() for cb in group):
            continue
        # Direct hypercall handlers also expect a live CPU. Only the
        # publisher's own handlers may be bypassed by captured delivery.
        handlers = source._prompt_handlers
        if any(hc.handlers.get(nr, []) != expected for nr, expected in handlers.items()):
            continue
        hc.buffered_numbers.update(handlers)
        source._prompt_locked = names
        ring.consumers[typ] = _consumer(ring, kind, source, callbacks)
        installed.append((source, typ))
        mask |= bit
    if mask:
        accepted = False
        try:
            accepted = yield command(op, addr=mask)
        finally:
            if not accepted:
                for source, typ in installed:
                    hc.buffered_numbers.difference_update(source._prompt_handlers)
                    source._prompt_locked = ()
                    del ring.consumers[typ]
