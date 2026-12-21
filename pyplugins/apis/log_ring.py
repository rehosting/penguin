"""
Guest log records and the log ring: the host side of the transport.

The guest driver captures log records (format: igloo_driver
``hooks/syscalls_hc.h``) and delivers them without a reply:

- ``IGLOO_HYP_LOG_RECORDS(va1, len1, va2, len2)``: direct synchronous
  records at guest kernel virtual addresses;
- the log ring (``portal/igloo_ring.c``): the host reads every CPU's ring
  from guest-physical memory and owns tail in both modes. It drains on
  doorbells, direct records and shutdown. ``host`` also drains on other
  exits and a host timer; ``guest`` instead issues synchronous doorbells
  before portal calls and on a guest timer (the host timer then only
  expires seq gaps, so a held record waits at most about two periods).

Records are delivered to the consumer of their type, merged by seq. A record
waits while a smaller seq is missing, at most ``gap_ns`` (0.9 timer periods)
after it was read; a synchronous record (``LOG_RECORDS``) and a live
hypercall handler (``drain_live``) first get every committed predecessor.

Nothing read back from guest memory is trusted beyond the ring it describes:

- each CPU's size is the configured one and its data address is latched at
  the first read; a ring whose control entry changes is stopped (``corrupt``);
- the host reads head, then (after an acquire fence pairing with the guest's
  release of head) the bytes it covers, and advances tail only past whole
  records it parsed and verified. Bytes that fail are retried at the next
  drain, then skipped and counted;
- with ``F_COMMIT`` each record in a ring is followed by a commit word: a
  CRC-32 over its ring position and its bytes, and its inverted seq. It
  proves the bytes are this lap's whole record even where the guest's stores
  reach the host's reading thread out of order (guests whose barriers emit
  no instruction, or TCG without host fences);
- with ``F_SEQ_AT_RESERVE`` each CPU's ring is in seq order, so a record
  whose seq is not above the last one consumed from that ring is a previous
  lap's bytes (``stale``): retried once, then skipped.

A REBOOT doorbell flushes everything and forgets the rings
(``reset_after_reboot``): the next kernel configures new ones.

Losses the host sees (``on_loss(reason, cpu, count)``): ``ring_full`` (the
guest's drop counter), ``unparsable_bytes`` (bytes), ``stale``,
``unclaimed`` and ``consumer_failed`` (records), ``read_failed``
(LOG_RECORDS reads), ``ring_corrupt`` (rings stopped).
"""

import ctypes
import heapq
import platform
import struct
import threading
import time
import zlib
from collections import defaultdict
from itertools import groupby
from typing import Any, Callable, Dict, List, Optional

REC_MAGIC_VER = 0xA501
# enum igloo_rec_type
REC_SYSCALL = 1
REC_TEST = 2
REC_EXEC = 3
REC_SOCKET = 4
REC_SIGNAL = 5
HDR = struct.Struct("<HHIQQII")          # magic_ver type len seq time_ns tgid tid
HDR_LEN = HDR.size                       # 32
TEST_FIXED = struct.Struct("<IIII")      # cpu nest n csum
COMMIT = struct.Struct("<II")            # crc, ~seq (the low 32 bits)
COMMIT_LEN = COMMIT.size                 # 8
_POS = struct.Struct("<I")

# Legacy guest mode 1 had a guest-owned tail. Never reuse it: old drivers
# reject mode 3 and new drivers reject mode 1, leaving records direct.
MODES = {"off": 0, "guest": 3, "host": 2}
RING_MODES = (MODES["guest"], MODES["host"])
# enum igloo_ring_doorbell_reason
DOORBELLS = {1: "watermark", 2: "panic", 3: "reboot", 4: "exit", 5: "guest_timer", 6: "flush"}
DB_REBOOT = 3

# struct igloo_ring_ctl (native byte order): head tail dropped size data_pa
# data_va doorbells max_used nested drains pad[4]
CTL_FMT = "IIIIQQIIII16x"  # dropped is a wrapping atomic_t; read its bits as u32
CTL_FIELDS = ("head", "tail", "dropped", "size", "data_pa", "data_va",
              "doorbells", "max_used", "nested", "drains")
# struct igloo_ring_config (native byte order): mode size doorbell_pct
# timer_ms test_flags tick_us ncpus ctl_stride ctl_pa ctl_va size_out flags
CFG_FMT = "IIIIIIIIQQII"
# igloo_ring_config.flags (out)
F_SEQ_AT_RESERVE = 1   # seq stamped at reserve: each CPU's ring is in seq order
F_SIZE_REDUCED = 2     # size_out is below the requested size (memory cap)
F_ALLOC_FAILED = 4     # no rings (mode OFF): every record is a direct hypercall
F_COMMIT = 8           # each record in a ring is followed by a commit word


def _acquire_fence() -> Callable[[], None]:
    """A fence ordering this thread's earlier loads (a ring's head) before
    its later ones (the bytes head covers), for memory a vCPU thread writes.
    x86 never reorders loads with older loads; weakly ordered hosts need a
    real barrier, which Python cannot emit itself."""
    if platform.machine().lower() in ("x86_64", "amd64", "i386", "i686"):
        return lambda: None
    try:
        fence = ctypes.CDLL("libatomic.so.1").atomic_thread_fence
    except (OSError, AttributeError):
        fence = None
    if fence is not None:
        fence.argtypes = [ctypes.c_int]
        fence.restype = None
        return lambda: fence(2)  # __ATOMIC_ACQUIRE
    # Best effort without libatomic: a lock round trip is an acquiring and a
    # releasing atomic read-modify-write.
    lock = threading.Lock()

    def lock_fence():
        lock.acquire()
        lock.release()
    return lock_fence


class Record:
    """One record: header fields plus the type-specific body (a memoryview)."""
    __slots__ = ("type", "seq", "time_ns", "tgid", "tid", "body", "read_ns", "how")

    def __init__(self, typ, seq, time_ns, tgid, tid, body):
        self.type = typ
        self.seq = seq
        self.time_ns = time_ns
        self.tgid = tgid
        self.tid = tid
        self.body = body
        self.read_ns = 0
        self.how = ""

    def __lt__(self, other):
        return self.seq < other.seq


def commit_word(pos: int, rec) -> bytes:
    """The commit word the guest stores after the record ``rec`` (header
    included) reserved at ring position ``pos`` (igloo_ring.h)."""
    seq = HDR.unpack_from(rec, 0)[3]
    crc = zlib.crc32(rec, zlib.crc32(_POS.pack(pos & 0xFFFFFFFF)))
    return COMMIT.pack(crc, ~seq & 0xFFFFFFFF)


def parse_records(buf: bytes, bad: Optional[List[str]] = None) -> List[Record]:
    """Split a buffer of whole records (no commit words). Stops at the first
    malformed header (noted in ``bad``)."""
    return parse_prefix(buf, bad)[0]


def parse_prefix(buf: bytes, bad: Optional[List[str]] = None, pos: Optional[int] = None):
    """(records, bytes they span, why it stopped early or None): the whole
    records before the first malformed header or the trailing bytes (noted
    in ``bad``). With ``pos`` (the ring position of ``buf``), each record is
    followed by a commit word that must match it."""
    out = []
    mv = memoryview(buf)
    at, end = 0, len(buf)
    extra = COMMIT_LEN if pos is not None else 0
    unpack = HDR.unpack_from
    while at + HDR_LEN <= end:
        magic, typ, ln, seq, tns, tgid, tid = unpack(buf, at)
        if magic != REC_MAGIC_VER or ln < HDR_LEN or ln & 7 or at + ln + extra > end:
            if bad is not None:
                bad.append(f"bad header at {at}/{end}: magic={magic:#x} len={ln}")
            return out, at, "framing"
        if extra and bytes(mv[at + ln:at + ln + extra]) != commit_word(pos + at, mv[at:at + ln]):
            if bad is not None:
                bad.append(f"commit word mismatch at {at}/{end}: seq={seq}")
            return out, at, "commit"
        out.append(Record(typ, seq, tns, tgid, tid, mv[at + HDR_LEN:at + ln]))
        at += ln + extra
    if at != end:
        if bad is not None:
            bad.append(f"{end - at} trailing bytes")
        return out, at, "framing"
    return out, at, None


def check_test(rec: Record) -> Optional[str]:
    """None if a TEST record is intact, else what is wrong with it."""
    b = rec.body
    if len(b) < TEST_FIXED.size:
        return "short"
    cpu, nest, n, csum = TEST_FIXED.unpack_from(b, 0)
    if len(b) < TEST_FIXED.size + 4 * n:
        return f"n={n} past the record"
    words = struct.unpack_from(f"<{n}I", b, TEST_FIXED.size)
    lo = rec.seq & 0xFFFFFFFF
    s = lo
    for i, w in enumerate(words):
        if w != lo ^ ((i * 0x9E3779B9) & 0xFFFFFFFF):
            return f"word {i} {w:#x}"
        s += w
    if s & 0xFFFFFFFF != csum:
        return "csum"
    return None


class LogRing:
    """
    Host side of the log records: delivery, the ring's drains, and counters.

    ``consumers[type](records)`` receives each delivery's records of that
    type, in seq order, under ``lock`` (from a vCPU or the QEMU main loop).
    """

    def __init__(self, panda, logger, endian: str):
        self.panda = panda
        self.logger = logger
        self.e = endian
        self.consumers: Dict[int, Callable[[List[Record]], None]] = {}
        self.mode = 0
        self.ctl_pa = 0
        self.ncpus = 0
        self.stride = 0
        self.size = 0
        self.flags = 0
        self.lock = threading.Lock()
        self._ffi = None
        self._lib = None
        self._timer_lock = threading.Lock()
        self._timer = None
        self._timer_cb = None
        self._timer_ms = 0
        self._final = False
        self.stats: Dict[str, Any] = defaultdict(int)
        self.drains_by = defaultdict(int)
        self.seqs: Optional[List[int]] = None   # every seq delivered (tests)
        self.bad: List[str] = []
        self.test_bad: List[str] = []
        self.drop_reported: Dict[int, int] = defaultdict(int)
        # (reason, cpu or -1, count): host-visible losses, persisted by the owner
        self.on_loss: Optional[Callable[[str, int, int], None]] = None
        # called on every host timer tick (QEMU main loop), after the drain
        self.on_tick: Optional[Callable[[], None]] = None
        # per CPU: (size, data_pa) latched at the first read, False once
        # stopped as corrupt; the last seq consumed (F_SEQ_AT_RESERVE)
        self._layout: List[Any] = []
        self._ring_seq: List[int] = []
        self.drain_ns = 0
        # seq merge (both ring modes): records wait in held (a heap) until every
        # smaller seq has arrived, or the gap is older than gap_ns
        self.held: List[Record] = []
        self.next_seq = 1
        self.gap_since: Optional[int] = None
        self.gap_ns = 0
        self._last_ctl = None
        self._cbuf = None
        self._rmb = _acquire_fence()
        # cpu -> tail left before bytes that did not parse; the same bytes
        # failing again at the next drain are skipped (and counted)
        self._unparsed: Dict[int, int] = {}
        self._fires = self._empty_fires = 0

    def loss(self, reason: str, cpu: int, count: int) -> None:
        """Count a host-side loss and hand it to on_loss (persisted)."""
        self.stats[f"lost_{reason}"] += count
        if self.on_loss is not None:
            try:
                self.on_loss(reason, cpu, count)
            except Exception as e:  # never break a drain over bookkeeping
                self.logger.error(f"log ring: recording a {reason} loss failed: {e!r}")

    # ---- delivery ----

    def _sync_locked(self, seqs, before_seq: Optional[int] = None) -> None:
        # The global counter includes synchronous records. Merge tombstones
        # (type None), not their payload: never delay or replay a sync record.
        now = time.monotonic_ns()
        markers = []
        for seq in seqs:
            marker = Record(None, seq, 0, 0, 0, None)
            marker.read_ns = now
            markers.append(marker)
        self.merge(markers, now, why="sync", before_seq=before_seq)

    def merge(self, recs: List[Record], now: int, final: bool = False, why: str = "ring",
              before_seq: Optional[int] = None, live: bool = False) -> int:
        """Order committed records across drains. Each missing prefix waits
        until the oldest record blocked by it has waited gap_ns. A drop count
        is only a hint: it cannot identify the missing seq on SMP. Never
        discard a late arrival, even after skipping its gap.

        ``before_seq``: a synchronous record about to be delivered; deliver
        every held record below it first, gaps or not. ``live``: a live
        handler is about to run; deliver everything held.
        """
        held = self.held
        if recs:
            if not held:
                self.gap_since = recs[0].read_ns
            for r in recs:
                heapq.heappush(held, r)
        st = self.stats
        if not held:
            if before_seq is not None and self.next_seq < before_seq:
                st["sync_overtakes"] += 1
            return 0

        # Don't restart the hold on each successive hole in the same batch.
        # Conversely, a new hole *after* the expired prefix gets its own wait.
        expired_through = 0
        if not final and now - self.gap_since >= self.gap_ns:
            expired_through = max((r.seq for r in held if now - r.read_ns >= self.gap_ns), default=0)
        out = []
        before = len(held)
        while held and (before_seq is None or held[0].seq < before_seq):
            r = held[0]
            gap = r.seq - self.next_seq
            if gap > 0:
                if not final and r.seq > expired_through:
                    break
                st["gaps_skipped"] += 1
                st["gap_seqs_skipped"] += gap
            if gap < 0:
                st["late"] += 1
            else:
                self.next_seq = r.seq + 1
            heapq.heappop(held)
            if r.type is not None:
                out.append(r)
        # A synchronous record or a live handler cannot wait for an
        # unpublished predecessor. Deliver the committed records below it,
        # leaving same-age tombstones so the gap keeps its deadline and a
        # later arrival can still close it.
        expedited = False
        direct_gap = before_seq is not None and self.next_seq < before_seq
        if direct_gap:
            st["sync_overtakes"] += 1
        if (direct_gap or live) and held and (before_seq is None or held[0].seq < before_seq):
            early = []
            for i, r in enumerate(held):
                if r.type is not None and (before_seq is None or r.seq < before_seq):
                    early.append(r)
                    marker = Record(None, r.seq, 0, 0, 0, None)
                    marker.read_ns = r.read_ns
                    held[i] = marker  # same heap key
            if early:
                expedited = True
                st["live_prefix_records" if live else "sync_prefix_records"] += len(early)
                out.extend(sorted(early))
        if held:
            st["held_max"] = max(st["held_max"], len(held))
            if len(held) < before or expedited:
                self.gap_since = min(r.read_ns for r in held)
        else:
            self.gap_since = None
        if out:
            self.deliver(out, "ring_final" if final else None)
        return len(out)

    def deliver(self, recs: List[Record], how: Optional[str]) -> None:
        if not recs:
            return
        if how is not None and len(recs) > 1:
            recs.sort(key=lambda r: r.seq)
        st = self.stats
        how = how or "ring"
        st["records"] += len(recs)
        st[f"records_{how}"] += len(recs)
        if self.seqs is not None:
            self.seqs.extend(r.seq for r in recs)
        # Batch adjacent records only: grouping a whole drain by type would
        # reorder records of different types.
        for typ, group in groupby(recs, key=lambda r: r.type):
            rs = list(group)
            if typ == REC_TEST:
                st["test_records"] += len(rs)
                for r in rs:
                    why = check_test(r)
                    if why:
                        st["test_bad"] += 1
                        if len(self.test_bad) < 50:
                            self.test_bad.append(f"seq {r.seq}: {why}")
                continue
            c = self.consumers.get(typ)
            if c is None:
                st[f"unclaimed_type_{typ}"] += len(rs)
                self.loss("unclaimed", -1, len(rs))
                continue
            try:
                c(rs)
            except Exception as e:  # one consumer cannot stop the others
                self.logger.exception(f"log ring: consumer of type {typ} failed: {e!r}")
                self.loss("consumer_failed", -1, len(rs))

    def _parse_prefix(self, buf: bytes, pos: Optional[int] = None):
        bad = []
        recs, used, why = parse_prefix(buf, bad, pos)
        if why:
            self.stats["commit_failed" if why == "commit" else "framing_errors"] += 1
            if len(self.bad) < 50:
                self.bad.extend(bad)
        return recs, used

    def on_records_hypercall(self, cpu) -> None:
        """IGLOO_HYP_LOG_RECORDS: (va1, len1, va2, len2)."""
        t0 = time.perf_counter_ns()
        get_arg = self.panda.arch.get_arg
        va1 = get_arg(cpu, 1, convention="syscall")
        n1 = get_arg(cpu, 2, convention="syscall")
        va2 = get_arg(cpu, 3, convention="syscall")
        n2 = get_arg(cpu, 4, convention="syscall")
        from penguin import plugins
        read = plugins.mem.read_bytes_panda
        try:
            buf = read(cpu, va1, n1)
            if n2:
                buf += read(cpu, va2, n2)
        except ValueError as e:
            self.stats["records_read_failed"] += 1
            self.logger.error(f"log records at {va1:#x}+{n1}: {e}")
            self.loss("read_failed", -1, 1)
            return
        self.stats["records_hypercalls"] += 1
        self.stats["records_bytes"] += len(buf)
        with self.lock:
            # Deliver a direct record's committed predecessors first, under
            # the same lock, in both ring modes.
            recs = self._parse_prefix(buf)[0]
            ring = self.mode in RING_MODES and not self._final
            if ring and recs:
                recs.sort(key=lambda r: r.seq)
                if self.ctl_pa:
                    self._drain_locked("exit", consume=True, before_seq=recs[0].seq)
            now = time.monotonic_ns()
            for r in recs:
                r.read_ns = now
            if ring:
                for i, r in enumerate(recs):
                    self.deliver([r], "hypercall")
                    following = recs[i + 1].seq if i + 1 < len(recs) else None
                    self._sync_locked([r.seq], before_seq=following)
            else:
                self.deliver(recs, "hypercall")
        self.drain_ns += time.perf_counter_ns() - t0

    # ---- the ring ----

    def _phys(self):
        if self._lib is None:
            from cffi import FFI
            ffi = FFI()
            ffi.cdef("""
                void cpu_physical_memory_read(uint64_t addr, void *buf, uint64_t len);
                void cpu_physical_memory_write(uint64_t addr, const void *buf, uint64_t len);
                int64_t qemu_clock_get_ns(int type);
                void timer_init_full(void *ts, void *tlg, int type, int scale,
                                     int attributes, void (*cb)(void *), void *opaque);
                void timer_mod(void *ts, int64_t expire_time);
                void timer_del(void *ts);
            """)
            self._ffi = ffi
            self._lib = ffi.dlopen(str(self.panda.lib_path))
        return self._ffi, self._lib

    def read_ctl_raw(self) -> bytes:
        ffi, lib = self._phys()
        n = self.ncpus * self.stride
        if self._cbuf is None:
            self._cbuf = ffi.new("char[]", n)
            self._cview = ffi.buffer(self._cbuf, n)
        lib.cpu_physical_memory_read(self.ctl_pa, self._cbuf, n)
        return self._cview[:]

    def phys_read(self, addr: int, n: int) -> bytes:
        ffi, lib = self._phys()
        buf = ffi.new("char[]", n)
        lib.cpu_physical_memory_read(addr, buf, n)
        return ffi.buffer(buf, n)[:]

    def phys_write(self, addr: int, data: bytes) -> None:
        ffi, lib = self._phys()
        lib.cpu_physical_memory_write(addr, ffi.from_buffer(data), len(data))

    def configured(self, mode: int, ncpus: int, stride: int, ctl_pa: int, size: int,
                   flags: int = 0) -> None:
        """The guest's config reply: start reading its rings."""
        if mode not in RING_MODES:
            raise ValueError(f"unsupported log ring mode {mode}")
        if size <= 0 or size & (size - 1):
            raise ValueError(f"log ring size {size} is not a power of two")
        ctl = struct.Struct(self.e + CTL_FMT)
        if ctl.size != stride:
            raise ValueError(f"log ring control stride {stride}, expected {ctl.size}")
        self._ctl = ctl
        self.mode, self.ncpus, self.stride, self.ctl_pa, self.size = mode, ncpus, stride, ctl_pa, size
        self.flags = flags
        self._cbuf = self._last_ctl = None
        self._layout = [None] * ncpus
        self._ring_seq = [0] * ncpus

    def reset_after_reboot(self) -> int:
        """REBOOT doorbell (the guest kernel is going away, possibly to be
        replaced in place): deliver everything, holds included, then stop
        the timer and forget the rings and the merge state, so nothing reads
        or writes the old addresses. Records arriving before the next
        configuration are direct. Returns the number delivered."""
        self.stop_timer()
        with self.lock:
            n = 0
            if self.ctl_pa and not self._final:
                n = self._drain_locked("reboot", consume=True, final=True)
            elif self.held and not self._final:
                n = self.merge([], time.monotonic_ns(), final=True, why="reboot")
            self.mode = 0
            self.ctl_pa = self.ncpus = self.size = self.flags = 0
            self._cbuf = self._last_ctl = None
            self._layout, self._ring_seq = [], []
            self._unparsed.clear()
            self.drop_reported.clear()
            self.held = []
            self.next_seq = 1
            self.gap_since = None
            self.gap_ns = 0
            self._timer_ms = 0
            self.stats["reboots"] += 1
            return n

    def read_ctl(self) -> List[dict]:
        raw = self.phys_read(self.ctl_pa, self.ncpus * self.stride)
        return [dict(zip(CTL_FIELDS, self._ctl.unpack_from(raw, i * self.stride)))
                for i in range(self.ncpus)]

    def drain_live(self) -> None:
        """Pre-dispatch: publish committed records before a live handler."""
        # Guest mode flushes before portal calls only: a plain hypercall's
        # handler must still see this CPU's earlier records. Unchanged rings
        # cost one control read (the fast path in _drain_locked).
        if self.mode in RING_MODES:
            self.drain("live")

    def drain(self, why: str, consume: bool = True) -> int:
        """Read every CPU's [tail, head), deliver it, and (consume) advance
        tail. Returns the number read (final, or timer with no new data:
        delivered including holds). Callers hold no lock."""
        if not self.ctl_pa or self._final:
            return 0
        if not self.lock.acquire(blocking=(why != "timer")):
            self.stats["timer_skipped_busy"] += 1
            return 0
        try:
            if self._final or not self.ctl_pa:
                return 0
            t0 = time.perf_counter_ns()
            n = self._drain_locked(why, consume)
            self.drain_ns += time.perf_counter_ns() - t0
            if why == "final":
                self._final = True
                self.stats["final_records"] = n
            return n
        finally:
            self.lock.release()

    def _ring_corrupt(self, cpu: int, what: str) -> None:
        self._layout[cpu] = False
        self.stats["ring_corrupt"] += 1
        self.logger.error(f"log ring CPU {cpu}: {what}; no longer reading this ring")
        self.loss("ring_corrupt", cpu, 1)

    def _check_layout(self, cpu: int, size: int, data_pa: int) -> Optional[int]:
        """The data address to read CPU cpu's ring at, or None (no ring, or
        stopped). size and data_pa come from guest memory: only the
        configured size and the first address seen are ever used."""
        lay = self._layout[cpu]
        if lay is False:
            return None
        if lay is None:
            if size == 0 and data_pa == 0:
                lay = self._layout[cpu] = (0, 0)  # this CPU has no ring
            elif size != self.size or not data_pa:
                self._ring_corrupt(cpu, f"size {size:#x} / data {data_pa:#x}, configured "
                                        f"size {self.size:#x}")
                return None
            else:
                lay = self._layout[cpu] = (size, data_pa)
        elif lay != (size, data_pa):
            self._ring_corrupt(cpu, f"control entry changed to size {size:#x} / data {data_pa:#x} "
                                    f"from {lay[0]:#x} / {lay[1]:#x}")
            return None
        return lay[1] or None

    def _stale_cut(self, cpu: int, got: List[Record]) -> int:
        """Index of the first record that is not newer than everything
        consumed from this ring before it (len(got) if none)."""
        last = self._ring_seq[cpu]
        for i, r in enumerate(got):
            if r.seq <= last:
                return i
            last = r.seq
        return len(got)

    def _drain_locked(self, why: str, consume: bool, before_seq: Optional[int] = None,
                      final: Optional[bool] = None) -> int:
        if final is None:
            final = why == "final"
        live = why == "live"
        stride = self.stride
        read_ns = time.monotonic_ns()
        # The reusable C buffer and its matching tail snapshot are shared by
        # vCPUs and the timer. Read once under lock, including on empty exits.
        raw = self.read_ctl_raw()
        # Exits are frequent: nothing changed, nothing held and nothing to
        # retry means nothing to do. Timers and doorbells always look.
        if (why in ("exit", "live") and before_seq is None and not self.held
                and not self._unparsed and raw == self._last_ctl):
            self.stats["empty_exit_fast"] += 1
            return 0
        new_ctl = bytearray(raw)
        recs: List[Record] = []
        tails = []
        ring_bytes = 0
        fenced = False
        size = self.size
        ordered = bool(self.flags & F_SEQ_AT_RESERVE)
        extra = COMMIT_LEN if self.flags & F_COMMIT else 0
        for cpu in range(self.ncpus):
            head, tail, dropped, g_size, g_pa = self._ctl.unpack_from(raw, cpu * stride)[:5]
            data_pa = self._check_layout(cpu, g_size, g_pa)
            if data_pa is None:
                continue
            if dropped != self.drop_reported[cpu]:
                delta = (dropped - self.drop_reported[cpu]) & 0xFFFFFFFF
                self.drop_reported[cpu] = dropped
                self.stats["dropped"] += delta
                self.loss("ring_full", cpu, delta)
            avail = (head - tail) & 0xFFFFFFFF
            if not avail:
                continue
            if avail > size:
                self.stats["head_behind_tail"] += 1
                continue
            if not fenced:
                # Pairs with the guest's release of head: no byte below is
                # older than the head read above.
                self._rmb()
                fenced = True
            off = tail & (size - 1)
            first = min(avail, size - off)
            buf = self.phys_read(data_pa + off, first)
            if first < avail:
                buf += self.phys_read(data_pa, avail - first)
            if len(buf) != avail:
                raise ValueError(f"short physical ring read on CPU {cpu}: {len(buf)} of {avail}")
            got, used = self._parse_prefix(buf, tail if extra else None)
            stale = 0
            if ordered:
                # A previous lap's record (head seen before the new bytes on
                # a guest without a real store barrier): same handling as
                # bytes that do not parse, never delivered.
                cut = self._stale_cut(cpu, got)
                if cut < len(got):
                    stale = len(got) - cut
                    used = sum(HDR_LEN + len(r.body) + extra for r in got[:cut])
                    got = got[:cut]
            for r in got:
                r.read_ns, r.how = read_ns, why
            recs.extend(got)
            ring_bytes += used
            if got and consume:
                self._ring_seq[cpu] = got[-1].seq
            end = (tail + used) & 0xFFFFFFFF
            if used == avail:
                self._unparsed.pop(cpu, None)
            elif final or (not used and self._unparsed.get(cpu) == tail):
                # Not a racing read: the same bytes failed twice (or there
                # is no next drain). Give the guest its space back.
                self.stats["skipped_bytes"] += avail - used
                self.stats["skipped_regions"] += 1
                self.logger.error(f"log ring CPU {cpu}: skipped {avail - used} unparsable bytes "
                                  f"at offset {end:#x}" + (f" ({stale} stale records)" if stale else ""))
                if stale:
                    self.stats["stale_records"] += stale
                    self.loss("stale", cpu, stale)
                else:
                    self.loss("unparsable_bytes", cpu, avail - used)
                self._unparsed.pop(cpu, None)
                end = head
            else:
                # Keep them for the next drain, never behind a later tail.
                self.stats["stale_retries" if stale else "unparsed_retries"] += 1
                self._unparsed[cpu] = end
            if consume and end != tail:
                t = struct.pack(self.e + "I", end)
                tails.append((self.ctl_pa + cpu * stride + 4, t))
                new_ctl[cpu * stride + 4:cpu * stride + 8] = t
        # Don't consume CPU 0 if CPU 1's read fails: the whole batch must be
        # available to the merge or retryable at the next doorbell.
        for addr, tail_bytes in tails:
            self.phys_write(addr, tail_bytes)
        self._last_ctl = bytes(new_ctl) if consume else None
        if ring_bytes:
            self.stats["ring_bytes"] += ring_bytes
            self.drains_by[why] += 1
        else:
            self.stats[f"empty_{why}"] += 1
        delivered = self.merge(recs, time.monotonic_ns(), final=final, why=why,
                               before_seq=before_seq, live=live)
        if final or (why == "timer" and not recs):
            # A timer releasing only held records is not an empty tick.
            return delivered
        return len(recs)

    def final_drain(self) -> None:
        """At shutdown (vCPUs stopped): flush even unexpired holds."""
        self.stop_timer()
        if self._final:
            return
        if not self.ctl_pa:
            with self.lock:
                if self.held:
                    self.merge([], time.monotonic_ns(), final=True, why="final")
                self._final = True
            return
        self.drain("final")
        try:
            self.stats["ctl_final"] = self.read_ctl()
        except Exception as e:
            self.stats["ctl_final"] = repr(e)

    # host timer (QEMU main loop, BQL held)
    def start_timer(self, ms: int) -> None:
        """Drain every ``ms`` (host mode), or only expire gaps (guest mode,
        where the guest's own timer rings the doorbell, but only while its
        rings hold data: an idle guest would leave a held record waiting for
        the next unrelated exit)."""
        if self.mode not in RING_MODES or ms <= 0 or self._timer is not None or self._final:
            return
        period = ms * 1_000_000
        self.gap_ns = period * 9 // 10
        ffi, lib = self._phys()
        self._timer_ms = ms
        timer = self._timer = ffi.new("char[]", 256)

        def fire(_opaque):
            if self._timer is not timer or self._final:
                return
            due = self._timer_due
            n = -1
            skipped = self.stats["timer_skipped_busy"]
            try:
                n = self.drain("timer") if self.mode == MODES["host"] else self.expire_held()
                if self.stats["timer_skipped_busy"] != skipped:
                    n = -1
            except Exception as e:  # never raise into QEMU
                self.logger.error(f"log ring timer drain: {e!r}")
            if self.on_tick is not None:
                try:
                    self.on_tick()
                except Exception as e:
                    self.logger.error(f"log ring timer tick: {e!r}")
            # Anchor to the original cadence, skipping missed ticks rather
            # than accumulating drain cost or firing a catch-up storm.
            with self._timer_lock:
                if self._timer is timer and not self._final:
                    now = lib.qemu_clock_get_ns(0)
                    self._timer_due = due + max(1, (now - due) // period + 1) * period
                    lib.timer_mod(timer, self._timer_due)
            self._fires += 1
            self._empty_fires += n == 0

        self._timer_cb = ffi.callback("void(*)(void *)", fire)
        # QEMU_CLOCK_REALTIME, SCALE_NS; no millisecond truncation.
        lib.timer_init_full(timer, ffi.NULL, 0, 1, 0, self._timer_cb, ffi.NULL)
        self._timer_due = lib.qemu_clock_get_ns(0) + period
        lib.timer_mod(timer, self._timer_due)

    def expire_held(self) -> int:
        """Guest mode's host tick: release records whose gap has expired."""
        if not self.held or self._final:
            return 0
        if not self.lock.acquire(blocking=False):
            self.stats["timer_skipped_busy"] += 1
            return 0
        try:
            if not self.held or self._final:
                return 0
            return self.merge([], time.monotonic_ns(), why="timer")
        finally:
            self.lock.release()

    def stop_timer(self) -> None:
        with self._timer_lock:
            if self._timer is not None:
                self._lib.timer_del(self._timer)
                self._timer = None

    def summary(self) -> dict:
        out = dict(self.stats)
        out["drains_by"] = dict(self.drains_by)
        out["bad"] = self.bad[:50]
        out["test_bad"] = self.test_bad
        out["drain_ms"] = self.drain_ns / 1e6
        out["mode"] = self.mode
        out["size"] = self.size
        out["ncpus"] = self.ncpus
        out["flags"] = self.flags
        if self._timer_ms:
            out["timer"] = {"period_ms": self._timer_ms, "fires": self._fires,
                            "empty": self._empty_fires}
        if self.seqs is not None:
            s = sorted(self.seqs)
            out["seq_count"] = len(s)
            out["seq_dupes"] = len(s) - len(set(s))
            if s:
                out["seq_max"] = s[-1]
                out["seq_missing"] = s[-1] - len(set(s))
        return out
