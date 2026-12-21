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
  expires seq gaps).

Ordering and the time bound
---------------------------

Records are delivered to the consumer of their type, merged by seq. A record
that a smaller, missing seq blocks is held. With P the timer period
(``ring_timer_ms``) and ``gap_ns`` = 0.9 P:

- a gap is only checked when a merge runs (every drain and every host
  tick), and a held record is released once it has waited ``gap_ns`` since
  it was read;
- so a record read just after a tick is released at the second tick after
  it: it waits at least 0.9 P and, with the timer on time, under 1.9 P after
  it was read;
- each tick skipped because a drain held the lock adds at most one P, and a
  late QEMU main loop adds its lateness;
- in guest mode, add up to one guest timer period before the record is read
  at all (the guest rings only while its rings hold data).

A synchronous record (``LOG_RECORDS``) and a live hypercall handler
(``drain_live``) first get every committed predecessor. Consumers are called
outside the ring's lock, one delivery at a time and in merge order, so a
consumer may call ``claim``, ``release`` or ``drain`` itself; records that
call queues are delivered after it returns.

Trusting guest memory
---------------------

Nothing read back from guest memory is trusted beyond the ring it describes:

- the ring is only offered when this QEMU exports every function it needs
  (``QEMU_REQUIRED``): guest physical memory is read and written only
  through them, and the RAM check below never silently passes;
- the config reply is bounded: at most ``MAX_CPUS`` control entries, and a
  ring size that is a power of two in the driver's 4 KiB..1 MiB, never
  above the size asked for; the control array and each ring must be RAM
  (``address_space_is_io``) and end below 2^64;
- each CPU's size is the configured one and its data address is latched at
  the first read. A ring whose control entry changes is stopped
  (``corrupt``): never written again, its later head and drop counter
  movements are counted as losses, and from then on no gap waits (its seqs
  may never arrive, and seqs are global, so they cannot be told apart). A
  ring whose read raises is stopped the same way, so one bad ring never
  stalls the others;
- a direct batch is at most ``DIRECT_MAX`` bytes; any failure to read it is
  a counted loss, never an error raised into the hypercall dispatcher;
- the host reads head, then (after an acquire fence pairing with the guest's
  release of head) the bytes it covers, and advances tail only past whole
  records it parsed and verified;
- with ``F_COMMIT`` each record in a ring is followed by a commit word: a
  CRC-32 over its ring position and its bytes, and its inverted seq. It
  proves the bytes are this lap's whole record even where the guest's stores
  reach the host's reading thread out of order (guests whose barriers emit
  no instruction, or TCG without host fences);
- with ``F_SEQ_AT_RESERVE`` each CPU's ring is in seq order, so a record
  whose seq is not above the last one consumed from that ring is a previous
  lap's bytes (``stale``).

Bytes that fail are retried at later drains. Only when the same bytes still
fail at least one timer period (``retry_ns``) after the first failure are
they skipped and counted. With commit words, a record whose header is sane
but whose commit word fails is skipped alone (its slot length comes from the
header; if that length was wrong, the next record's commit word fails at the
wrong position and the same rule applies again). Otherwise (no commit words,
a malformed header or stale records) nothing after the failure can be
framed, and everything up to head is skipped. The final and reboot drains
have no next drain: they skip at once, and after a one-slot skip parse what
follows it, so every ring ends empty with each byte delivered or counted.

Reboot, reset and shutdown
--------------------------

- A REBOOT doorbell flushes everything and forgets the rings
  (``reset(drain=True)``): the next kernel configures new ones.
- A QEMU system reset without that doorbell (panic, watchdog, sysrq-b) does
  the same without reading the rings, which may already hold the reloaded
  images (``reset(drain=False)``, a ``reset`` loss of unknown count). After
  a panic doorbell whose drain left every ring empty, nothing can have been
  lost and no loss is recorded.
- At shutdown, ``final_drain`` pauses the vCPUs first (``pause_vcpus``),
  then reads everything and delivers it, holds included. When it cannot
  pause them, later records are read and counted as ``after_final`` losses,
  not delivered: consumers may already have unloaded.

Losses the host sees (``on_loss(reason, cpu, count)``): ``ring_full`` (the
guest's drop counter), ``unparsable_bytes`` (bytes), ``stale``,
``unclaimed``, ``consumer_failed`` and ``after_final`` (records),
``read_failed`` (LOG_RECORDS batches), ``ring_corrupt`` (rings stopped),
``ring_corrupt_bytes`` (bytes appended to a stopped ring) and ``reset``
(count 0: unknown).
"""

import ctypes
import heapq
import platform
import struct
import threading
import time
import zlib
from collections import defaultdict, deque
from itertools import groupby
from typing import Any, Callable, Dict, List, Optional, Tuple

REC_MAGIC_VER = 0xA501
# enum igloo_rec_type: the first consumer's type
REC_SYSCALL = 1
HDR = struct.Struct("<HHIQQII")          # magic_ver type len seq time_ns tgid tid
HDR_LEN = HDR.size                       # 32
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

# Bounds on what the guest reports (igloo_ring.c ring_alloc; syscalls_hc.h)
RING_MIN = 4096
RING_MAX = 1 << 20
RING_DEFAULT = 64 << 10                  # the driver's size for a request of 0
MAX_CPUS = 4096
SYSCALL_LOG_ROW_MAX = 8192               # the largest record the driver sends
DIRECT_MAX = 8 * SYSCALL_LOG_ROW_MAX     # one LOG_RECORDS batch (len1 + len2)
U32_MAX = 0xFFFFFFFF

# QEMU: RunState RUN_STATE_PAUSED (qapi/run-state.json order), and how long
# final_drain waits for the main loop to pause the vCPUs
RUN_STATE_PAUSED = 4
PAUSE_WAIT_S = 2.0
_PAGE = 4096
PHYS_END = 1 << 64                       # hwaddr: nothing at or above it

# The QEMU functions and data the ring binds by name (cffi ABI mode).
# QEMU_REQUIRED: without these the ring stays off (the memory accessors, the
# RAM check and the host timer). The rest are optional: without them the ring
# degrades as each caller says. QEMU_ALIASES: a required name and the names
# it may have, first match wins. The pinned penguin-qemu exports
# cpu_physical_memory_read/_write; newer 11.1 builds renamed them
# physical_memory_read/_write (same signature, both read and write
# address_space_memory). Neither exports cpu_physical_memory_is_io, so the
# RAM check is address_space_is_io(&address_space_memory, addr), which both do.
QEMU_CDEF = """
    void physical_memory_read(uint64_t addr, void *buf, uint64_t len);
    void physical_memory_write(uint64_t addr, const void *buf, uint64_t len);
    void cpu_physical_memory_read(uint64_t addr, void *buf, uint64_t len);
    void cpu_physical_memory_write(uint64_t addr, const void *buf, uint64_t len);
    _Bool address_space_is_io(void *as, uint64_t addr);
    extern char address_space_memory;
    int64_t qemu_clock_get_ns(int type);
    void timer_init_full(void *ts, void *tlg, int type, int scale,
                         int attributes, void (*cb)(void *), void *opaque);
    void timer_mod(void *ts, int64_t expire_time);
    void timer_del(void *ts);
    _Bool bql_locked(void);
    void bql_lock_impl(const char *file, int line);
    void bql_unlock(void);
    _Bool qemu_in_vcpu_thread(void);
    _Bool runstate_is_running(void);
    void pause_all_vcpus(void);
    void qemu_system_vmstop_request_prepare(void);
    void qemu_system_vmstop_request(int state);
    void *qemu_add_vm_change_state_handler(void (*cb)(void *, _Bool, int), void *opaque);
    void qemu_register_reset(void (*func)(void *), void *opaque);
"""
QEMU_DATA = ("address_space_memory",)
QEMU_ALIASES = {"physical_memory_read": ("physical_memory_read", "cpu_physical_memory_read"),
                "physical_memory_write": ("physical_memory_write", "cpu_physical_memory_write")}
QEMU_REQUIRED = ("physical_memory_read", "physical_memory_write", "address_space_is_io",
                 "address_space_memory", "qemu_clock_get_ns", "timer_init_full", "timer_mod",
                 "timer_del")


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
    __slots__ = ("type", "seq", "time_ns", "tgid", "tid", "body", "read_ns")

    def __init__(self, typ, seq, time_ns, tgid, tid, body):
        self.type = typ
        self.seq = seq
        self.time_ns = time_ns
        self.tgid = tgid
        self.tid = tid
        self.body = body
        self.read_ns = 0

    def __lt__(self, other):
        return self.seq < other.seq


def commit_word(pos: int, rec) -> bytes:
    """The commit word the guest stores after the record ``rec`` (header
    included) reserved at ring position ``pos`` (igloo_ring.h): CRC-32 over
    le32(pos) and the record, then the record's inverted seq (low 32 bits).
    The only place that knows the word's format, with ``commit_ok``."""
    seq = HDR.unpack_from(rec, 0)[3]
    crc = zlib.crc32(rec, zlib.crc32(_POS.pack(pos & 0xFFFFFFFF)))
    return COMMIT.pack(crc, ~seq & 0xFFFFFFFF)


def commit_ok(pos: int, rec, word) -> bool:
    """Whether ``word`` (COMMIT_LEN bytes) commits ``rec`` at ``pos``."""
    return bytes(word) == commit_word(pos, rec)


def parse_prefix(buf: bytes, bad: Optional[List[str]] = None, pos: Optional[int] = None):
    """(records, bytes they span, why it stopped early or None): the whole
    records before the first malformed header or the trailing bytes (noted
    in ``bad``). With ``pos`` (the ring position of ``buf``), each record is
    followed by a commit word that must match it. ``"commit"`` means the
    header at the stop is well formed and fits, only its word failed."""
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
        if extra and not commit_ok(pos + at, mv[at:at + ln], mv[at + ln:at + ln + extra]):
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


class LogRing:
    """
    Host side of the log records: delivery, the ring's drains, and counters.

    ``consumers[type](records)`` receives each delivery's records of that
    type, in seq order, outside ``lock`` (from a vCPU, the QEMU main loop or
    the shutdown thread), one delivery at a time.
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
        # (physical_memory_read, physical_memory_write, address_space_is_io,
        # &address_space_memory) once qemu_missing() found them all
        self._mem = None
        self._timer_lock = threading.Lock()
        self._timer = None
        self._timer_cb = None
        self._timer_ms = 0
        self._final = False
        self.stats: Dict[str, Any] = defaultdict(int)
        self.bad: List[str] = []
        self.drop_reported: Dict[int, int] = defaultdict(int)
        # (reason, cpu or -1, count): host-visible losses, persisted by the owner
        self.on_loss: Optional[Callable[[str, int, int], None]] = None
        # per CPU: (size, data_pa) latched at the first read, False once
        # stopped as corrupt; the last seq consumed (F_SEQ_AT_RESERVE)
        self._layout: List[Any] = []
        self._ring_seq: List[int] = []
        # stopped CPUs: (head, dropped) last seen, for counting what follows
        self._corrupt: Dict[int, Tuple[int, int]] = {}
        self.drain_ns = 0
        # seq merge (both ring modes): records wait in held (a heap) until every
        # smaller seq has arrived, or the gap is older than gap_ns
        self.held: List[Record] = []
        self.next_seq = 1
        self.gap_since: Optional[int] = None
        self.gap_ns = 0
        # the same unparsable bytes are skipped only this long after they
        # first failed (one timer period)
        self.retry_ns = 0
        self._last_ctl = None
        self._ring_bytes = 0
        self._fenced = False
        self._last_drain: Optional[str] = None
        self._cbuf = None
        self._rmb = _acquire_fence()
        # cpu -> (tail left before bytes that did not parse, when they first
        # failed)
        self._unparsed: Dict[int, Tuple[int, int]] = {}
        # merged batches waiting for delivery, in order; one deliverer at a time
        self._outbox: deque = deque()
        self._deliver_lock = threading.Lock()
        self._deliverer: Optional[int] = None
        # QEMU hooks: the vCPUs have stopped (vm state), the callbacks kept alive
        self._vm_stopped = threading.Event()
        self._hooks: List[Any] = []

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
        """Order committed records across drains (caller holds ``lock``; the
        result is queued, see ``pump``). Each missing prefix waits until the
        oldest record blocked by it has waited gap_ns. A drop count is only a
        hint: it cannot identify the missing seq on SMP. Never discard a late
        arrival, even after skipping its gap. Once a ring is stopped as
        corrupt, gaps no longer wait.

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

        no_wait = final or bool(self._corrupt)
        # Don't restart the hold on each successive hole in the same batch.
        # Conversely, a new hole *after* the expired prefix gets its own wait.
        expired_through = 0
        if not no_wait and now - self.gap_since >= self.gap_ns:
            expired_through = max((r.seq for r in held if now - r.read_ns >= self.gap_ns), default=0)
        out = []
        before = len(held)
        while held and (before_seq is None or held[0].seq < before_seq):
            r = held[0]
            gap = r.seq - self.next_seq
            if gap > 0:
                if not no_wait and r.seq > expired_through:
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
            self._outbox.append((out, "ring_final" if final else None))
        return len(out)

    def pump(self, wait: bool = True) -> None:
        """Deliver queued batches in order, outside ``lock``. With ``wait``
        it returns only once every batch queued so far has been handled,
        including one another thread is delivering now (even with nothing
        left queued: a live handler must not overtake it). Called by a
        consumer (re-entry), it returns at once: the outer delivery goes on
        after the consumer returns. ``wait=False`` (the host timer, which
        holds the BQL) leaves the batches to the thread delivering now; that
        thread looks again after it lets go, so none is stranded."""
        me = threading.get_ident()
        if self._deliverer == me:
            return
        outbox = self._outbox
        while True:
            if not self._deliver_lock.acquire(blocking=wait):
                return
            self._deliverer = me
            try:
                while outbox:
                    recs, how = outbox.popleft()
                    self._dispatch(recs, how)
            finally:
                self._deliverer = None
                self._deliver_lock.release()
            if not outbox:
                return

    def _dispatch(self, recs: List[Record], how: Optional[str]) -> None:
        if how is not None and len(recs) > 1:
            recs.sort(key=lambda r: r.seq)
        st = self.stats
        how = how or "ring"
        st["records"] += len(recs)
        st[f"records_{how}"] += len(recs)
        # Batch adjacent records only: grouping a whole drain by type would
        # reorder records of different types.
        for typ, group in groupby(recs, key=lambda r: r.type):
            rs = list(group)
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
        return recs, used, why

    def on_records_hypercall(self, cpu) -> None:
        """IGLOO_HYP_LOG_RECORDS: (va1, len1, va2, len2). Never raises over
        what the guest sent: a batch that cannot be read is a loss."""
        t0 = time.perf_counter_ns()
        get_arg = self.panda.arch.get_arg
        va1 = get_arg(cpu, 1, convention="syscall")
        n1 = get_arg(cpu, 2, convention="syscall")
        va2 = get_arg(cpu, 3, convention="syscall")
        n2 = get_arg(cpu, 4, convention="syscall")
        if not 0 <= n1 <= DIRECT_MAX or not 0 <= n2 <= DIRECT_MAX - n1:
            self.stats["records_read_failed"] += 1
            self.logger.error(f"log records at {va1:#x}: {n1} + {n2} bytes, over {DIRECT_MAX}")
            self.loss("read_failed", -1, 1)
            return
        try:
            from penguin import plugins
            read = plugins.mem.read_bytes_panda
            buf = read(cpu, va1, n1)
            if n2:
                buf += read(cpu, va2, n2)
        except Exception as e:  # a guest address or length: a loss, not fatal
            self.stats["records_read_failed"] += 1
            self.logger.error(f"log records at {va1:#x}+{n1}: {e!r}")
            self.loss("read_failed", -1, 1)
            return
        self.stats["records_hypercalls"] += 1
        self.stats["records_bytes"] += len(buf)
        with self.lock:
            recs, used, _why = self._parse_prefix(buf)
            if used != len(buf):
                self.loss("unparsable_bytes", -1, len(buf) - used)
            if self._final:
                # Consumers may have unloaded: count, never deliver.
                if recs:
                    self.loss("after_final", -1, len(recs))
                return
            # Deliver a direct record's committed predecessors first, under
            # the same lock, in both ring modes.
            ring = self.mode in RING_MODES
            if ring and recs:
                recs.sort(key=lambda r: r.seq)
                if self.ctl_pa:
                    try:
                        self._drain_locked("exit", before_seq=recs[0].seq)
                    except Exception as e:  # tails stay for the next drain
                        self.stats["drain_failed"] += 1
                        self.logger.error(f"log ring exit drain: {e!r}")
            now = time.monotonic_ns()
            for r in recs:
                r.read_ns = now
            if ring:
                for i, r in enumerate(recs):
                    self._outbox.append(([r], "hypercall"))
                    following = recs[i + 1].seq if i + 1 < len(recs) else None
                    self._sync_locked([r.seq], before_seq=following)
            elif recs:
                # No ring yet (before the config reply, or after a reset):
                # these seqs are spent, so the first ring record does not
                # wait for them as a gap.
                self.next_seq = max(self.next_seq, max(r.seq for r in recs) + 1)
                self._outbox.append((recs, "hypercall"))
        self.pump()
        self.drain_ns += time.perf_counter_ns() - t0

    # ---- QEMU ----

    def _phys(self):
        if self._lib is None:
            from cffi import FFI
            ffi = FFI()
            ffi.cdef(QEMU_CDEF)
            self._ffi = ffi
            self._lib = ffi.dlopen(str(self.panda.lib_path))
        return self._ffi, self._lib

    def _sym(self, name: str):
        """An optional QEMU function, or None if this build has none."""
        try:
            return getattr(self._phys()[1], name)
        except AttributeError:
            return None

    def qemu_missing(self) -> List[str]:
        """The QEMU symbols the ring cannot work without (QEMU_REQUIRED)
        that this build lacks, binding them on success. Without them the
        ring must stay off: never read guest memory some other way, never
        skip the RAM check."""
        if self._mem is not None:
            return []
        try:
            ffi, lib = self._phys()
        except Exception as e:  # no library at all
            return [f"the QEMU library ({e!r})"]
        found, missing = {}, []
        for name in QEMU_REQUIRED:
            for alias in QEMU_ALIASES.get(name, (name,)):
                try:
                    found[name] = ffi.addressof(lib, alias) if alias in QEMU_DATA else getattr(lib, alias)
                    break
                except AttributeError:
                    pass
            else:
                missing.append(" or ".join(QEMU_ALIASES.get(name, (name,))))
        if not missing:
            self._mem = (found["physical_memory_read"], found["physical_memory_write"],
                         found["address_space_is_io"], found["address_space_memory"])
        return missing

    def _with_bql(self, fn):
        locked, lock, unlock = (self._sym(n) for n in ("bql_locked", "bql_lock_impl", "bql_unlock"))
        if locked is None or lock is None or unlock is None or locked():
            return fn()
        lock(b"log_ring.py", 0)
        try:
            return fn()
        finally:
            unlock()

    def install_qemu_hooks(self, on_reset: Callable[[], None]) -> None:
        """Once QEMU is up (the first configuration): ``on_reset()`` at every
        system reset, and track whether the vCPUs are stopped."""
        if self._hooks:
            return
        ffi = self._phys()[0]
        reg_reset = self._sym("qemu_register_reset")
        reg_vm = self._sym("qemu_add_vm_change_state_handler")

        def reset_cb(_opaque):
            try:
                on_reset()
            except Exception as e:  # never raise into QEMU
                self.logger.error(f"log ring: system reset: {e!r}")

        def vm_cb(_opaque, running, _state):
            if running:
                self._vm_stopped.clear()
            else:
                self._vm_stopped.set()

        cbs = [ffi.callback("void(*)(void *)", reset_cb),
               ffi.callback("void(*)(void *, _Bool, int)", vm_cb)]
        self._hooks = cbs

        def install():
            if reg_reset is not None:
                reg_reset(cbs[0], ffi.NULL)
            if reg_vm is not None:
                reg_vm(cbs[1], ffi.NULL)
        self._with_bql(install)
        if reg_reset is None:
            self.logger.warning("log ring: QEMU has no qemu_register_reset; an unclean reset "
                                "is only noticed when the next kernel enables portal interrupts")

    def pause_vcpus(self) -> bool:
        """Stop every vCPU for good (the run is ending), so the final drain is
        final. True if they are stopped. Never from a vCPU thread. With the
        BQL (the main thread at pre-shutdown, after QEMU's main loop
        returned and before its cleanup) pause directly; otherwise
        ask the main loop (taking the BQL here could deadlock with a main
        thread waiting for this drain) and wait at most PAUSE_WAIT_S."""
        running = self._sym("runstate_is_running")
        in_vcpu = self._sym("qemu_in_vcpu_thread")
        if running is None or in_vcpu is None or in_vcpu():
            return False
        if not running():
            return True
        locked, pause = self._sym("bql_locked"), self._sym("pause_all_vcpus")
        if locked is not None and pause is not None and locked():
            pause()
            return True
        prepare, request = self._sym("qemu_system_vmstop_request_prepare"), \
            self._sym("qemu_system_vmstop_request")
        if prepare is None or request is None or not self._hooks:
            return False
        prepare()
        request(RUN_STATE_PAUSED)
        # Set by the vm state handler after pause_all_vcpus returned.
        return self._vm_stopped.wait(PAUSE_WAIT_S)

    def _is_ram(self, addr: int, n: int) -> bool:
        """Never read or write device memory at a guest-chosen address, nor
        past the end of the physical address space."""
        if self._mem is None:
            raise ValueError("log ring: QEMU's memory functions are not bound")
        if addr < 0 or n <= 0 or addr + n > PHYS_END:
            return False
        is_io, space = self._mem[2], self._mem[3]
        for page in range(addr & ~(_PAGE - 1), addr + n, _PAGE):
            if is_io(space, page):
                return False
        return True

    # ---- the ring ----

    def read_ctl_raw(self) -> bytes:
        ffi = self._ffi
        n = self.ncpus * self.stride
        if self._cbuf is None:
            self._cbuf = ffi.new("char[]", n)
            self._cview = ffi.buffer(self._cbuf, n)
        self._mem[0](self.ctl_pa, self._cbuf, n)
        return self._cview[:]

    def phys_read(self, addr: int, n: int) -> bytes:
        ffi = self._ffi
        buf = ffi.new("char[]", n)
        self._mem[0](addr, buf, n)
        return ffi.buffer(buf, n)[:]

    def phys_write(self, addr: int, data: bytes) -> None:
        self._mem[1](addr, self._ffi.from_buffer(data), len(data))

    def configured(self, mode: int, ncpus: int, stride: int, ctl_pa: int, size: int,
                   flags: int = 0, period_ms: int = 0, requested: int = 0) -> None:
        """The guest's config reply: start reading its rings. Every size in
        it is bounded before anything is allocated or read. ``period_ms``:
        the host timer period, which the gap and retry waits derive from;
        ``requested``: the size asked for (0: the driver's default)."""
        if mode not in RING_MODES:
            raise ValueError(f"unsupported log ring mode {mode}")
        missing = self.qemu_missing()
        if missing:
            raise ValueError(f"this QEMU lacks {', '.join(missing)}")
        if not 1 <= ncpus <= MAX_CPUS:
            raise ValueError(f"log ring: {ncpus} CPUs, expected 1..{MAX_CPUS}")
        limit = min(requested or RING_DEFAULT, RING_MAX)
        if not RING_MIN <= size <= limit or size & (size - 1):
            raise ValueError(f"log ring size {size} is not a power of two in {RING_MIN}..{limit}")
        ctl = struct.Struct(self.e + CTL_FMT)
        if ctl.size != stride:
            raise ValueError(f"log ring control stride {stride}, expected {ctl.size}")
        if not ctl_pa or not self._is_ram(ctl_pa, ncpus * stride):
            raise ValueError(f"log ring control array at {ctl_pa:#x} is not RAM below 2^64")
        self._ctl = ctl
        self.mode, self.ncpus, self.stride, self.ctl_pa, self.size = mode, ncpus, stride, ctl_pa, size
        self.flags = flags
        self._cbuf = self._last_ctl = None
        self._layout = [None] * ncpus
        self._ring_seq = [0] * ncpus
        self._corrupt = {}
        self._timer_ms = max(0, period_ms)
        period = self._timer_ms * 1_000_000
        self.gap_ns = period * 9 // 10
        self.retry_ns = period

    def reset(self, drain: bool = True) -> int:
        """The guest kernel is gone or going (REBOOT doorbell: ``drain``; a
        QEMU system reset: not, its memory may hold the reloaded images).
        Deliver what is held, stop the timer and forget the rings and the
        merge state, so nothing reads or writes the old addresses. Records
        arriving before the next configuration are direct. Returns the
        number delivered. A second call (a reboot's reset) does nothing."""
        self.stop_timer()
        with self.lock:
            if not self.ctl_pa and not self.held:
                return 0
            n = 0
            if not self._final:
                if drain and self.ctl_pa:
                    try:
                        n = self._drain_locked("reboot", final=True)
                    except Exception as e:
                        self.logger.error(f"log ring: reboot drain failed: {e!r}")
                elif self.held:
                    n = self.merge([], time.monotonic_ns(), final=True, why="reset")
                if not drain and self.ctl_pa:
                    if self._last_drain == "panic" and self._rings_were_empty():
                        # The panic doorbell's drain emptied every ring and
                        # nothing runs after a panic: nothing was lost.
                        self.stats["resets_after_panic_drain"] += 1
                    else:
                        # Whatever the rings held since the last drain: unknown.
                        self.loss("reset", -1, 0)
            self.mode = 0
            self.ctl_pa = self.ncpus = self.size = self.flags = 0
            self._cbuf = self._last_ctl = self._last_drain = None
            self._layout, self._ring_seq = [], []
            self._corrupt = {}
            self._unparsed.clear()
            self.drop_reported.clear()
            self.held = []
            self.next_seq = 1
            self.gap_since = None
            self.gap_ns = self.retry_ns = 0
            self._timer_ms = 0
            self.stats["reboots" if drain else "resets"] += 1
        self.pump()
        return n

    def _rings_were_empty(self) -> bool:
        """As of the last drain (its control read plus the tails it wrote),
        no ring held anything: head == tail for every CPU read."""
        last = self._last_ctl
        if last is None:
            return False
        for cpu in range(self.ncpus):
            if cpu in self._corrupt:
                continue
            head, tail = self._ctl.unpack_from(last, cpu * self.stride)[:2]
            if head != tail:
                return False
        return True

    def drain_live(self) -> None:
        """Pre-dispatch: publish committed records before a live handler."""
        # Guest mode flushes before portal calls only: a plain hypercall's
        # handler must still see this CPU's earlier records. Unchanged rings
        # cost one control read (the fast path in _drain_locked).
        if self.ctl_pa:
            self.drain("live")

    def drain(self, why: str) -> int:
        """Read every CPU's [tail, head), deliver it and advance tail. After
        the final drain, read and count it as lost instead. Returns the
        number read. Callers hold no lock. Never raises: a failed read
        leaves every tail for the next drain."""
        if not self.ctl_pa:
            return 0
        timer = why == "timer"
        if not self.lock.acquire(blocking=not timer):
            self.stats["timer_skipped_busy"] += 1
            return 0
        try:
            if not self.ctl_pa:
                return 0
            t0 = time.perf_counter_ns()
            try:
                n = self._drain_locked(why, discard=self._final)
            except Exception as e:
                self.stats["drain_failed"] += 1
                self.logger.error(f"log ring {why} drain: {e!r}")
                n = 0
            self.drain_ns += time.perf_counter_ns() - t0
        finally:
            self.lock.release()
        self.pump(wait=not timer)
        return n

    def _ring_corrupt(self, cpu: int, what: str, head: int, dropped: int) -> None:
        self._layout[cpu] = False
        self._corrupt[cpu] = (head, dropped)
        self._unparsed.pop(cpu, None)
        self.stats["ring_corrupt"] += 1
        self.logger.error(f"log ring CPU {cpu}: {what}; no longer reading this ring")
        self.loss("ring_corrupt", cpu, 1)

    def _count_corrupt(self, cpu: int, head: int, dropped: int) -> None:
        """A stopped ring is never read or written again, but the guest may
        still append to it: count head's and the drop counter's movement."""
        last_head, last_dropped = self._corrupt[cpu]
        if head == last_head and dropped == last_dropped:
            return
        self._corrupt[cpu] = (head, dropped)
        grown = (head - last_head) & U32_MAX
        if grown:
            self.loss("ring_corrupt_bytes", cpu, grown)
        if dropped != last_dropped:
            delta = (dropped - last_dropped) & U32_MAX
            self.stats["dropped"] += delta
            self.loss("ring_full", cpu, delta)

    def _check_layout(self, cpu: int, size: int, data_pa: int, head: int,
                      dropped: int) -> Optional[int]:
        """The data address to read CPU cpu's ring at, or None (no ring, or
        stopped). size and data_pa come from guest memory: only the
        configured size and the first address seen are ever used."""
        lay = self._layout[cpu]
        if lay is None:
            if size == 0 and data_pa == 0:
                lay = self._layout[cpu] = (0, 0)  # this CPU has no ring
            elif size != self.size or not data_pa:
                self._ring_corrupt(cpu, f"size {size:#x} / data {data_pa:#x}, configured "
                                        f"size {self.size:#x}", head, dropped)
                return None
            elif not self._is_ram(data_pa, size):
                self._ring_corrupt(cpu, f"data {data_pa:#x} is not RAM below 2^64", head, dropped)
                return None
            else:
                lay = self._layout[cpu] = (size, data_pa)
        elif lay != (size, data_pa):
            self._ring_corrupt(cpu, f"control entry changed to size {size:#x} / data {data_pa:#x} "
                                    f"from {lay[0]:#x} / {lay[1]:#x}", head, dropped)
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

    def _drain_locked(self, why: str, before_seq: Optional[int] = None,
                      final: Optional[bool] = None, discard: bool = False) -> int:
        """``discard``: after the final drain, count records as lost."""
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
        self._ring_bytes = 0
        self._fenced = False
        for cpu in range(self.ncpus):
            head, tail, dropped, g_size, g_pa = self._ctl.unpack_from(raw, cpu * stride)[:5]
            if cpu in self._corrupt:
                self._count_corrupt(cpu, head, dropped)
                continue
            # Drops first: a read that also stops the ring as corrupt takes
            # the drop counter it saw as the baseline for later losses.
            if dropped != self.drop_reported[cpu]:
                delta = (dropped - self.drop_reported[cpu]) & U32_MAX
                self.drop_reported[cpu] = dropped
                self.stats["dropped"] += delta
                self.loss("ring_full", cpu, delta)
            data_pa = self._check_layout(cpu, g_size, g_pa, head, dropped)
            if data_pa is None:
                continue
            try:
                end = self._read_cpu(cpu, data_pa, head, tail, why, read_ns, final or discard,
                                     discard, recs)
            except Exception as e:
                # Every address is bounded and checked, and QEMU's reads
                # cannot fail: an error here would recur at every drain and
                # stall every CPU. Stop this ring instead (counted).
                self._ring_corrupt(cpu, f"reading its ring failed: {e!r}", head, dropped)
                continue
            if end != tail:
                t = struct.pack(self.e + "I", end)
                tails.append((self.ctl_pa + cpu * stride + 4, t))
                new_ctl[cpu * stride + 4:cpu * stride + 8] = t
        # Tails only after every CPU was read: the whole batch goes to the
        # merge together.
        for addr, tail_bytes in tails:
            self.phys_write(addr, tail_bytes)
        self._last_ctl = bytes(new_ctl)
        self._last_drain = why
        if self._ring_bytes:
            self.stats["ring_bytes"] += self._ring_bytes
        if discard:
            return 0
        delivered = self.merge(recs, time.monotonic_ns(), final=final, why=why,
                               before_seq=before_seq, live=live)
        return delivered if final else len(recs)

    def _read_cpu(self, cpu: int, data_pa: int, head: int, tail: int, why: str, read_ns: int,
                  give_up: bool, discard: bool, recs: List[Record]) -> int:
        """Read CPU cpu's [tail, head) into ``recs``; the new tail.
        ``give_up`` (the final or reboot drain, which has no next drain):
        leave nothing behind, skipping and counting whatever fails."""
        size = self.size
        avail = (head - tail) & U32_MAX
        if not avail:
            return tail
        if avail > size:
            self.stats["head_behind_tail"] += 1
            return tail
        if not self._fenced:
            # Pairs with the guest's release of head: no byte below is
            # older than the head read above.
            self._rmb()
            self._fenced = True
        off = tail & (size - 1)
        first = min(avail, size - off)
        buf = self.phys_read(data_pa + off, first)
        if first < avail:
            buf += self.phys_read(data_pa, avail - first)
        if len(buf) != avail:
            raise ValueError(f"short physical ring read on CPU {cpu}: {len(buf)} of {avail}")
        extra = COMMIT_LEN if self.flags & F_COMMIT else 0
        ordered = bool(self.flags & F_SEQ_AT_RESERVE)
        start = 0  # bytes of buf consumed or skipped so far
        while True:
            pos = (tail + start) & U32_MAX
            part = buf[start:] if start else buf
            got, used, why_bad = self._parse_prefix(part, pos if extra else None)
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
            if got:
                self._ring_seq[cpu] = got[-1].seq
                if discard:
                    self.loss("after_final", cpu, len(got))
                else:
                    for r in got:
                        r.read_ns = read_ns
                    recs.extend(got)
            self._ring_bytes += used
            rest = avail - start
            end = (pos + used) & U32_MAX
            prev = self._unparsed.get(cpu)
            if used == rest:
                self._unparsed.pop(cpu, None)
                return end
            if give_up or (not used and prev is not None and prev[0] == pos
                           and read_ns - prev[1] >= self.retry_ns):
                # Not a racing read: the same bytes still fail a timer
                # period after they first did (or there is no next drain).
                end = self._skip(cpu, part, used, rest, pos, head, stale,
                                 bool(extra) and why_bad == "commit" and not stale)
                if give_up and end != head:
                    # One slot skipped: parse what follows it now.
                    start = (end - tail) & U32_MAX
                    continue
                return end
            self.stats["stale_retries" if stale else "unparsed_retries"] += 1
            if not (not used and prev is not None and prev[0] == pos):
                # Keep them for the next drain, never behind a later tail.
                self._unparsed[cpu] = (end, read_ns)
            return end

    def _skip(self, cpu: int, buf: bytes, used: int, avail: int, tail: int, head: int,
              stale: int, one_slot: bool) -> int:
        """Give the guest its space back past bytes that keep failing; the
        new tail. ``one_slot``: a well-formed header whose commit word fails,
        so only its slot (len + the word) goes; else everything to head."""
        skip = avail - used
        if one_slot:
            skip = HDR.unpack_from(buf, used)[2] + COMMIT_LEN
        end = (tail + used + skip) & U32_MAX
        self.stats["skipped_bytes"] += skip
        self.stats["skipped_regions"] += 1
        self.logger.error(f"log ring CPU {cpu}: skipped {skip} unparsable bytes at offset "
                          f"{(tail + used) & U32_MAX:#x}" + (f" ({stale} stale records)" if stale else ""))
        if stale:
            self.stats["stale_records"] += stale
            self.loss("stale", cpu, stale)
        else:
            self.loss("unparsable_bytes", cpu, skip)
        if end == head:
            self._unparsed.pop(cpu, None)
        else:
            # The rest is parsed afresh at the next drain.
            self._unparsed[cpu] = (end, time.monotonic_ns())
        return end

    def final_drain(self) -> None:
        """At shutdown: pause the vCPUs, then flush everything, unexpired
        holds included. Later drains and direct records count, never
        deliver (``after_final``)."""
        self.stop_timer()
        if self._final:
            return
        paused = bool(self.ctl_pa) and self.pause_vcpus()
        with self.lock:
            if self._final:
                return
            n = 0
            try:
                if self.ctl_pa:
                    n = self._drain_locked("final", final=True)
                elif self.held:
                    n = self.merge([], time.monotonic_ns(), final=True, why="final")
            except Exception as e:
                self.stats["drain_failed"] += 1
                self.logger.error(f"log ring final drain: {e!r}")
            self._final = True
            self.stats["final_records"] = n
            if self.ctl_pa:
                self.stats["final_vcpus_paused"] = int(paused)
        if self.ctl_pa and not paused:
            self.logger.warning("log ring: final drain with the vCPUs running; later records "
                                "are counted as after_final losses")
        self.pump()

    # host timer (QEMU main loop, BQL held)
    def start_timer(self) -> None:
        """Drain every timer period (host mode), or only expire gaps (guest
        mode, where the guest's own timer rings the doorbell, but only while
        its rings hold data: an idle guest would leave a held record waiting
        for the next unrelated exit). The period is ``configured``'s."""
        if self.mode not in RING_MODES or self._timer_ms <= 0 or self._timer is not None or self._final:
            return
        period = self._timer_ms * 1_000_000
        ffi, lib = self._phys()
        timer = self._timer = ffi.new("char[]", 256)

        def fire(_opaque):
            if self._timer is not timer or self._final:
                return
            due = self._timer_due
            try:
                if self.mode == MODES["host"]:
                    self.drain("timer")
                else:
                    self.expire_held()
            except Exception as e:  # never raise into QEMU
                self.logger.error(f"log ring timer drain: {e!r}")
            # Anchor to the original cadence, skipping missed ticks rather
            # than accumulating drain cost or firing a catch-up storm.
            with self._timer_lock:
                if self._timer is timer and not self._final:
                    now = lib.qemu_clock_get_ns(0)
                    self._timer_due = due + max(1, (now - due) // period + 1) * period
                    lib.timer_mod(timer, self._timer_due)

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
            n = self.merge([], time.monotonic_ns(), why="timer")
        finally:
            self.lock.release()
        self.pump(wait=False)
        return n

    def stop_timer(self) -> None:
        with self._timer_lock:
            if self._timer is not None:
                self._lib.timer_del(self._timer)
                self._timer = None

    def summary(self) -> dict:
        out = dict(self.stats)
        out["bad"] = self.bad[:50]
        out["drain_ms"] = self.drain_ns / 1e6
        out["mode"] = self.mode
        out["size"] = self.size
        out["ncpus"] = self.ncpus
        out["flags"] = self.flags
        out["timer_ms"] = self._timer_ms
        return out
