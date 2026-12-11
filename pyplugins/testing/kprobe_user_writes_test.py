"""
User-memory writes from kprobe handlers report what actually happened.

A kprobe or kretprobe handler runs in probe context (IRQs off or preemption
disabled). A user write there that needs a page fault (a page not yet faulted
in, a copy-on-write break, a private file page, a read-only mapping) can fail,
and ``mem.write_bytes`` must say so instead of queueing the write and returning
its length.

The guest script (patches/tests/kprobe_user_writes.yaml) calls write() on
/dev/null with a buffer of each page kind. An entry probe and a return probe on
the write syscall body, scoped to the script's comm, write into that buffer:

* ``count == BASE + case``: the entry handler writes b"KP" at buf and the return
  handler b"RT" at buf + 2;
* ``count == LONG + n``: the entry handler writes n bytes of b"L" at buf (more
  than one portal region, so it can be refused part way).

The guest then asks for each handler's result with
``send_hypercall kpuw_result <case>`` and checks it against what its memory
holds. Handler results also go to <outdir>/kprobe_user_writes.txt.
"""

from os.path import join

from penguin import Plugin, plugins

ACTOR = "kpuw_actor"
BASE = 0x4B500
LONG = 0x100000
LONG_CASE = "long"


class KprobeUserWritesTest(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.out = open(join(self.outdir, "kprobe_user_writes.txt"), "w",
                        buffering=1)
        # case -> {"enter": n, "return": n, "queued": bool}
        self.results = {}
        # tgid_pid -> (buf, case), from the entry probe to the return probe
        self.pending = {}
        plugins.send_hypercall.subscribe("kpuw_result", self.on_result)

        sym = None
        for cand in ("ksys_write", "SyS_write", "sys_write"):
            if cand in list(plugins.kffi.ffi.search_symbols(cand)):
                sym = cand
                break
        self.out.write(f"probe symbol: {sym}\n")
        if sym is None:
            return
        plugins.kprobes.kprobe(symbol=sym, on_enter=True, on_return=True,
                               process_filter=ACTOR)(self.on_write)

    def _record(self, case, which, n):
        r = self.results.setdefault(case, {})
        r[which] = n
        # True if write_bytes only queued the write (it must not, here).
        r["queued"] = r.get("queued", False) or plugins.mem._deferred is not None
        self.out.write(f"case={case} {which}={n} queued={r['queued']}\n")

    def on_write(self, pt_regs, is_enter, tgid_pid):
        mem = plugins.mem
        if is_enter:
            _, buf, count = pt_regs.get_args(3)
            if BASE <= count < BASE + 64:
                case, data = str(count - BASE), b"KP"
            elif LONG <= count < 2 * LONG:
                case, data = LONG_CASE, b"L" * (count - LONG)
            else:
                return
            self.pending[tgid_pid] = (buf, case)
            n = yield from mem.write_bytes(buf, data)
            self._record(case, "enter", n)
        else:
            got = self.pending.pop(tgid_pid, None)
            if got is None:
                return
            buf, case = got
            if case == LONG_CASE:
                return
            n = yield from mem.write_bytes(buf + 2, b"RT")
            self._record(case, "return", n)

    def on_result(self, case):
        r = self.results.get(case, {})
        out = " ".join(str(r.get(k, "-")) for k in ("enter", "return", "queued"))
        return 0, out

    def uninit(self):
        fails = getattr(plugins.mem, "deferred_write_failures", None)
        self.out.write(f"deferred_write_failures {fails}\n")
        self.out.close()
