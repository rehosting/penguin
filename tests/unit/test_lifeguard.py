"""In-place harness coverage for the Lifeguard intervention plugin
(pyplugins/interventions/lifeguard.py), driven host-side with no PANDA/guest.

The signal-send syscall handler is a portal generator (out of scope), but the
config-time signal classification, the delivery-drop path, and the CSV writer
are plain host logic. SIGKILL(9)/SIGSTOP(19) can only be suppressed at
syscall-send time, so they must land in syscall_blocked but NOT delivery_blocked.
"""
import types
from pathlib import Path

import pytest

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
LIFEGUARD = REPO_ROOT / "pyplugins" / "interventions" / "lifeguard.py"


def _load(tmp_path, blocked, doubles=None):
    return load_pyplugin(str(LIFEGUARD), outdir=tmp_path,
                         args={"conf": {"blocked_signals": blocked}},
                         doubles=doubles)


class _Deliver:
    def __init__(self, sig, pid=123, comm="httpd"):
        self.sig, self.pid, self.comm = sig, pid, comm
        self.drop = False


def test_classifies_syscall_only_vs_delivery_signals(tmp_path):
    # 9=SIGKILL (syscall-only), 15=SIGTERM, 11=SIGSEGV (delivery-capable).
    lp = _load(tmp_path, [9, 15, 11])
    assert lp.plugin.syscall_blocked_signals == {9, 15, 11}
    assert lp.plugin.delivery_blocked_signals == {15, 11}  # 9 dropped: syscall-only
    # CSV is created with a header row.
    assert (tmp_path / "lifeguard.csv").read_text().splitlines()[0] == \
        "signal,target_process,blocked,mechanism"


def test_delivery_hook_drops_and_logs_configured_signal(tmp_path):
    lp = _load(tmp_path, [15])
    ev = _Deliver(sig=15)
    lp.dispatch("signal_deliver", None, ev)
    assert ev.drop is True
    rows = (tmp_path / "lifeguard.csv").read_text().splitlines()
    assert rows[-1] == "15,123,1,delivery"


def test_delivery_hook_ignores_unconfigured_signal(tmp_path):
    lp = _load(tmp_path, [15])
    ev = _Deliver(sig=2)  # SIGINT not blocked
    lp.dispatch("signal_deliver", None, ev)
    assert ev.drop is False
    # Nothing beyond the header row was written.
    assert len((tmp_path / "lifeguard.csv").read_text().splitlines()) == 1


def test_no_delivery_subscription_when_only_syscall_only_signals(tmp_path):
    lp = _load(tmp_path, [9])  # SIGKILL only -> no delivery hook path
    assert lp.plugin.delivery_blocked_signals == set()
    assert not any(ev == "signal_deliver" for (_p, ev, _c) in lp.subscriptions)


# --- signal-send syscall interception, driven through the harness pump --------

class _Proto:
    def __init__(self, name, vals):
        self.name = name
        self._vals = vals

    def arg_value(self, args, *names, fallback_index=None):
        for n in names:
            if n in self._vals:
                return self._vals[n]
        return None


class _OSI:
    def get_proc(self):
        yield from ()
        return type("P", (), {"pid": 100})()

    def get_proc_name(self, target=None):
        yield from ()
        return "victim" if target else "attacker"


class _SC:
    def __init__(self):
        self.skip_syscall = False
        self.retval = None


def test_kill_syscall_blocks_configured_signal(tmp_path):
    lp = _load(tmp_path, [15], doubles={"osi": _OSI()})
    sc = _SC()
    proto = _Proto("sys_kill", {"sig": 15, "pid": 100})
    lp.dispatch_syscall("kill", None, proto, sc, on_return=False)
    assert sc.skip_syscall is True and sc.retval == 0
    assert (tmp_path / "lifeguard.csv").read_text().splitlines()[-1] == \
        "15,100,1,syscall:kill"


def test_kill_syscall_passes_through_unblocked_signal(tmp_path):
    lp = _load(tmp_path, [15], doubles={"osi": _OSI()})
    sc = _SC()
    proto = _Proto("sys_kill", {"sig": 2, "pid": 100})  # SIGINT not blocked
    lp.dispatch_syscall("kill", None, proto, sc, on_return=False)
    assert sc.skip_syscall is False
    assert (tmp_path / "lifeguard.csv").read_text().splitlines()[-1] == \
        "2,100,0,syscall:kill"


def test_sigkill_is_blocked_at_syscall_level(tmp_path):
    # SIGKILL can't be caught, so the only place to suppress it is the send syscall.
    lp = _load(tmp_path, [9], doubles={"osi": _OSI()})
    sc = _SC()
    proto = _Proto("sys_kill", {"sig": 9, "pid": 100})
    lp.dispatch_syscall("kill", None, proto, sc, on_return=False)
    assert sc.skip_syscall is True and sc.retval == 0


# --- process-group and broadcast targets ---------------------------------------
#
# kill(2) takes a signed pid_t, but syscall arguments reach the handler as
# unsigned register values: kill(-545, SIGKILL) arrives as 0xfffffffffffffddf
# on a 64-bit guest. Passing that to osi.get_proc_name used to overflow the
# portal header's u32 pid field inside the hypercall handler and end the run.


def _module(lp):
    # The harness loads the plugin file without registering it in sys.modules.
    return types.SimpleNamespace(**type(lp.plugin).__init__.__globals__)


@pytest.mark.parametrize("raw,expected", [
    (None, None),
    (0, 0),
    (1, 1),
    (545, 545),
    (0x7FFFFFFF, 0x7FFFFFFF),
    (0xFFFFFFFF, -1),                    # 32-bit guest, kill(-1, ...)
    (0xFFFFFDDF, -545),                  # 32-bit guest, kill(-545, ...)
    (0xFFFFFFFFFFFFFFFF, -1),            # 64-bit guest, kill(-1, ...)
    (0xFFFFFFFFFFFFFDDF, -545),          # 64-bit guest, kill(-545, ...)
    (-545, -545),                        # already signed
])
def test_signed_pid(tmp_path, raw, expected):
    mod = _module(_load(tmp_path, [15]))
    assert mod.signed_pid(raw) == expected


@pytest.mark.parametrize("name,target,expected", [
    ("kill", 0, "own process group"),
    ("kill", -1, "all processes"),
    ("kill", -545, "process group 545"),
    ("rt_sigqueueinfo", -7, "process group 7"),
    ("pidfd_send_signal", 3, "pidfd 3"),
    ("tgkill", -5, "pid -5"),
])
def test_describe_target(tmp_path, name, target, expected):
    mod = _module(_load(tmp_path, [15]))
    assert mod.describe_target(name, target) == expected


class _StrictOSI(_OSI):
    """get_proc_name must only ever see a single, positive pid."""

    def __init__(self):
        self.looked_up = []

    def get_proc_name(self, target=None):
        if target is not None:
            assert 0 < target <= 0xFFFFFFFF, f"lookup of non-pid {target}"
            self.looked_up.append(target)
        return (yield from super().get_proc_name(target))


@pytest.mark.parametrize("raw,signed", [
    (0xFFFFFFFFFFFFFDDF, -545),   # kill -9 -545 on a 64-bit guest
    (0xFFFFFDDF, -545),           # same on a 32-bit guest
    (0xFFFFFFFFFFFFFFFF, -1),     # kill -9 -1
    (0, 0),                       # kill -9 0
])
def test_group_kill_does_not_look_up_a_process(tmp_path, raw, signed):
    osi = _StrictOSI()
    lp = _load(tmp_path, [15], doubles={"osi": osi})
    sc = _SC()
    proto = _Proto("sys_kill", {"sig": 9, "pid": raw})
    lp.dispatch_syscall("kill", None, proto, sc, on_return=False)
    assert sc.skip_syscall is False
    assert osi.looked_up == []
    assert (tmp_path / "lifeguard.csv").read_text().splitlines()[-1] == \
        f"9,{signed},0,syscall:kill"


def test_blocked_group_kill_is_recorded_signed(tmp_path):
    osi = _StrictOSI()
    lp = _load(tmp_path, [15], doubles={"osi": osi})
    sc = _SC()
    proto = _Proto("sys_kill", {"sig": 15, "pid": 0xFFFFFFFFFFFFFDDF})
    lp.dispatch_syscall("kill", None, proto, sc, on_return=False)
    assert sc.skip_syscall is True and sc.retval == 0
    assert (tmp_path / "lifeguard.csv").read_text().splitlines()[-1] == \
        "15,-545,1,syscall:kill"


def test_pidfd_target_is_not_looked_up_as_pid(tmp_path):
    osi = _StrictOSI()
    lp = _load(tmp_path, [15], doubles={"osi": osi})
    proto = _Proto("sys_pidfd_send_signal", {"sig": 15, "pidfd": 3})
    lp.dispatch_syscall("pidfd_send_signal", None, proto, _SC(), on_return=False)
    assert osi.looked_up == []


def test_positive_target_is_still_looked_up(tmp_path):
    osi = _StrictOSI()
    lp = _load(tmp_path, [15], doubles={"osi": osi})
    proto = _Proto("sys_kill", {"sig": 2, "pid": 545})
    lp.dispatch_syscall("kill", None, proto, _SC(), on_return=False)
    assert osi.looked_up == [545]
