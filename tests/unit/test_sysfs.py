"""In-place harness coverage for the Sysfs registrar (pyplugins/hyperfile/sysfs.py),
driven host-side with no PANDA/guest.

Sysfs is the kernel-facing half of the pseudofile stack for ``/sys``. Unlike proc,
every sysfs attribute must live in a directory (``foo/bar``); root-level names are
rejected. Behind the FFI-enum boundary, so loaded with ``real_isf=`` and asserted
against the **real** op numbers each ``PortalCmd`` carries.
"""
from pathlib import Path

from penguin.testing import RealKffi, drive, load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
SYSFS = str(REPO_ROOT / "pyplugins" / "hyperfile" / "sysfs.py")


class _FakeSysFile:
    """Duck-typed SysFile: not a SysFile subclass, so no show/store is 'overridden'
    and the ops-struct build stays a no-op (that path is a guest concern)."""

    def __init__(self, path):
        self.PATH = path

    @property
    def full_path(self):
        return self.PATH

    @property
    def fs_relative_path(self):
        return (self.PATH or "").strip("/")


class _KFFI(RealKffi):
    REQ = b"\x00\x01\x02\x03"

    def __init__(self, isf_paths):
        super().__init__(isf_paths)
        self.requests = []

    def new(self, type_name, init_data):
        self.requests.append((type_name, dict(init_data)))
        return self.REQ


class _HostAbiType:
    """portal_sysfs_create_req as a driver with the errno contract has it."""

    def __init__(self, real):
        self.members = dict(getattr(real, "members", None) or {})
        self.members["host_abi"] = object()


class _AbiFFI:
    def __init__(self, ffi):
        self._ffi = ffi

    def get_type(self, name):
        t = self._ffi.get_type(name)
        if name == "struct portal_sysfs_create_req":
            return _HostAbiType(t)
        return t

    def __getattr__(self, name):
        return getattr(self._ffi, name)


class _AbiKFFI(_KFFI):
    """A driver with the host_abi field, whatever the pinned ISF has."""

    def __init__(self, isf_paths):
        super().__init__(isf_paths)
        self.ffi = _AbiFFI(self.ffi)


class _NoHostAbiType:
    """portal_sysfs_create_req as an older driver has it: no host_abi."""

    def __init__(self, real):
        self.members = dict(getattr(real, "members", None) or {})
        self.members.pop("host_abi", None)


class _OldFFI(_AbiFFI):
    def get_type(self, name):
        t = self._ffi.get_type(name)
        if name == "struct portal_sysfs_create_req":
            return _NoHostAbiType(t)
        return t


class _OldKFFI(_KFFI):
    """A driver older than the host_abi field, whatever the pinned ISF has."""

    def __init__(self, isf_paths):
        super().__init__(isf_paths)
        self.ffi = _OldFFI(self.ffi)


class _Portal:
    def __init__(self, budget=100):
        self._budget = budget
        self.interrupts = []
        self.handlers = {}

    def register_interrupt_handler(self, name, fn):
        self.handlers[name] = fn

    def queue_interrupt(self, name):
        self.interrupts.append(name)

    def take_install_budget(self):
        if self._budget > 0:
            self._budget -= 1
            return True
        return False


def _load(tmp_path, isf, portal=None):
    doubles = {"kffi": _KFFI(isf)}
    if portal is not None:
        doubles["portal"] = portal
    return load_pyplugin(SYSFS, outdir=tmp_path, real_isf=isf, doubles=doubles)


# --- register_sysfs: the queue/dedup handoff ------------------------------- #
def test_register_sysfs_queues_file_with_mode(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    f = _FakeSysFile("class/net/eth0/foo")
    lp.plugin.register_sysfs(f, mode=0o600)
    assert lp.plugin._pending_sysfs == [("class/net/eth0/foo", f, 0o600)]
    assert lp.plugin._sysfs["class/net/eth0/foo"] is f
    assert any("portal.queue_interrupt" in c[0] for c in lp.calls)


def test_register_sysfs_uses_explicit_path_arg(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    f = _FakeSysFile(None)
    lp.plugin.register_sysfs(f, path="devices/foo")
    assert f.PATH == "devices/foo"
    assert lp.plugin._sysfs["devices/foo"] is f


def test_register_sysfs_requires_a_path(tmp_path, portal_isf):
    import pytest
    lp = _load(tmp_path, portal_isf)
    with pytest.raises(ValueError):
        lp.plugin.register_sysfs(_FakeSysFile(None))


def test_register_sysfs_deduplicates(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    lp.plugin.register_sysfs(_FakeSysFile("dir/dup"))
    lp.plugin.register_sysfs(_FakeSysFile("dir/dup"))
    # second registration is not re-queued (dedup), only the map is refreshed
    assert len(lp.plugin._pending_sysfs) == 1


# --- _get_or_create_sysfs_dir: the dir portal command ---------------------- #
def test_root_dir_is_zero_without_portal(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    ret, yielded = drive(lp.plugin._get_or_create_sysfs_dir(""), collect=True)
    assert ret == 0 and yielded == []


def test_nested_dir_creation_emits_command_per_level(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    import hyper.consts as consts

    ret, yielded = drive(lp.plugin._get_or_create_sysfs_dir("class/net"),
                         responses=[3, 8], collect=True)
    assert len(yielded) == 2
    assert all(c.op == consts.HYPER_OP.HYPER_OP_SYSFS_CREATE_OR_LOOKUP_DIR
               for c in yielded)
    assert ret == 8
    assert lp.plugin._sysfs_dirs == {"class": 3, "class/net": 8}


def test_dir_creation_failure_raises(tmp_path, portal_isf):
    import pytest
    lp = _load(tmp_path, portal_isf)
    with pytest.raises(RuntimeError):
        drive(lp.plugin._get_or_create_sysfs_dir("bad"), responses=[0])


# --- _register_sysfs: the file-create portal command ----------------------- #
def test_directory_backed_file_emits_create_file_command(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    import hyper.consts as consts

    _ret, yielded = drive(
        lp.plugin._register_sysfs([("dir/foo", _FakeSysFile("dir/foo"), 0o644)]),
        responses=[4, 1], collect=True)
    ops = [c.op for c in yielded]
    assert ops == [consts.HYPER_OP.HYPER_OP_SYSFS_CREATE_OR_LOOKUP_DIR,
                   consts.HYPER_OP.HYPER_OP_SYSFS_CREATE_FILE]
    assert yielded[-1].data == _KFFI.REQ


def test_root_level_file_is_rejected(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    # a name with no directory level is skipped (sysfs requires foo/bar) -> no command
    _ret, yielded = drive(
        lp.plugin._register_sysfs([("toplevel", _FakeSysFile("toplevel"), 0o644)]),
        collect=True)
    assert yielded == []


# --- the interrupt handler drains the pending queue ------------------------ #
def test_interrupt_handler_drains_pending(tmp_path, portal_isf):
    portal = _Portal()
    lp = _load(tmp_path, portal_isf, portal=portal)
    lp.plugin.register_sysfs(_FakeSysFile("dir/a"))
    lp.plugin.register_sysfs(_FakeSysFile("dir/b"))
    assert len(lp.plugin._pending_sysfs) == 2
    drive(lp.plugin._hypersysfs_interrupt_handler(), responses=[1, 1, 1, 1])
    assert lp.plugin._pending_sysfs == []


# --- refusals, deferral and batch isolation (errno contract) --------------- #
def _u64(v):
    return v & 0xFFFFFFFFFFFFFFFF


EOPNOTSUPP, ENOTDIR, EEXIST, EAGAIN, ENOENT, ENOMEM = 95, 20, 17, 11, 2, 12


class _RecLogger:
    def __init__(self):
        self.records = []

    def _rec(level):
        def f(self, msg, *a, **k):
            self.records.append((level, msg))
        return f

    debug = _rec("debug")
    info = _rec("info")
    warning = _rec("warning")
    error = _rec("error")

    def at(self, level):
        return [m for lv, m in self.records if lv == level]


class _EventPortal(_Portal):
    """_Portal plus the netdev-event API the deferral uses."""

    def __init__(self, budget=100):
        super().__init__(budget)
        self.netdev_event_seq = 0
        self.subscribed = set()

    def subscribe_netdev_events(self, name):
        self.subscribed.add(name)

    def unsubscribe_netdev_events(self, name):
        self.subscribed.discard(name)


class _Netdevs:
    def __init__(self, names):
        self._pending_netdevs = list(names)
        self.registered = []

    def ensure_netdev_from_path(self, path):
        pass

    def _netdevs_interrupt_handler(self):
        while self._pending_netdevs:
            self.registered.append(self._pending_netdevs.pop(0))
            yield "register-netdev"
        return False


def _load_ev(tmp_path, isf, portal=None, netdevs=None, kffi_cls=None):
    doubles = {"kffi": (kffi_cls or _AbiKFFI)(isf), "portal": portal or _EventPortal()}
    if netdevs is not None:
        doubles["netdevs"] = netdevs
    lp = load_pyplugin(SYSFS, outdir=tmp_path, real_isf=isf, doubles=doubles)
    lp.plugin.logger = _RecLogger()
    lp.kffi = doubles["kffi"]
    return lp


def _ops(yielded):
    import hyper.consts as consts
    names = {consts.HYPER_OP.HYPER_OP_SYSFS_CREATE_OR_LOOKUP_DIR: "dir",
             consts.HYPER_OP.HYPER_OP_SYSFS_CREATE_FILE: "file"}
    return [names.get(getattr(c, "op", None), c) for c in yielded]


def test_refused_dir_is_skipped_with_warning_and_batch_continues(tmp_path, portal_isf):
    lp = _load_ev(tmp_path, portal_isf)
    batch = [("bus/platform/drivers/x/f", _FakeSysFile("bus/platform/drivers/x/f"), 0o644),
             ("kernel/ok/a", _FakeSysFile("kernel/ok/a"), 0o644)]
    # bus=1 platform=2 drivers=3 x -> ENOTDIR ; kernel=4 ok=5 file=6
    _r, y = drive(lp.plugin._register_sysfs(batch),
                  responses=[1, 2, 3, _u64(-ENOTDIR), 4, 5, 6], collect=True)
    assert _ops(y) == ["dir"] * 4 + ["dir", "dir", "file"]
    log = lp.plugin.logger
    assert any("bus/platform/drivers/x" in m and "ENOTDIR" in m for m in log.at("warning"))
    assert log.at("error") == []
    assert lp.plugin._deferred_sysfs == {}


def test_refused_dir_warns_once_per_dir(tmp_path, portal_isf):
    lp = _load_ev(tmp_path, portal_isf)
    batch = [(f"bus/platform/{n}", _FakeSysFile(f"bus/platform/{n}"), 0o644) for n in "ab"]
    drive(lp.plugin._register_sysfs(batch),
          responses=[1, _u64(-EOPNOTSUPP), _u64(-EOPNOTSUPP)])
    assert len(lp.plugin.logger.at("warning")) == 1


def test_refused_file_is_a_warning_not_an_error(tmp_path, portal_isf):
    lp = _load_ev(tmp_path, portal_isf)
    drive(lp.plugin._register_sysfs([("bus/platform/f", _FakeSysFile("bus/platform/f"), 0o644)]),
          responses=[1, 2, _u64(-EOPNOTSUPP)])
    log = lp.plugin.logger
    assert any("EOPNOTSUPP" in m for m in log.at("warning")) and log.at("error") == []


def test_old_driver_failure_is_an_error_and_batch_continues(tmp_path, portal_isf):
    # Old drivers answer WRITE_FAIL -> None: an error, but no abort.
    lp = _load_ev(tmp_path, portal_isf)
    batch = [("a/f", _FakeSysFile("a/f"), 0o644), ("b/g", _FakeSysFile("b/g"), 0o644)]
    _r, y = drive(lp.plugin._register_sysfs(batch), responses=[None, 7, 8], collect=True)
    assert _ops(y) == ["dir", "dir", "file"]
    assert len(lp.plugin.logger.at("error")) == 1
    assert "a" not in lp.plugin._sysfs_dirs and lp.plugin._sysfs_dirs["b"] == 7


def test_unexpected_exception_in_one_entry_does_not_stop_the_batch(tmp_path, portal_isf):
    lp = _load_ev(tmp_path, portal_isf)

    class _Boom(_FakeSysFile):
        pass

    def bad_ops(sysfs_file):
        if isinstance(sysfs_file, _Boom):
            raise TypeError("bad model")
        return b""
        yield  # pragma: no cover

    lp.plugin._make_ops_struct = bad_ops
    batch = [("a/f", _Boom("a/f"), 0o644), ("a/g", _FakeSysFile("a/g"), 0o644)]
    _r, y = drive(lp.plugin._register_sysfs(batch), responses=[3, 9], collect=True)
    assert _ops(y) == ["dir", "file"]
    assert any("bad model" in m for m in lp.plugin.logger.at("error"))


def test_eagain_defers_until_a_netdev_event(tmp_path, portal_isf):
    portal = _EventPortal()
    lp = _load_ev(tmp_path, portal_isf, portal=portal)
    f = _FakeSysFile("class/net/br0/bridge/portal_z")
    lp.plugin.register_sysfs(f)
    # class=1 net=2 br0 -> EAGAIN
    drive(lp.plugin._hypersysfs_interrupt_handler(), responses=[1, 2, _u64(-EAGAIN)])
    assert "class/net/br0/bridge/portal_z" in lp.plugin._deferred_sysfs
    assert "sysfs" in portal.subscribed
    assert lp.plugin.logger.at("error") == []

    # A window without a netdev event does not retry (no portal ops at all).
    _r, y = drive(lp.plugin._hypersysfs_interrupt_handler(), collect=True)
    assert y == [] and lp.plugin._deferred_sysfs

    # The guest registers br0: the next window retries from the cached prefix.
    portal.netdev_event_seq += 1
    _r, y = drive(lp.plugin._hypersysfs_interrupt_handler(),
                  responses=[3, 4, 5], collect=True)
    assert _ops(y) == ["dir", "dir", "file"]  # br0, bridge, file
    assert lp.plugin._deferred_sysfs == {} and lp.plugin._defer_attempts == {}

    # Nothing left: the next window unsubscribes.
    drive(lp.plugin._hypersysfs_interrupt_handler())
    assert "sysfs" not in portal.subscribed


def test_deferral_outlasts_many_unrelated_netdev_events(tmp_path, portal_isf):
    # Other interfaces' events (e.g. a firmware's netdev churn) must not use
    # up the entry's retries: it is created whenever its parent appears.
    portal = _EventPortal(budget=10_000)  # the double's budget never refills
    lp = _load_ev(tmp_path, portal_isf, portal=portal)
    lp.plugin._sysfs_dirs.update({"class": 1, "class/net": 2})
    lp.plugin.register_sysfs(_FakeSysFile("class/net/late0/x"))
    for _ in range(500):
        drive(lp.plugin._hypersysfs_interrupt_handler(), responses=[_u64(-EAGAIN)])
        portal.netdev_event_seq += 1
    assert "class/net/late0/x" in lp.plugin._deferred_sysfs
    drive(lp.plugin._hypersysfs_interrupt_handler(), responses=[3, 4, 5])
    assert lp.plugin._deferred_sysfs == {} and lp.plugin._defer_attempts == {}
    assert not any("Giving up" in m for m in lp.plugin.logger.at("warning"))


def test_enoent_parent_gone_forgets_cache_and_defers(tmp_path, portal_isf):
    # S8: the borrowed netdev was deleted, the cached dir id is stale.
    portal = _EventPortal()
    lp = _load_ev(tmp_path, portal_isf, portal=portal)
    lp.plugin._sysfs_dirs.update({"devices": 1, "devices/virtual": 2,
                                  "devices/virtual/net": 3,
                                  "devices/virtual/net/n2": 4,
                                  "devices/virtual/net/n2/sub": 5})
    lp.plugin.register_sysfs(_FakeSysFile("devices/virtual/net/n2/portal_d"))
    # The file op, then n2 is looked up again at once: not there.
    _r, y = drive(lp.plugin._hypersysfs_interrupt_handler(),
                  responses=[_u64(-ENOENT), _u64(-EAGAIN)], collect=True)
    assert _ops(y) == ["file", "dir"]
    assert "devices/virtual/net/n2" not in lp.plugin._sysfs_dirs
    assert "devices/virtual/net/n2/sub" not in lp.plugin._sysfs_dirs
    assert lp.plugin._sysfs_dirs["devices/virtual/net"] == 3
    assert "devices/virtual/net/n2/portal_d" in lp.plugin._deferred_sysfs

    # n2 recreated -> event -> re-resolved from the parent, then the file.
    portal.netdev_event_seq += 1
    _r, y = drive(lp.plugin._hypersysfs_interrupt_handler(), responses=[14, 15], collect=True)
    assert _ops(y) == ["dir", "file"]
    assert lp.plugin._sysfs_dirs["devices/virtual/net/n2"] == 14


def test_enoent_on_dir_op_forgets_the_parent(tmp_path, portal_isf):
    portal = _EventPortal()
    lp = _load_ev(tmp_path, portal_isf, portal=portal)
    lp.plugin._sysfs_dirs.update({"class": 1, "class/net": 2, "class/net/eth9": 3})
    lp.plugin.register_sysfs(_FakeSysFile("class/net/eth9/newdir/f"))
    drive(lp.plugin._hypersysfs_interrupt_handler(),
          responses=[_u64(-ENOENT), _u64(-EAGAIN)])
    assert "class/net/eth9" not in lp.plugin._sysfs_dirs
    assert lp.plugin._sysfs_dirs["class/net"] == 2


def test_every_stale_level_is_resolved_again_without_an_event(tmp_path, portal_isf):
    # br0 was deleted and is back, so br0's id and br0/bridge's are both stale
    # and br0's netdev event is already over.
    lp = _load_ev(tmp_path, portal_isf)
    lp.plugin._sysfs_dirs.update({"class": 1, "class/net": 2, "class/net/br0": 3,
                                  "class/net/br0/bridge": 4})
    lp.plugin.register_sysfs(_FakeSysFile("class/net/br0/bridge/f"))
    _r, y = drive(lp.plugin._hypersysfs_interrupt_handler(),
                  responses=[_u64(-ENOENT), _u64(-ENOENT), 13, 14, 15], collect=True)
    # the file, bridge below the old br0, then br0, bridge and the file
    assert _ops(y) == ["file", "dir", "dir", "dir", "file"]
    assert lp.plugin._deferred_sysfs == {}
    assert lp.plugin._sysfs_dirs["class/net/br0/bridge"] == 14


def test_parent_that_keeps_disappearing_is_deferred(tmp_path, portal_isf):
    lp = _load_ev(tmp_path, portal_isf)
    lp.plugin.register_sysfs(_FakeSysFile("a/b/f"))
    drive(lp.plugin._hypersysfs_interrupt_handler(),
          responses=[1, 2, _u64(-ENOENT)] + [3, _u64(-ENOENT)] * 5)
    assert "a/b/f" in lp.plugin._deferred_sysfs
    assert lp.plugin.logger.at("error") == []


def test_other_errno_is_an_error_not_deferred(tmp_path, portal_isf):
    lp = _load_ev(tmp_path, portal_isf)
    lp.plugin.register_sysfs(_FakeSysFile("a/f"))
    drive(lp.plugin._hypersysfs_interrupt_handler(), responses=[1, _u64(-ENOMEM)])
    assert lp.plugin._deferred_sysfs == {}
    assert any("ENOMEM" in m for m in lp.plugin.logger.at("error"))


def test_handler_drains_pending_netdevs_first(tmp_path, portal_isf):
    netdevs = _Netdevs(["netauto1"])
    lp = _load_ev(tmp_path, portal_isf, netdevs=netdevs)
    lp.plugin.register_sysfs(_FakeSysFile("class/net/netauto1/portal_q"))
    _r, y = drive(lp.plugin._hypersysfs_interrupt_handler(),
                  responses=[None, 1, 2, 3, 4], collect=True)
    assert y[0] == "register-netdev" and netdevs.registered == ["netauto1"]
    assert _ops(y[1:]) == ["dir", "dir", "dir", "file"]


def test_handler_honours_budget_and_requeues(tmp_path, portal_isf):
    portal = _EventPortal(budget=1)
    lp = _load_ev(tmp_path, portal_isf, portal=portal)
    lp.plugin.register_sysfs(_FakeSysFile("a/x"))
    lp.plugin.register_sysfs(_FakeSysFile("a/y"))
    portal.interrupts.clear()
    drive(lp.plugin._hypersysfs_interrupt_handler(), responses=[1, 2])
    assert len(lp.plugin._pending_sysfs) == 1 and portal.interrupts == ["sysfs"]


def test_uninit_lists_entries_still_deferred(tmp_path, portal_isf):
    lp = _load_ev(tmp_path, portal_isf)
    lp.plugin.register_sysfs(_FakeSysFile("class/net/br9/x"))
    drive(lp.plugin._hypersysfs_interrupt_handler(), responses=[1, 2, _u64(-EAGAIN)])
    lp.plugin.uninit()
    assert any("class/net/br9/x" in m for m in lp.plugin.logger.at("warning"))


# --- host_abi handshake ----------------------------------------------------- #
def test_requests_carry_host_abi_when_the_driver_has_the_field(tmp_path, portal_isf):
    from hyper.portal import PORTAL_PSEUDOFILE_ABI
    lp = _load_ev(tmp_path, portal_isf)
    drive(lp.plugin._register_sysfs([("kernel/ok/a", _FakeSysFile("kernel/ok/a"), 0o644)]),
          responses=[4, 5, 6])
    kffi = lp.kffi
    reqs = [d for t, d in kffi.requests if t == "struct portal_sysfs_create_req"]
    assert len(reqs) == 3
    assert all(d.get("host_abi") == PORTAL_PSEUDOFILE_ABI for d in reqs)
    assert lp.plugin.logger.at("error") == []


def test_old_driver_without_host_abi_is_named_once_and_still_works(tmp_path, portal_isf):
    lp = _load_ev(tmp_path, portal_isf, kffi_cls=_OldKFFI)
    batch = [(f"kernel/ok/{n}", _FakeSysFile(f"kernel/ok/{n}"), 0o644) for n in "ab"]
    drive(lp.plugin._register_sysfs(batch), responses=[4, 5, 6, 7])
    kffi = lp.kffi
    assert all("host_abi" not in d for _t, d in kffi.requests)
    errs = lp.plugin.logger.at("error")
    assert len(errs) == 1 and "host_abi" in errs[0] and "older" in errs[0]
    assert lp.plugin._sysfs_dirs == {"kernel": 4, "kernel/ok": 5}


def test_out_of_range_result_is_never_cached_as_a_dir_id(tmp_path, portal_isf):
    lp = _load_ev(tmp_path, portal_isf)
    # Not an errno, not a C int: garbage (e.g. a mis-decoded reply).
    drive(lp.plugin._register_sysfs([("kernel/x/a", _FakeSysFile("kernel/x/a"), 0o644)]),
          responses=[1 << 40])
    assert "kernel" not in lp.plugin._sysfs_dirs
    assert any("kernel" in m for m in lp.plugin.logger.at("error"))
