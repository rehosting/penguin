"""In-place harness coverage for the pseudofile *composition* + *registration*
layer (pyplugins/hyperfile/pseudofiles.py), driven host-side with no PANDA/guest.

Where ``test_{read,write,seek,ioctl}_models.py`` cover what each model *does*,
this covers how a pseudofile config is turned into a live node:

  * composition — ``_create_dynamic_class`` assembles the right model mixins into
    one class (correct MRO) with the right kwargs, and the per-domain resolvers
    (``_resolve_mixin``/``_create_ioctl_handler``/``_translate_kwargs``/
    ``_normalize_ioctl_conf``/``_resolve_known_size``) that feed it;
  * passing to the kernel — ``_populate_hf_config`` routes each path prefix to the
    correct subsystem registrar (devfs/procfs/sysctl/sysfs) with the composed
    instance, and defers MTD nodes to the native subsystem.

The Pseudofiles ``__init__`` initializes the tracker and reads config, so we load
with ``call_init=False`` and set ``config``/``_tracking`` directly.
"""
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from penguin.testing import drive, load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
PSEUDOFILES = str(REPO_ROOT / "pyplugins" / "hyperfile" / "pseudofiles.py")


def _mro_names(inst):
    return [c.__name__ for c in type(inst).__mro__]


@pytest.fixture(scope="module")
def pf():
    lp = load_pyplugin(PSEUDOFILES, call_init=False, class_name="Pseudofiles")
    p = lp.plugin
    p._tracking = False
    return p


# --------------------------------------------------------------------------- #
# per-domain resolvers
# --------------------------------------------------------------------------- #
def test_resolve_mixin_maps_model_names(pf):
    assert pf._resolve_mixin("read", {"model": "zero"}).__name__ == "ReadZero"
    assert pf._resolve_mixin("write", {"model": "discard"}).__name__ == "WriteDefault"
    # unknown model falls back to the domain default, not a crash
    assert pf._resolve_mixin("read", {"model": "bogus"}).__name__ == "ReadDefault"


def test_normalize_ioctl_conf_forms(pf):
    # whole-operation form is wrapped under the "*" wildcard
    assert pf._normalize_ioctl_conf({"model": "return_const", "val": 1}) == \
        {"*": {"model": "return_const", "val": 1}}
    # command-map form is passed through; empty stays empty
    cmd_map = {"5": {"model": "zero"}}
    assert pf._normalize_ioctl_conf(cmd_map) == cmd_map
    assert pf._normalize_ioctl_conf({}) == {}


def test_create_ioctl_handler_variants(pf):
    rc = pf._create_ioctl_handler({"model": "return_const", "val": 9})
    assert type(rc).__name__ == "IoctlReturnConst" and rc.val == 9
    unh = pf._create_ioctl_handler({"model": "unhandled"})
    assert unh.val == -25  # -ENOTTY
    wd = pf._create_ioctl_handler({"model": "write_data", "data": b"AB", "val": 3})
    assert type(wd).__name__ == "IoctlWriteData" and wd.data == b"AB" and wd.val == 3


def test_translate_kwargs_renames_schema_keys(pf):
    kw = pf._translate_kwargs("read", {"filename": "f", "val": "v",
                                       "provenance": "default", "size": 16})
    assert kw["read_provenance"] == "default"
    assert kw["buffer"] == "v"        # read 'val' -> buffer
    assert kw["filename"] == "f"
    assert kw["size"] == 16           # non-conflicting keys pass through
    assert "val" not in kw and "model" not in kw


def test_resolve_known_size_by_model(pf):
    assert pf._resolve_known_size("/dev/x", {}, {"model": "zero"}) == 1
    assert pf._resolve_known_size("/dev/x", {}, {"model": "empty"}) == 0
    assert pf._resolve_known_size("/dev/x", {}, {"model": "const_buf", "val": "abc"}) == 3
    # explicit size wins
    assert pf._resolve_known_size("/dev/x", {"size": 42}, {"model": "zero"}) == 42


# --------------------------------------------------------------------------- #
# composition — _create_dynamic_class
# --------------------------------------------------------------------------- #
def _dev(pf, details):
    from importlib import import_module
    DevFile = import_module("hyperfile.models.base").DevFile
    return pf._create_dynamic_class("/dev/thing", details, DevFile)


def test_dev_node_composes_expected_mixins(pf):
    inst = _dev(pf, {"read": {"model": "zero"}, "write": {"model": "discard"}})
    names = _mro_names(inst)
    for expected in ("ReadZero", "WriteDefault", "IoctlDispatcher",
                     "PollAlwaysReady", "DevFile"):
        assert expected in names, f"{expected} missing from MRO {names}"
    assert inst.PATH == "/dev/thing" and inst.FS == "devfs"


def test_dev_known_size_gets_seek_compat(pf):
    # a known-size /dev node (zero -> SIZE 1) gains the legacy seek shim
    inst = _dev(pf, {"read": {"model": "zero"}})
    assert "_LegacyDevSeekCompat" in _mro_names(inst)
    assert inst.SIZE == 1


def test_const_buf_sets_buffer_and_size(pf):
    inst = _dev(pf, {"read": {"model": "const_buf", "val": "hi"}})
    assert "ReadConstBuf" in _mro_names(inst)
    # buffer is held as-configured (encoded to bytes at read time); size is known
    assert inst._data == "hi" and inst.SIZE == 2


def test_ioctl_command_map_is_wired_into_dispatcher(pf):
    inst = _dev(pf, {"ioctl": {"5": {"model": "return_const", "val": 7},
                               "*": {"model": "zero"}}})
    handlers = inst.ioctl_handlers
    assert handlers[5].val == 7                    # numeric key coerced from "5"
    assert type(handlers["*"]).__name__ == "IoctlReturnConst"


def test_explicit_seek_model_is_composed(pf):
    inst = _dev(pf, {"seek": {"model": "unsupported"}})
    assert "SeekUnsupported" in _mro_names(inst)


def test_poll_blocking_maps_to_never_ready(pf):
    # poll:blocking resolves to the not-ready mixin (parks the waiter on the
    # per-device wait queue instead of spinning; see poll issue #77).
    assert pf._resolve_mixin("poll", {"model": "blocking"}).__name__ == "PollNeverReady"


def test_dev_node_with_blocking_poll_composes_never_ready(pf):
    # An explicit poll:blocking overrides the /dev always-ready fallback.
    inst = _dev(pf, {"read": {"model": "zero"}, "poll": {"model": "blocking"}})
    names = _mro_names(inst)
    assert "PollNeverReady" in names
    assert "PollAlwaysReady" not in names


def test_poll_periodic_maps_to_periodic(pf):
    # poll:periodic resolves to the heartbeat mixin (driver timer wakes the wait
    # queue every interval_ms; see PollPeriodic).
    assert pf._resolve_mixin("poll", {"model": "periodic"}).__name__ == "PollPeriodic"


def test_dev_node_with_periodic_poll_carries_interval(pf):
    # An explicit poll:periodic composes PollPeriodic (not the /dev always-ready
    # fallback) and carries interval_ms down as POLL_INTERVAL_MS so devfs
    # registration can arm the driver timer.
    inst = _dev(pf, {"read": {"model": "zero"},
                     "poll": {"model": "periodic", "interval_ms": 250}})
    names = _mro_names(inst)
    assert "PollPeriodic" in names
    assert "PollAlwaysReady" not in names
    assert inst.POLL_INTERVAL_MS == 250


def test_dev_node_periodic_poll_defaults_interval(pf):
    # interval_ms is optional; PollPeriodic defaults it (matches the schema).
    inst = _dev(pf, {"read": {"model": "zero"}, "poll": {"model": "periodic"}})
    assert inst.POLL_INTERVAL_MS == 1000


def test_periodic_poll_model_rejects_zero_interval(pf):
    PollPeriodic = pf._resolve_mixin("poll", {"model": "periodic"})
    for bad in (0, 2**31):
        with pytest.raises(ValueError, match="interval_ms"):
            PollPeriodic(interval_ms=bad)


def test_proc_node_has_no_dev_only_fallbacks(pf):
    from importlib import import_module
    ProcFile = import_module("hyperfile.models.base").ProcFile
    inst = pf._create_dynamic_class("/proc/thing", {"read": {"model": "empty"}}, ProcFile)
    names = _mro_names(inst)
    assert "PollAlwaysReady" not in names          # /dev-only
    assert "_LegacyDevSeekCompat" not in names
    assert inst.FS == "procfs"


# --------------------------------------------------------------------------- #
# passing to the kernel — _populate_hf_config routing
# --------------------------------------------------------------------------- #
class _Registrar:
    def __init__(self):
        self.calls = []

    def _record(self, instance, path=None):
        self.calls.append((path, instance))


class _Devfs(_Registrar):
    register_devfs = _Registrar._record


class _Procfs(_Registrar):
    register_proc = _Registrar._record


class _Sysctl(_Registrar):
    register_sysctl = _Registrar._record


class _Sysfs(_Registrar):
    register_sysfs = _Registrar._record


class _Mtd:
    def __init__(self):
        self.ensure_init_calls = 0

    def ensure_init(self):
        self.ensure_init_calls += 1


def test_populate_routes_each_prefix_to_its_registrar():
    devfs, procfs, sysctl, sysfs, mtd = _Devfs(), _Procfs(), _Sysctl(), _Sysfs(), _Mtd()
    lp = load_pyplugin(
        PSEUDOFILES, call_init=False, class_name="Pseudofiles",
        doubles={"devfs": devfs, "procfs": procfs, "sysctl": sysctl,
                 "sysfs": sysfs, "mtd": mtd},
    )
    p = lp.plugin
    p._tracking = False
    p.config = {"pseudofiles": {
        "/dev/foo": {"read": {"model": "zero"}},
        "/proc/bar": {"read": {"model": "empty"}},
        "/proc/sys/net/x": {"read": {"model": "const_buf", "val": "1"}},
        "/sys/class/y": {"read": {"model": "zero"}},
        "/dev/mtd0": {},   # deferred to native MTD subsystem
        "/proc/mtd": {},   # ditto
    }}

    p._populate_hf_config()

    assert [pth for pth, _ in devfs.calls] == ["/dev/foo"]
    assert [pth for pth, _ in procfs.calls] == ["/proc/bar"]
    assert [pth for pth, _ in sysctl.calls] == ["/proc/sys/net/x"]
    assert [pth for pth, _ in sysfs.calls] == ["/sys/class/y"]
    # the composed object handed to the registrar is the right file type
    assert devfs.calls[0][1].FS == "devfs"
    assert "DevFile" in _mro_names(devfs.calls[0][1])
    # MTD nodes are not registered as pseudofiles; they defer to mtd.ensure_init
    assert mtd.ensure_init_calls >= 1
    all_paths = [pth for reg in (devfs, procfs, sysctl, sysfs) for pth, _ in reg.calls]
    assert "/dev/mtd0" not in all_paths and "/proc/mtd" not in all_paths


# --------------------------------------------------------------------------- #
# penguin#931: /dev/X and /dev/X/Y can't both be modeled
# --------------------------------------------------------------------------- #
AUTO = {  # the shape the static-analysis patch emits for a scraped path
    "read": {"model": "zero", "provenance": "default"},
    "write": {"model": "discard", "provenance": "default"},
    "ioctl": {"*": {"model": "return_const", "val": 0, "provenance": "default"}},
}
HAND = {"read": {"model": "const_buf", "val": "x"}}


class _DevfsWithFailures(_Devfs):
    def __init__(self):
        super().__init__()
        self.failures = {}

    def record_failure(self, path, reason, **details):
        self.failures[path] = dict(reason=reason, **details)


def _populate(pseudofiles):
    devfs = _DevfsWithFailures()
    lp = load_pyplugin(
        PSEUDOFILES, call_init=False, class_name="Pseudofiles",
        doubles={"devfs": devfs, "procfs": _Procfs(), "sysctl": _Sysctl(),
                 "sysfs": _Sysfs(), "mtd": _Mtd()},
    )
    p = lp.plugin
    p._tracking = False
    p.config = {"pseudofiles": pseudofiles}
    p._populate_hf_config()
    return [pth for pth, _ in devfs.calls], devfs.failures


def test_is_auto_default():
    from_pf = load_pyplugin(PSEUDOFILES, call_init=False, class_name="Pseudofiles").plugin
    assert from_pf._is_auto_default(AUTO)
    assert not from_pf._is_auto_default(HAND)
    assert not from_pf._is_auto_default({})
    # a backing plugin is always a deliberate choice
    assert not from_pf._is_auto_default({**AUTO, "plugin": "file:X"})
    # one hand-set model is enough to make the entry explicit
    assert not from_pf._is_auto_default({**AUTO, "read": {"model": "one"}})
    # the built-in device list is generated too
    from penguin.defaults import expert_knowledge_pseudofiles
    assert all(map(from_pf._is_auto_default, expert_knowledge_pseudofiles.values()))


def test_hand_parent_beats_auto_child():
    # The reported case: a hand-modeled device and a scraped path under it.
    made, failures = _populate({"/dev/foo/bar": AUTO, "/dev/foo": HAND})
    assert made == ["/dev/foo"]
    assert failures["/dev/foo/bar"]["conflicts_with"] == "/dev/foo"
    assert "/dev/foo/bar" in failures["/dev/foo/bar"]["reason"]
    assert "/dev/foo" in failures["/dev/foo/bar"]["reason"]


def test_hand_child_beats_auto_parent():
    made, failures = _populate({"/dev/foo": AUTO, "/dev/foo/bar": HAND,
                                "/dev/foo/baz": AUTO})
    assert sorted(made) == ["/dev/foo/bar", "/dev/foo/baz"]
    assert failures["/dev/foo"]["conflicts_with"] == "/dev/foo/bar"


def test_both_hand_written_parent_wins():
    made, failures = _populate({"/dev/foo/bar": HAND, "/dev/foo": HAND})
    assert made == ["/dev/foo"]
    assert list(failures) == ["/dev/foo/bar"]


def test_nested_chain_resolves_from_the_top():
    made, failures = _populate({"/dev/a": AUTO, "/dev/a/b": HAND, "/dev/a/b/c": AUTO})
    assert made == ["/dev/a/b"]
    assert set(failures) == {"/dev/a", "/dev/a/b/c"}


def test_built_in_device_gives_way_to_paths_found_under_it():
    # The built-in list has the device for every firmware; the paths under it
    # come from this one, and show that it is a directory.
    from penguin.defaults import expert_knowledge_pseudofiles
    made, failures = _populate({"/dev/gpio": expert_knowledge_pseudofiles["/dev/gpio"],
                                "/dev/gpio/in": AUTO, "/dev/gpio/out": AUTO})
    assert made == ["/dev/gpio/in", "/dev/gpio/out"]
    assert list(failures) == ["/dev/gpio"]
    for path in ("/dev/gpio/in", "/dev/gpio/out"):      # both must go to get the device back
        assert path in failures["/dev/gpio"]["reason"]


def test_generated_chain_names_only_paths_that_are_modeled():
    made, failures = _populate({"/dev/a": AUTO, "/dev/a/b": AUTO, "/dev/a/b/c": AUTO})
    assert made == ["/dev/a/b/c"]
    assert failures["/dev/a"]["conflicts_with"] == "/dev/a/b/c"
    assert "Modeling /dev/a/b/c, NOT /dev/a " in failures["/dev/a"]["reason"]


@pytest.mark.parametrize("tree", ["/proc", "/proc/sys", "/sys/kernel"])
@pytest.mark.parametrize("parent,dropped", [(AUTO, "/foo"), (HAND, "/foo/bar")])
@pytest.mark.parametrize("order", [1, -1])
def test_conflicts_outside_dev(tree, parent, dropped, order):
    procfs, sysctl, sysfs = _Procfs(), _Sysctl(), _Sysfs()
    p = load_pyplugin(PSEUDOFILES, call_init=False, class_name="Pseudofiles",
                      doubles={"procfs": procfs, "sysctl": sysctl, "sysfs": sysfs}).plugin
    p._tracking = False
    entries = [(tree + "/foo", parent), (tree + "/foo/bar", HAND)]
    p.config = {"pseudofiles": dict(entries[::order])}
    errors = []
    p.logger.error = errors.append
    p._populate_hf_config()
    made = [path for path, _ in procfs.calls + sysctl.calls + sysfs.calls]
    assert made == [path for path, _ in entries if path != tree + dropped]
    assert len(errors) == 1
    assert tree + "/foo " in errors[0] and tree + "/foo/bar " in errors[0]


def test_disabled_entry_is_skipped_and_ends_the_conflict():
    made, failures = _populate({"/dev/foo": {**HAND, "disabled": True},
                                "/dev/foo/bar": AUTO})
    assert made == ["/dev/foo/bar"]
    assert failures == {}


def test_no_conflict_for_siblings_shared_prefixes_or_other_trees():
    tree = {"/dev/foo": HAND, "/dev/foobar": AUTO, "/dev/d/a": AUTO,
            "/dev/d/b": HAND, "/proc/foo": HAND, "/proc/foo2": AUTO}
    made, failures = _populate(tree)
    assert sorted(made) == ["/dev/d/a", "/dev/d/b", "/dev/foo", "/dev/foobar"]
    assert failures == {}


@pytest.mark.parametrize("details,warns", [
    ({"read": {"model": "const_buf", "val": "mtd0: ..."}}, True),
    ({"read": {"model": "zero", "provenance": "default"},
      "write": {"model": "discard", "provenance": "default"}}, False),
    ({}, False),
])
def test_modeled_proc_mtd_is_reported_as_unused(details, warns):
    """The guest kernel owns /proc/mtd; a model someone wrote for it used to be
    dropped with only a debug message (penguin#345)."""
    lp = load_pyplugin(PSEUDOFILES, call_init=False, class_name="Pseudofiles",
                       doubles={"mtd": _Mtd()})
    p = lp.plugin
    p._tracking = False
    p.config = {"pseudofiles": {"/proc/mtd": details}}
    warnings = []
    p.logger.warning = warnings.append
    p._populate_hf_config()
    assert bool(warnings) is warns
    if warns:
        assert "plugins.mtd.devices" in warnings[0]


# --------------------------------------------------------------------------- #
# /sys nodes: from_file limits (test_sysfs_bridge.py covers the other models)
# --------------------------------------------------------------------------- #
class _SysMem:
    """Records what is written to the show() buffer."""
    BUF = 0x1000

    def __init__(self):
        self.writes = []

    def write(self, addr, data):
        yield from ()
        if addr == self.BUF:
            self.writes.append(data)

    def read(self, addr, size=None, fmt=None):
        yield from ()
        return b"1\n"


class _SysKffi:
    """kffi double: every model call starts at offset 0."""
    ffi = SimpleNamespace(cast=lambda ctype, addr: SimpleNamespace(address=addr))

    def kmalloc(self, size):
        yield from ()
        return 0x9000

    def deref(self, ptr):
        yield from ()
        return 0


def _show(node):
    regs = SimpleNamespace(retval=None)
    ret = drive(node.show(regs, None, None, _SysMem.BUF))
    return regs.retval if ret is None else ret


@pytest.fixture
def sys_node(tmp_path, monkeypatch):
    mem = _SysMem()
    lp = load_pyplugin(PSEUDOFILES, call_init=False, class_name="Pseudofiles",
                       doubles={"mem": mem, "kffi": _SysKffi(), "get_arg": {"proj_dir": str(tmp_path)}.get})
    # The model modules may be cached from an earlier load, bound to its doubles.
    for name in ("read", "write", "base"):
        monkeypatch.setattr(sys.modules[f"hyperfile.models.{name}"], "plugins", lp.manager)
    p = lp.plugin
    p._tracking = False
    base = type(p)._populate_hf_config.__globals__["SysFile"]

    def make(details):
        return p._create_dynamic_class("/sys/class/thing/attr", details, base), mem
    return make


def test_sysfs_from_file_serves_the_project_relative_file(sys_node, tmp_path):
    (tmp_path / "attr.txt").write_text("42\n")
    node, mem = sys_node({"read": {"model": "from_file", "filename": "attr.txt"}})
    assert _show(node) == 3
    assert mem.writes == [b"42\n"]


def test_sysfs_discard_is_logged_at_info_once(sys_node):
    # A node class with no write model of its own
    sys_node({})
    node = sys.modules["hyperfile.models.base"].SysfsBridge(path="/sys/a/b")
    lines = []
    node._logger = SimpleNamespace(info=lambda m: lines.append(("info", m)),
                                   debug=lambda m: lines.append(("debug", m)))
    for _ in range(3):
        assert drive(node.store(None, None, None, 0x1000, 2)) == 2
    assert [level for level, _ in lines] == ["info", "debug", "debug"]


@pytest.mark.parametrize("size,served,warned", [(4095, 4095, 0), (4096, 4095, 1), (10000, 4095, 1)])
def test_sysfs_from_file_stays_below_a_page(sys_node, tmp_path, size, served, warned):
    """A show() that returns PAGE_SIZE makes the kernel log "returned bad
    count" on every read."""
    (tmp_path / "attr.bin").write_bytes(b"x" * size)
    node, mem = sys_node({"read": {"model": "from_file", "filename": "attr.bin"}})
    warnings = []
    node._logger = SimpleNamespace(warning=warnings.append)
    for _ in range(2):
        assert _show(node) == served
    assert [len(w) for w in mem.writes] == [served, served]
    assert len(warnings) == warned


def test_sysfs_from_file_missing_reads_empty_and_warns_once(sys_node):
    """Same as from_file on /dev and /proc; it used to fail with EPERM and log
    an error on every read."""
    node, _ = sys_node({"read": {"model": "from_file", "filename": "absent"}})
    warnings = []
    node._logger = SimpleNamespace(warning=warnings.append)
    for _ in range(2):
        assert _show(node) == 0
    assert len(warnings) == 1 and "absent" in warnings[0]
