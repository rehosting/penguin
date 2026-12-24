"""In-place harness coverage for the Devfs registrar (pyplugins/hyperfile/devfs.py),
driven host-side with no PANDA/guest.

Devfs is behind the FFI-enum boundary (imports ``hyper.portal``/``hyper.consts``),
so we load it with ``real_isf=`` — the real driver ISF via ``dwarffi`` — so
``hyper.consts`` builds with real enum values. This is the kernel-facing half of
the pseudofile stack: ``register_devfs`` queues a composed DevFile for portal
registration, and ``_get_or_create_dev_dir`` actually emits the portal command.

We verify the **portal command logic**: the right op is chosen
(``HYPER_OP_DEVFS_CREATE_OR_LOOKUP_DIR``, carrying its real op number), the request
bytes are carried as the command payload, and the portal's returned id is threaded
back and cached.
"""
from pathlib import Path

import pytest

from penguin.testing import RealKffi, drive, load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
DEVFS = str(REPO_ROOT / "pyplugins" / "hyperfile" / "devfs.py")


class _FakeDevFile:
    """Duck-typed DevFile: register_devfs only touches these attributes."""
    def __init__(self, path, major=-1, minor=0):
        self.PATH = path
        self.MAJOR = major
        self.MINOR = minor

    @property
    def full_path(self):
        return self.PATH

    @property
    def fs_relative_path(self):
        return self.PATH[len("/dev/"):] if self.PATH.startswith("/dev/") else self.PATH


class _KFFI(RealKffi):
    """Real dwarffi-backed kffi (so hyper.consts builds with real enums) whose
    ``new`` returns a fixed request blob so bytes()/len() work."""
    REQ = b"\x00\x01\x02\x03"

    def new(self, type_name, init_data):
        return self.REQ


def _load(tmp_path, isf):
    return load_pyplugin(DEVFS, outdir=tmp_path, real_isf=isf,
                         doubles={"kffi": _KFFI(isf)})


# --- register_devfs: the queue/dedup handoff -------------------------------- #
def test_register_devfs_queues_file_and_interrupt(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    lp.plugin.register_devfs(_FakeDevFile("/dev/foo", major=10, minor=5))
    assert lp.plugin._pending_devfs == [("foo", lp.plugin._devfs["foo"], 10, 5)]
    assert any("portal.queue_interrupt" in c[0] for c in lp.calls)


def test_register_devfs_defaults_major_minor_from_file(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    lp.plugin.register_devfs(_FakeDevFile("/dev/bar"))
    fname, _f, major, minor = lp.plugin._pending_devfs[0]
    assert (fname, major, minor) == ("bar", -1, 0)


def test_register_devfs_rejects_duplicate(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    lp.plugin.register_devfs(_FakeDevFile("/dev/dup"))
    with pytest.raises(ValueError):
        lp.plugin.register_devfs(_FakeDevFile("/dev/dup"))


def test_register_devfs_requires_a_path(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    with pytest.raises(ValueError):
        lp.plugin.register_devfs(_FakeDevFile(None))


# --- _get_or_create_dev_dir: the actual portal command --------------------- #
def test_dir_creation_emits_correct_portal_command(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    import hyper.consts as consts

    # portal replies with dir id 42
    ret, yielded = drive(lp.plugin._get_or_create_dev_dir("net"),
                         responses=[42], collect=True)

    assert len(yielded) == 1
    cmd = yielded[0]
    assert cmd.op == consts.HYPER_OP.HYPER_OP_DEVFS_CREATE_OR_LOOKUP_DIR
    assert cmd.data == _KFFI.REQ and cmd.size == len(_KFFI.REQ)
    # the portal's returned id is threaded back out and cached
    assert ret == 42
    assert lp.plugin._dev_dirs["net"] == 42


def test_dir_creation_is_cached_no_second_command(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    lp.plugin._dev_dirs["net"] = 7  # pre-seed cache
    ret, yielded = drive(lp.plugin._get_or_create_dev_dir("net"),
                         responses=[99], collect=True)
    assert ret == 7 and yielded == []  # served from cache, no portal command


def test_root_dir_is_zero_without_portal(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    ret, yielded = drive(lp.plugin._get_or_create_dev_dir(""), collect=True)
    assert ret == 0 and yielded == []


def test_dir_creation_failure_raises(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    with pytest.raises(RuntimeError):
        # portal replies -1 -> failure
        drive(lp.plugin._get_or_create_dev_dir("bad"), responses=[-1])


# --- penguin#931: a /dev path can't be both a device node and a directory ---- #
def _failures_file(tmp_path):
    import yaml
    with open(tmp_path / "devfs_failures.yaml") as f:
        return yaml.safe_load(f)


def test_failures_file_written_empty_at_init(tmp_path, portal_isf):
    _load(tmp_path, portal_isf)
    assert _failures_file(tmp_path) == {}


def test_child_under_registered_node_is_refused(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    lp.plugin.register_devfs(_FakeDevFile("/dev/foo"))
    lp.plugin.register_devfs(_FakeDevFile("/dev/foo/bar"))
    assert [p[0] for p in lp.plugin._pending_devfs] == ["foo"]
    fails = _failures_file(tmp_path)
    assert list(fails) == ["/dev/foo/bar"]
    assert fails["/dev/foo/bar"]["conflicts_with"] == "/dev/foo"


def test_node_over_registered_directory_is_refused(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    lp.plugin.register_devfs(_FakeDevFile("/dev/foo/bar/baz"))
    lp.plugin.register_devfs(_FakeDevFile("/dev/foo"))
    lp.plugin.register_devfs(_FakeDevFile("/dev/foo/bar"))
    assert [p[0] for p in lp.plugin._pending_devfs] == ["foo/bar/baz"]
    fails = _failures_file(tmp_path)
    assert fails["/dev/foo"]["conflicts_with"] == "/dev/foo/bar/baz"
    assert fails["/dev/foo/bar"]["conflicts_with"] == "/dev/foo/bar/baz"


def test_siblings_and_shared_prefixes_do_not_conflict(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    for p in ("/dev/foo", "/dev/foobar", "/dev/dir/a", "/dev/dir/b", "/dev/dir2"):
        lp.plugin.register_devfs(_FakeDevFile(p))
    assert len(lp.plugin._pending_devfs) == 5
    assert _failures_file(tmp_path) == {}


# --- penguin#847: a device the driver refuses is reported, not just logged --- #
@pytest.mark.parametrize("reply", [None, 0, -16])
def test_refused_device_is_recorded(tmp_path, portal_isf, reply):
    lp = _load(tmp_path, portal_isf)
    f = _FakeDevFile("/dev/many7")
    drive(lp.plugin._register_devfs([("many7", f, -1, 0)]), responses=[reply])
    fails = _failures_file(tmp_path)
    assert list(fails) == ["/dev/many7"]
    assert fails["/dev/many7"]["major"] == -1


def test_created_device_is_not_recorded(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    f = _FakeDevFile("/dev/ok")
    drive(lp.plugin._register_devfs([("ok", f, -1, 0)]), responses=[5])
    assert _failures_file(tmp_path) == {}


@pytest.mark.parametrize("attrs, expected", [
    ({}, dict(size=0, mode=0o666, support_mmap=0, is_block=0, logical_block_size=512,
              poll_interval_ms=0)),
    (dict(SIZE=0x20000, MODE=0o600, SUPPORT_MMAP=True, IS_BLOCK=True, LOGICAL_BLOCK_SIZE=4096,
          POLL_INTERVAL_MS=250),
     dict(size=0x20000, mode=0o600, support_mmap=1, is_block=1, logical_block_size=4096,
          poll_interval_ms=250)),
])
def test_the_request_describes_the_device(tmp_path, portal_isf, attrs, expected):
    lp = _load(tmp_path, portal_isf)
    requests = []
    lp.manager.kffi.new = lambda name, data: requests.append((name, data)) or _KFFI.REQ
    lp.plugin._make_ops_struct = lambda f: (yield from ()) or {"read": 1}
    lp.plugin._dev_dirs["mtd"] = 9
    f = _FakeDevFile("/dev/mtd/0")
    f._is_overridden = lambda op: True  # it has an mmap() of its own
    for name, value in attrs.items():
        setattr(f, name, value)
    drive(lp.plugin._register_devfs([("mtd/0", f, 90, 2)]), responses=[5])
    (name, data), = requests
    assert name == "struct portal_devfs_create_req"
    assert data == dict(name=b"0", major=90, minor=2, ops={"read": 1}, replace=1, parent_id=9,
                        **expected)


# --- errno contract: refusals are warnings, other failures errors ---------- #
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


def _neg(err):
    return (-err) & 0xFFFFFFFFFFFFFFFF


def test_dir_errno_raises_and_zero_id_still_accepted(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    with pytest.raises(RuntimeError) as ei:
        drive(lp.plugin._get_or_create_dev_dir("net"), responses=[_neg(17)])
    assert ei.value.errno == 17
    # 0 was an accepted dir id before the errno contract; keep it
    assert drive(lp.plugin._get_or_create_dev_dir("zero"), responses=[0]) == 0


def test_refused_device_is_a_warning(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    lp.plugin.logger = _RecLogger()
    lp.plugin._make_ops_struct = lambda f: (yield from ())
    drive(lp.plugin._register_devfs([("ttyS1", _FakeDevFile("ttyS1"), -1, -1)]),
          responses=[_neg(17)])
    assert any("EEXIST" in m for m in lp.plugin.logger.at("warning"))
    assert lp.plugin.logger.at("error") == []
    # Still recorded in devfs_failures.yaml, with the decoded reason.
    rec = _failures_file(tmp_path)["/dev/ttyS1"]
    assert (rec["kind"], rec["errno"], rec["errno_name"]) == ("refused", 17, "EEXIST")


def test_refused_dir_is_recorded_with_errno(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    lp.plugin.logger = _RecLogger()
    drive(lp.plugin._register_devfs([("net/tun", _FakeDevFile("/dev/net/tun"), -1, 0)]),
          responses=[_neg(20)])
    rec = _failures_file(tmp_path)["/dev/net/tun"]
    assert (rec["kind"], rec["errno"]) == ("refused", 20)
    assert "net" in rec["reason"]
    assert any("ENOTDIR" in m for m in lp.plugin.logger.at("warning"))
    assert lp.plugin.logger.at("error") == []


def test_failure_without_op_result_is_an_error_with_no_errno_fields(tmp_path, portal_isf):
    lp = _load(tmp_path, portal_isf)
    lp.plugin.logger = _RecLogger()
    lp.plugin.record_failure("/dev/x", "because")
    assert _failures_file(tmp_path)["/dev/x"] == {"reason": "because"}
    assert lp.plugin.logger.at("error") == ["devfs: /dev/x not created: because"]
