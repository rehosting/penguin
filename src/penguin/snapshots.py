"""
VM snapshot files (:mod:`penguin.snapshots`)
============================================

Where a project's VM snapshots live in ``qcows/``, and how a run adds one
without putting the existing ones at risk.

A snapshot *file* is a qcow2 overlay over the cached base image. It can hold
several snapshots (QEMU's ``savevm`` tags)::

    snapshot_NAME.qcow2        the guest's disk, and every tag saved into it
    snapshot_NAME.meta.json    fingerprint of what the guest booted from
    snapshot_NAME.config.yaml  the config the snapshot was made with
    snapshot_TAG.host.json     host-side plugin state, one per tag

``NAME`` is usually a tag, but a second tag saved in the same run lives in the
first one's file. So look a tag up with :func:`find`, never by file name.

:class:`SnapshotDisk` is the file one run's guest writes to.
"""

import errno
import fcntl
import glob
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from os.path import basename, isfile, join

from penguin import getColoredLogger
from penguin.common import CoreLoader, yaml

logger = getColoredLogger("penguin.snapshots")

_OVERLAY = ".qcow2"
#: Files that belong to an overlay (the host state belongs to a tag instead).
_SIDECARS = (".meta.json", ".config.yaml")
_COPY = ".copy"
#: Prefix of an overlay that holds no finished snapshot yet.
_UNSAVED = "unsaved_"
#: Kept free while saving, so that a guest whose save filled the disk can
#: still write to its own disk afterwards. Without it QEMU stops the guest.
RESERVE = 32 << 20

#: In the results directory when a run that was to save a snapshot and stop
#: (stop_after_save) has none, or when QEMU could not load the one to restore:
#: what went wrong. ``penguin run`` then fails.
FAILED_FILE = ".snapshot_failed"


class SnapshotError(ValueError):
    """A snapshot can't be saved or found. The message is for the user."""


def check_tag(tag: str) -> None:
    """Raise SnapshotError if ``tag`` can't name a snapshot (it becomes part of
    a file name, a QEMU argument, and a 256-byte field in the qcow2)."""
    if (not tag or tag[0] in "-." or "/" in tag or len(tag.encode()) > 200
            or not tag.isprintable()):
        raise SnapshotError(f"{tag!r} can't be used as a snapshot tag")


def snapshot_path(qcow_dir: str, name: str, suffix: str = _OVERLAY) -> str:
    return join(qcow_dir, f"snapshot_{name}{suffix}")


def host_state_path(qcow_dir: str, tag: str) -> str:
    return snapshot_path(qcow_dir, tag, ".host.json")


def image_info(overlay: str) -> dict:
    """``qemu-img info``. -U: QEMU may have the file open."""
    return json.loads(subprocess.check_output(
        ["qemu-img", "info", "-U", "--output=json", overlay]))


def tags_in(overlay: str) -> list[str]:
    """Tags of the snapshots stored in a qcow2 file."""
    return [s["name"] for s in image_info(overlay).get("snapshots", [])]


def snapshot_files(qcow_dir: str) -> dict[str, list[str]]:
    """Snapshot file name (without prefix and suffix) -> tags in it, newest
    file first."""
    paths = glob.glob(join(glob.escape(qcow_dir), "snapshot_*" + _OVERLAY))
    found = {}
    for path in sorted(paths, key=os.path.getmtime, reverse=True):
        try:
            tags = tags_in(path)
        except subprocess.CalledProcessError:
            logger.warning("%s can't be read as a qcow2 file; ignoring it", path)
            continue
        found[basename(path)[len("snapshot_"):-len(_OVERLAY)]] = tags
    return found


def image_id(path: str) -> str:
    """Identifies a disk image made by gen_image. Its start is enough, and
    quick: it holds the filesystem's UUID, which is new for every image."""
    with open(path, "rb") as f:
        head = hashlib.sha256(f.read(4 << 20))
    head.update(str(os.path.getsize(path)).encode())
    return head.hexdigest()


def read_meta(qcow_dir: str, name: str) -> dict:
    """The .meta.json of a snapshot file; empty if it has none."""
    path = snapshot_path(qcow_dir, name, ".meta.json")
    if not isfile(path):
        return {}
    try:
        with open(path) as f:
            return dict(json.load(f))
    except (ValueError, TypeError) as e:
        raise SnapshotError(f"{path} is damaged ({e}), so the snapshot can't be checked") from e


def load_config(path: str) -> dict:
    """The .config.yaml of a snapshot file."""
    try:
        with open(path) as f:
            conf = yaml.load(f, Loader=CoreLoader)
        if not isinstance(conf, dict) or not isinstance(conf.get("core"), dict):
            raise ValueError("there is no config in it")
    except (yaml.YAMLError, ValueError) as e:
        raise SnapshotError(f"{path} is damaged: {e}. If the project's config is still the one the "
                            "snapshot was made with, --ignore-saved-config restores with it") from e
    return conf


def check_base(qcow_dir: str, name: str) -> None:
    """Raise SnapshotError if the image under a snapshot's disk is gone or not
    the one it was made over. An image made again from the same files is not:
    its filesystem has another UUID and layout, which the snapshot's disk and
    the guest's memory don't fit."""
    overlay = snapshot_path(qcow_dir, name)
    base = image_info(overlay).get("backing-filename") or ""
    path = join(qcow_dir, base)    # it can be absolute
    if not isfile(path):
        raise SnapshotError(f"{overlay} needs the disk image {path}, which is gone. "
                            "Put it back, or save the snapshot again")
    saved = read_meta(qcow_dir, name).get("base")
    if saved is not None and saved != image_id(path):
        raise SnapshotError(f"The disk image {path} is not the one that {overlay} was saved with: it "
                            "was made again or changed since. Save the snapshot again")


def find(qcow_dir: str, tag: str) -> str:
    """Name of the snapshot file that holds ``tag``. Raises SnapshotError,
    listing the tags that do exist, if there is none."""
    files = snapshot_files(qcow_dir)
    if tag in files.get(tag, ()):
        return tag
    for name, tags in files.items():
        if tag in tags:
            return name
    if isfile(own := snapshot_path(qcow_dir, tag)):
        raise SnapshotError(f"{own} is damaged: there is no snapshot '{tag}' in it. "
                            "Save the snapshot again")
    have = sorted({t for tags in files.values() for t in tags if t})
    # A file can hold more tags than the one in its name, so it may have been in one of these.
    damaged = [path for path in sorted(glob.glob(snapshot_path(glob.escape(qcow_dir), "*")))
               if not any(files.get(basename(path)[len("snapshot_"):-len(_OVERLAY)], ()))]
    message = f"There is no snapshot '{tag}' in {qcow_dir}. "
    if have:
        message += f"Available: {', '.join(have)}. "
    if damaged:
        message += f"Damaged, with no snapshots left in it: {', '.join(damaged)}"
    elif not have:
        message += "It has no snapshots at all; set core.snapshot.save_at and run to make one"
    raise SnapshotError(message.rstrip(". "))


class SnapshotDisk:
    """The overlay this run's guest writes to.

    A run that makes a snapshot starts on an *unsaved* file. :meth:`commit`
    moves it into place once a save has succeeded; until then the project's
    existing snapshots are untouched. A run that restores works on the
    snapshot's own file.

    Between :meth:`prepare` and :meth:`commit` the VM must be stopped. QEMU
    has the overlay open throughout: moving a file does not disturb that.
    """

    def __init__(self, qcow_dir: str, path: str, saved: bool = True, lock=None) -> None:
        self.qcow_dir = qcow_dir
        self.path = path
        #: The file is in place as a snapshot (not an unsaved one).
        self.saved = saved
        # Where commit() puts an unsaved file; None: named after the tag.
        self._dest = None
        self._lock = lock
        self._reserve = None

    # --- opening ------------------------------------------------------------

    @classmethod
    def create(cls, qcow_dir: str, base: str, meta: dict, config: str) -> "SnapshotDisk":
        """Start a fresh overlay over ``base``, for a run that will save."""
        cls._remove_abandoned(qcow_dir)
        disk = cls(qcow_dir, *cls._new_unsaved(qcow_dir, json.dumps(meta)))
        subprocess.check_output(["qemu-img", "create", "-f", "qcow2",
                                 "-b", base, "-F", "qcow2", disk.path])
        with open(disk._sidecar(".config.yaml"), "w") as f:
            f.write(config)
        return disk

    @classmethod
    def open(cls, qcow_dir: str, name: str) -> "SnapshotDisk":
        """Use the existing snapshot file ``name``, to restore from it."""
        return cls(qcow_dir, snapshot_path(qcow_dir, name))

    @staticmethod
    def _new_unsaved(qcow_dir, meta: str):
        """Pick an unsaved name and create its .meta.json. The lock on that
        file says the run is alive, see _remove_abandoned. (Not on the overlay:
        QEMU has its own locks there, which clash with this one on NFS.)"""
        fd, path = tempfile.mkstemp(".meta.json", _UNSAVED, qcow_dir)
        lock = os.fdopen(fd, "w")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
        except OSError:
            pass   # this filesystem has no locks: then nobody removes anything
        os.chmod(path, 0o644)
        lock.write(meta)
        lock.flush()
        return path[:-len(".meta.json")] + _OVERLAY, False, lock

    @staticmethod
    def _remove_abandoned(qcow_dir: str) -> None:
        """Remove unsaved files of runs that were killed, in this or another
        container."""
        for path in glob.glob(join(glob.escape(qcow_dir), _UNSAVED + "*.meta.json")):
            try:
                with open(path) as f:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    _remove_overlay(path[:-len(".meta.json")] + _OVERLAY)
            except OSError:
                continue   # in use, or gone

    def _sidecar(self, suffix: str) -> str:
        return self.path[:-len(_OVERLAY)] + suffix

    # --- saving -------------------------------------------------------------

    def tags(self) -> list[str]:
        return tags_in(self.path)

    def prepare(self, tag: str) -> None:
        """Get ready to save ``tag``. Raises if the disk is too full."""
        if self.saved and tag in self.tags():
            # QEMU deletes the old snapshot before it writes the new one, so
            # a failed save would lose it. Leave a copy in place and carry on
            # in the original, which is unsaved again.
            self._detach()
        self._reserve = tempfile.TemporaryFile(dir=self.qcow_dir)
        try:
            os.posix_fallocate(self._reserve.fileno(), 0, RESERVE)
        except OSError as e:
            if e.errno not in (errno.ENOSPC, errno.EDQUOT, errno.EFBIG):
                return   # can't be reserved on this filesystem
            self.release()
            raise SnapshotError(f"no space for a snapshot in {self.qcow_dir}: {e.strerror}") from e

    def release(self) -> None:
        """Give back what prepare() reserved. After every save, good or bad."""
        if self._reserve is not None:
            self._reserve.close()
            self._reserve = None

    def _detach(self) -> None:
        meta, config = (self._sidecar(suffix) for suffix in _SIDECARS)
        path, _, lock = self._new_unsaved(self.qcow_dir, open(meta).read() if isfile(meta) else "{}")
        new = SnapshotDisk(self.qcow_dir, path, False, lock)
        copy = new._sidecar(_COPY)
        try:
            shutil.copyfile(self.path, copy)
            if isfile(config):
                shutil.copyfile(config, new._sidecar(".config.yaml"))
        except OSError as e:
            _remove_overlay(path)
            lock.close()
            raise SnapshotError(
                f"no space to keep the existing snapshot while replacing it: {e.strerror}. "
                "Use another tag, or free some space") from e
        # QEMU has the original open, so that is the one that gets a new name.
        # A link first: there is a good file under the old name at all times.
        try:
            os.link(self.path, new.path)
        except OSError:   # not supported by this filesystem
            os.replace(self.path, new.path)
        os.replace(copy, self.path)
        self._dest = self.path
        self.path, self.saved, self._lock = new.path, False, lock

    def commit(self, tag: str, host_state: str | None) -> None:
        """``tag`` was saved: put it in place, replacing an older snapshot of
        that name. Other tags that were in the same file as the old one are
        kept, in a file of their own."""
        state_path = host_state_path(self.qcow_dir, tag)
        if host_state is not None:
            with open(state_path + ".tmp", "w") as f:
                f.write(host_state)

        ours = self.tags()
        if tag not in ours:
            _remove(state_path + ".tmp")
            raise SnapshotError(f"QEMU reported no error, but '{tag}' is not in {self.path}")
        others = {snapshot_path(self.qcow_dir, name): tags
                  for name, tags in snapshot_files(self.qcow_dir).items()}
        others.pop(self.path, None)

        if not self.saved:
            dest = self._dest or snapshot_path(self.qcow_dir, tag)
            old = others.pop(dest, [])
            keep = [t for t in old if t != tag and t not in ours]
            if keep:
                aside = self._free_name([*keep, *(f"{tag}_old{i}" for i in range(1, 1000))])
                SnapshotDisk(self.qcow_dir, dest)._move(aside)
                others[aside] = old
                logger.warning("Snapshot '%s' was replaced. Its file also held %s, now in %s",
                               tag, ", ".join(keep), aside)
            self._move(dest)
            self.saved = True
            self._lock.close()

        if host_state is not None:
            os.replace(state_path + ".tmp", state_path)
        else:
            _remove(state_path)

        # Older copies of this tag elsewhere would make the name ambiguous.
        for path, tags in others.items():
            if tag not in tags:
                continue
            if tags == [tag]:
                _remove_overlay(path)
            elif subprocess.run(["qemu-img", "snapshot", "-d", tag, path]).returncode:
                logger.warning("The previous snapshot '%s' is still in %s", tag, path)

    def _free_name(self, names) -> str:
        paths = (snapshot_path(self.qcow_dir, n) for n in names)
        return next(p for p in paths if not os.path.exists(p))

    def _move(self, path: str) -> None:
        new = SnapshotDisk(self.qcow_dir, path)
        os.replace(self.path, path)
        for suffix in _SIDECARS:
            if isfile(self._sidecar(suffix)):
                os.replace(self._sidecar(suffix), new._sidecar(suffix))
            else:
                _remove(new._sidecar(suffix))
        self.path = path

    def close(self) -> None:
        """The run is over: drop the overlay if nothing was saved in it."""
        self.release()
        if not self.saved:
            _remove_overlay(self.path)
            self._lock.close()


def _remove(path: str) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def _remove_overlay(path: str) -> None:
    for suffix in (_OVERLAY, _COPY, *_SIDECARS):
        _remove(path[:-len(_OVERLAY)] + suffix)
