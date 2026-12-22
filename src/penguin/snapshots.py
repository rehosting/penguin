"""VM snapshot files in a project's ``qcows/`` (:mod:`penguin.snapshots`)."""

from os.path import join

#: In the results directory when a run that was to save a snapshot and stop
#: (stop_after_save) has none: what went wrong. ``penguin run`` then fails.
FAILED_FILE = ".snapshot_failed"


class SnapshotError(ValueError):
    """A snapshot can't be saved or found. The message is for the user."""


def check_tag(tag: str) -> None:
    """Raise SnapshotError if ``tag`` can't name a snapshot (it becomes part of
    a file name, a QEMU argument, and a 256-byte field in the qcow2)."""
    if (not tag or tag[0] in "-." or "/" in tag or len(tag.encode()) > 200
            or not tag.isprintable()):
        raise SnapshotError(f"{tag!r} can't be used as a snapshot tag")


def snapshot_path(qcow_dir: str, name: str, suffix: str = ".qcow2") -> str:
    return join(qcow_dir, f"snapshot_{name}{suffix}")


def host_state_path(qcow_dir: str, tag: str) -> str:
    return snapshot_path(qcow_dir, tag, ".host.json")
