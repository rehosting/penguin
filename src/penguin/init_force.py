"""
penguin.init_force
==================

What ``penguin init --force`` does to an existing project: move the files an
earlier init generated to ``old_init/<n>/``, and put them back if the new init
does not finish. Nothing of the user's is ever deleted.
"""

import errno
import fcntl
import filecmp
import os
import re
import shutil
import signal
import sys
import threading

from contextlib import contextmanager

import click

from penguin import getColoredLogger

logger = getColoredLogger("penguin")

ARCHIVE = os.path.join("base", "fs.tar.gz")
# Everything `penguin init` writes in a project that a user may want back.
# Anything else at the top of a project is the user's and is not touched.
_OUTPUTS = ("config.yaml", "static", "static_patches")
# Unpacked firmware left behind by a killed init or refresh.
_LEFTOVERS = ("extracted", "extracted.refresh")


@contextmanager
def project_lock(project: str):
    """
    Hold ``project`` (an existing directory) for one init or refresh; a second
    one stops with a message. The kernel drops the lock if penguin is killed.
    """
    try:
        fd = os.open(project, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as e:
        raise click.ClickException(_explain(e, project, project)) from e
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise click.ClickException(
                f"Another penguin init or refresh is running on {project}. "
                "Wait for it to finish, or stop it, then try again.") from None
        except OSError as e:  # some network filesystems cannot lock a directory
            logger.debug(f"Cannot lock {project}: {e}")
        yield
    finally:
        os.close(fd)


@contextmanager
def set_aside_generated(project: str, rootfs: str):
    """
    Move what an earlier init generated in ``project`` to ``old_init/<n>/`` for
    the duration of a new init, and leave it there if the ``with`` body
    succeeds. If the body raises (or exits, or is interrupted), delete the
    body's partial output and move the old files back.

    Yields the archive to init from: ``rootfs``, or the project's own copy if
    that has the same content. Then the copy stays in place.
    """
    base = os.path.join(project, "base")
    archive = os.path.join(project, ARCHIVE)
    names = [n for n in _OUTPUTS if os.path.lexists(os.path.join(project, n))]
    if names and not _is_project(project):
        raise click.ClickException(
            f"{project} has {' and '.join(names)} but does not look like a penguin "
            "project. Nothing was changed. Choose another --output.")

    if not os.access(rootfs, os.R_OK):
        raise click.ClickException(
            f"Cannot read {rootfs}: permission denied. Nothing was changed.")
    if _same_content(rootfs, archive):
        rootfs = archive
    elif os.path.islink(base):
        # Writing through the link would change files outside the project.
        names.append("base")
    elif os.path.lexists(archive):
        names.append(ARCHIVE)

    old_init = os.path.join(project, "old_init")
    for d in (project, base, old_init):
        if os.path.isdir(d) and not os.access(d, os.R_OK | os.W_OK | os.X_OK):
            err = PermissionError(errno.EACCES, os.strerror(errno.EACCES), d)
            raise click.ClickException(
                f"{_explain(err, d, project)} Nothing was changed.")

    for leftover in _LEFTOVERS:
        path = os.path.join(base, leftover)
        try:
            _remove(path)
        except OSError as e:
            raise click.ClickException(
                f"{_explain(e, path, project)} It is left over from an init or "
                "refresh that did not finish. Nothing else was changed.") from e

    if not names:
        yield rootfs
        return

    n = 0
    while os.path.lexists(os.path.join(old_init, str(n))):
        n += 1
    backup = os.path.join(old_init, str(n))
    with _exit_on_signals():
        try:
            path = backup
            try:
                # Like everything init writes: usable by non-container users.
                umask = os.umask(0)
                try:
                    os.makedirs(os.path.join(backup, "base") if ARCHIVE in names else backup)
                finally:
                    os.umask(umask)
                for name in names:
                    path = os.path.join(project, name)
                    os.rename(path, os.path.join(backup, name))
            except OSError as e:
                raise click.ClickException(_explain(e, path, project)) from e
            logger.info(f"Moved the previous generated files to {backup}")
            yield rootfs
        except BaseException:
            _put_back(project, backup, names)
            raise


def _put_back(project: str, backup: str, names: list) -> None:
    """Undo a set-aside, however far it got."""
    in_main = threading.current_thread() is threading.main_thread()
    old_int = signal.getsignal(signal.SIGINT)
    if in_main:  # a second Ctrl-C must not stop this halfway
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
    try:
        moved = [n for n in names if os.path.lexists(os.path.join(backup, n))]
        if moved:
            for leftover in _LEFTOVERS:
                _remove(os.path.join(project, "base", leftover))
        # A name still in the project but not in the backup was never moved.
        for name in _OUTPUTS:
            if name in moved or name not in names:
                _remove(os.path.join(project, name))
        for name in moved:
            if name not in _OUTPUTS:
                _remove(os.path.join(project, name))
            os.rename(os.path.join(backup, name), os.path.join(project, name))
        for d in (os.path.join(backup, "base"), backup, os.path.dirname(backup)):
            try:
                os.rmdir(d)
            except OSError:
                pass  # absent, holds older backups, or is a link
        logger.error(f"init did not finish; {project} is back as it was before")
    except OSError as e:
        logger.error(f"init did not finish, and putting the old files back failed: {e}. "
                     f"They are safe in {backup}; move them back to {project} by hand.")
    finally:
        if in_main:
            signal.signal(signal.SIGINT, old_int)


@contextmanager
def _exit_on_signals():
    """Turn SIGTERM (`docker stop`) and SIGHUP into SystemExit, so cleanup runs."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    old = {s: signal.signal(s, lambda num, _frame: sys.exit(128 + num))
           for s in (signal.SIGTERM, signal.SIGHUP)}
    try:
        yield
    finally:
        for sig, handler in old.items():
            signal.signal(sig, handler)


def _remove(path: str) -> None:
    """Delete a file, link (not its target) or directory, if it is there."""
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path)
    elif os.path.lexists(path):
        os.unlink(path)


def _is_project(project: str) -> bool:
    """config.yaml and static/ are common names: check for something of ours."""
    if any(os.path.lexists(os.path.join(project, p)) for p in (
            ARCHIVE, "static_patches", os.path.join("static", "manifest.yaml"))):
        return True
    try:
        with open(os.path.join(project, "config.yaml"), errors="replace") as f:
            return re.search(r"^core:", f.read(), re.M) is not None
    except OSError:
        return False


def _same_content(a: str, b: str) -> bool:
    try:
        return os.path.samefile(a, b) or filecmp.cmp(a, b, shallow=False)
    except OSError:
        return False


def _explain(e: OSError, path: str, project: str) -> str:
    """Say what failed on which path, and what the user can do about it."""
    advice = _advice(e, path, project)
    if project.startswith("/host_"):
        advice += (f" ({project} is the container's name for your project: "
                   "use its path on the host in these commands.)")
    return advice


def _advice(e: OSError, path: str, project: str) -> str:
    text = f"Cannot change {path}: {e.strerror or e}."
    if e.errno == errno.EACCES:
        # rename() needs write access to the directories involved, and to the
        # directory being moved; rmtree() reports the entry it stopped at.
        culprit = path
        for p in (e.filename, path, os.path.dirname(path), project):
            if p and os.path.isdir(p) and not os.access(p, os.R_OK | os.W_OK | os.X_OK):
                culprit = p
                break
        try:
            uid = os.stat(culprit).st_uid
        except OSError:
            uid = None
        if uid == os.geteuid():
            if culprit.startswith(path + os.sep):
                culprit = path  # fix the whole tree at once
            return f"{text} Run `chmod -R u+rwX {culprit}` and try again."
        return (f"{text} {culprit} belongs to another user (probably from a run as "
                "root or with another container engine). On the host, run "
                f"`sudo chown -R \"$(id -u)\" {project}` and try again.")
    if e.errno == errno.EPERM:
        return (f"{text} It may be marked immutable: check `lsattr -d {path}`, "
                f"clear that with `sudo chattr -R -i {path}` and try again.")
    if e.errno == errno.EBUSY:
        return f"{text} It is a mount point: unmount it and try again."
    if e.errno == errno.EXDEV:
        return (f"{text} It is on a different filesystem than {project}/old_init: "
                "rename or remove old_init and try again.")
    return text
