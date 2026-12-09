import os as _os
import signal as _signal
import sys as _sys


def _exit_on_sigterm_while_starting(pid=None):
    """In the container penguin is PID 1, and PID 1 ignores a signal that has
    no handler: a SIGTERM (docker stop, penguin down) that arrived while the
    CLI was still importing was dropped, and the container was killed only
    when the stop grace period ran out. Until `penguin run` / `penguin
    compose` install the graceful handler (manager.GracefulStop), exit on
    SIGTERM, as any other process would. Installed first, before the heavy
    imports below. Returns True if it installed the handler."""
    if (pid if pid is not None else _os.getpid()) != 1:
        return False
    try:
        _signal.signal(_signal.SIGTERM, lambda signum, frame: _sys.exit(128 + signum))
    except ValueError:
        # Imported first from a thread other than the main one: signal
        # handlers can only be installed from the main thread.
        return False
    return True


_exit_on_sigterm_while_starting()

import logging  # noqa: E402

import coloredlogs  # noqa: E402

from .common import getColoredLogger, yaml  # noqa: E402
from .plugin_manager import plugins, Plugin, PluginArgs  # noqa: E402

from os.path import join, dirname  # noqa: E402

# version.txt is generated during the container build. When importing from a
# source checkout (e.g. the host-side unit tests) it may be absent, so fall
# back to a dev placeholder instead of failing the import.
try:
    with open(join(dirname(__file__), "version.txt")) as _vf:
        VERSION = _vf.read().strip() or "0.0.0+dev"
except OSError:
    VERSION = "0.0.0+dev"
