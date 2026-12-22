"""
Run a command, or open a shell, in a running guest.

``penguin guest``, ``guest_cmd`` and ``penguin utils guest-cmd`` all end up in
:func:`exec_guest_client`. The protocol itself is only in guesthopper's own
``guest_cmd.py``, which the image takes from the same release as the agent in
the guest, so the two cannot drift apart.
"""
import glob
import os
import sys
import tempfile

import click

GUEST_CMD_PY = "/igloo_static/guesthopper/guest_cmd.py"


def find_guest_socket() -> str:
    """The vsock socket of the one guest running in this container.

    Matches the exact name: a run also has ``vsocket_<port>`` listeners beside
    it, which guest_cmd.py's own search takes for more guests."""
    found = sorted(glob.glob(os.path.join(glob.escape(tempfile.gettempdir()), "*", "vsocket")))
    if not found:
        raise click.ClickException(
            "No running guest found here. Run this in the container of a run that has "
            "core.guest_cmd enabled.")
    if len(found) > 1:
        raise click.ClickException(
            "Several guests are running here. For a compose session use "
            "`penguin utils guest-cmd <device> ...`; otherwise choose one with --socket:\n  "
            + "\n  ".join(found))
    return found[0]


def exec_guest_client(args, socket_path=None):
    """Replace this process with guesthopper's client, so that the terminal,
    the output, signals and the exit status are all the client's own.

    ``args`` are guest_cmd.py's: its options, then the guest command, each
    word unchanged."""
    argv = [sys.executable, GUEST_CMD_PY, "--socket", socket_path or find_guest_socket(), *args]
    sys.stdout.flush()
    sys.stderr.flush()
    os.execv(argv[0], argv)


# No interspersed options: after the first word of the guest command, words
# such as --help and -- belong to that command.
@click.command("guest", context_settings={"allow_interspersed_args": False})
@click.option("--shell", is_flag=True, help="Open an interactive shell instead of running a command.")
@click.option("--timeout", type=float, default=None,
              help="Seconds the command may run before the guest kills it; 0 for no limit.")
@click.option("--socket", "socket_path", default=None,
              help="The guest's vsock socket, needed if several guests run in this container.")
@click.option("--port", type=int, default=None, help="The vsock port of the guest agent.")
@click.argument("command", nargs=-1, type=click.UNPROCESSED)
def guest_cmd(shell, timeout, socket_path, port, command):
    """
    Run COMMAND in the running guest and exit with its status.

    A single argument is a shell command line ('ps | grep httpd'). Several
    arguments are one command and its arguments, passed on exactly as given.
    """
    if not shell and not command:
        raise click.UsageError("Give a command to run in the guest, or --shell.")
    args = ["--shell"] if shell else []
    if timeout is not None:
        args += ["--timeout", str(timeout)]
    if port is not None:
        args += ["--port", str(port)]
    exec_guest_client([*args, *command], socket_path)
