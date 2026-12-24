"""
Guest Command CLI
================

This script provides a command-line interface (CLI) for running a command in a rehosted guest via a vsock Unix socket.
It finds the run's socket and then becomes guesthopper's own client, which comes from
the same release as the agent in the guest, so there is one copy of the protocol.

Example usage
-------------

.. code-block:: bash

    cli_guest_cmd.py --socket /tmp/vsocket --port 12341234 "ls -l /"

Options
-------
- ``--socket``: Path to vsock Unix socket (default: auto-search for 'vsocket' in /tmp/*)
- ``--port``: Vsock port number (default: 12341234)
- ``command``: Command to run in the guest (required)

"""

import os
import sys
from pathlib import Path

import click
from builtins import print

GUEST_CMD_PY = "/igloo_static/guesthopper/guest_cmd.py"


def _resolve_vsocket(socket_path):
    """Helper to find the vsocket path."""
    if socket_path is None:
        unix_socket = list(Path('/tmp').glob('*/vsocket'))
    else:
        unix_socket = socket_path

    if unix_socket is None:
        return None, "[red]No vsocket found and no socket provided[/red]"

    if isinstance(unix_socket, list):
        if len(unix_socket) == 0:
            return None, "[red]No vsocket found in /tmp/*/[/red]"
        elif len(unix_socket) > 1:
            msg = "[red]Multiple vsockets found in /tmp/*/. Please specify with --socket[/red]\n"
            for s in unix_socket:
                msg += f" - {s}\n"
            return None, msg
        else:
            return str(unix_socket[0]), None

    return str(unix_socket), None


@click.command(context_settings=dict(
    ignore_unknown_options=True,
    # Options after the first word of the command belong to the command.
    allow_interspersed_args=False,
))
@click.option("--socket", default=None, help="Unix socket made by vhost-device-vsock. Defaults to searching for 'vsocket' in /tmp/*/")
@click.option("--port", default=12341234, type=int, help="Vsock port number to connect to. Defaults to 12341234")
@click.argument("command", nargs=-1, required=True, type=click.UNPROCESSED)
@click.pass_context
def guest_cmd(ctx, socket, port, command):
    """
    Run a command in a rehosted guest via vsock Unix socket.

    One argument is a shell command line; several are a command and its arguments.
    """
    # 1. Resolve Socket
    unix_socket, err = _resolve_vsocket(socket)
    if err:
        print(err)
        ctx.exit(1)

    # 2. Become the client: output, terminal and exit status are its own
    os.execv(sys.executable, [sys.executable, GUEST_CMD_PY, "--socket", unix_socket,
                              "--port", str(port), *command])


if __name__ == "__main__":
    guest_cmd()
