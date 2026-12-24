"""
RemoteCtrl Plugin
=================

The RemoteCtrl plugin serves as the external control interface for the Penguin analysis environment.
It binds to a Unix Domain Socket and accepts JSON-formatted commands to orchestrate
dynamic instrumentation and plugin management during runtime without pausing or restarting the emulation.

This plugin acts as the backend server for command-line tools (like ``cli_breakpoint.py``).

Socket Protocol
---------------

- **Socket Path**: Defaults to ``<outdir>/remotectrl.sock`` (e.g., ``/tmp/remotectrl.sock``).
  Only the user that Penguin runs as (and root) can connect. The ``penguin`` wrapper
  runs it as you, so this works from the host too. Otherwise use ``docker exec``.
- **Input**: JSON-formatted string representing a command.
- **Output**: JSON-formatted string containing a ``status`` ("success" or "error") and relevant data.

Supported Commands
------------------

**1. Instrumentation (Delegated to HookLogger)**

These commands interface directly with the ``HookLogger`` plugin to register dynamic probes.

- **``uprobe``**
    - ``path`` *(str)*: Target binary or library path (e.g., ``/bin/ls``).
    - ``symbol`` *(str)*: Function name or address (e.g., ``malloc``, ``0x400500``).
    - ``action`` *(str)*: The format string defining capture logic (e.g., ``print(%s)``).
    - ``logfile`` *(str, optional)*: Filename in results dir to append output to.
    - ``pid_filter`` / ``process_filter``: Optional scope constraints.

- **``syscall``**
    - ``name`` *(str)*: Syscall name (e.g., ``sys_read``).
    - ``action`` *(str)*: The format string defining capture logic.

- **``list``**
    - Returns a list of all active hooks, their IDs, targets, and output destinations.

- **``disable``**
    - ``id`` *(int, optional)*: The specific hook ID to unregister. If omitted, **ALL** hooks are disabled.

**2. Plugin Management**

Allows for dynamic loading and toggling of other Penguin analysis plugins.

- **``load_plugin``**: Import and initialize a new plugin from disk.
    - ``name``: Plugin filename or module name.
    - ``args``: Dictionary of arguments for the plugin.
- **``enable_plugin``**: Call the ``enable()`` method of a loaded plugin.
- **``disable_plugin``**: Call the ``disable()`` method of a loaded plugin.

Example Payload
---------------

To register a hook via the socket, send a JSON payload like this:

.. code-block:: json

    {
        "type": "uprobe",
        "path": "/lib/libc.so.6",
        "symbol": "open",
        "action": "print(%s) = %d",
        "process_filter": "nginx",
        "logfile": "nginx_opens.log"
    }

Dependencies
------------
This plugin requires the **HookLogger** plugin to be loaded to perform actual instrumentation.
It attempts to load HookLogger automatically if it is missing.
"""

from penguin import Plugin, plugins
import asyncio
import threading
import json
import os
import socket
import traceback

hooklogger = plugins.hooklogger


class RemoteCtrl(Plugin):
    """
    RemoteCtrl Plugin
    =================
    The remote control plane for Penguin instrumentation.
    Listens on a Unix socket to register probes and manipulate execution
    via the HookLogger plugin.
    """

    def __init__(self):
        outdir = self.get_arg("outdir") or "/tmp"
        self.socket_path = os.path.join(outdir, "remotectrl.sock")

        if os.path.exists(self.socket_path):
            try:
                os.unlink(self.socket_path)
            except OSError:
                pass

        self.running = True
        self.logger.info(
            f"RemoteCtrl: Listening for events on: {self.socket_path}")

        # Pre-register handlers to avoid repetitive getattr/hasattr calls
        self.handlers = {}
        for attr_name in dir(self):
            if attr_name.startswith("_handle_"):
                handler = getattr(self, attr_name)
                if callable(handler):
                    cmd_type = attr_name[len("_handle_"):]
                    self.handlers[cmd_type] = handler

        # Start the asyncio loop in a separate thread to avoid blocking main init
        # and to ensure a loop exists.
        self.loop_thread = threading.Thread(target=self._start_background_loop)
        self.loop_thread.daemon = True
        self.loop_thread.start()

    def uninit(self):
        self.running = False

        # Thread-safe shutdown of the asyncio loop
        if hasattr(self, 'loop') and self.loop.is_running():
            self.loop.call_soon_threadsafe(self._stop_server)
            self.loop_thread.join(timeout=1.0)

        if os.path.exists(self.socket_path):
            try:
                os.unlink(self.socket_path)
            except OSError:
                pass

    def _start_background_loop(self):
        """Runs the asyncio event loop in a background thread."""
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        try:
            self.loop.run_until_complete(self._socket_server_loop())
        except Exception as e:
            self.logger.error(f"RemoteCtrl server loop error: {e}")
        finally:
            try:
                # Cancel all remaining tasks
                tasks = asyncio.all_tasks(self.loop)
                for task in tasks:
                    task.cancel()
                self.loop.run_until_complete(
                    asyncio.gather(*tasks, return_exceptions=True))
                self.loop.close()
            except Exception:
                # Catch-all strictly for loop teardown to prevent uninit crashes
                pass

    def _stop_server(self):
        """Callback to stop the server from the main thread."""
        if hasattr(self, 'server') and self.server:
            self.server.close()
        # Cancelling the main task (serve_forever) will exit the loop
        for task in asyncio.all_tasks(self.loop):
            task.cancel()

    def _bind(self):
        """
        Create the socket so that only its owner can connect.

        Linux gives the file the mode that the socket has when it is bound, so
        it never exists with a wider one. The umask would do that too, but it
        is shared by all threads.
        """
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            os.fchmod(sock.fileno(), 0o600)
            sock.bind(self.socket_path)
        except BaseException:
            sock.close()
            raise
        return sock

    async def _socket_server_loop(self):
        try:
            self.server = await asyncio.start_unix_server(self._handle_client, sock=self._bind())
            async with self.server:
                await self.server.serve_forever()
        except asyncio.CancelledError:
            pass
        except Exception as e:
            self.logger.error(f"Socket server error: {e}")

    async def _handle_client(self, reader, writer):
        try:
            data = await reader.read()

            response = {"status": "error", "message": "No data received"}
            if data:
                # Process message synchronously as plugin APIs are sync
                response = self._process_message(data)

            writer.write(json.dumps(response).encode('utf-8'))
            await writer.drain()
        except Exception as e:
            self.logger.error(f"Socket handler error: {e}")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, ConnectionError):
                # Connection likely dropped by client already
                pass

    def _process_message(self, data):
        try:
            cmd = json.loads(data.decode('utf-8'))
            cmd_type = cmd.get('type')
            handler = self.handlers.get(cmd_type)

            if handler:
                result = handler(cmd)
                return {"status": "success", **(result if isinstance(result, dict) else {})}
            else:
                return {"status": "error", "message": f"Unknown command: {cmd_type}"}
        except Exception as e:
            self.logger.error(traceback.format_exc())
            return {"status": "error", "message": str(e)}

    # --- Handlers ---

    def _handle_load_plugin(self, cmd):
        name = cmd.get('name')
        args = cmd.get('args', {})
        if not name:
            raise ValueError("Missing 'name'")
        try:
            plugins.load_plugin(name, extra_args=args)
            self.logger.info(f"Loaded plugin: {name} with args: {args}")
            return {"message": f"Plugin '{name}' loaded successfully", "status": "success"}
        except Exception as e:
            self.logger.error(f"Plugin '{name}' not found: {e}")
            return {"status": "error", "message": f"Plugin '{name}' not found: {e}"}

    def _handle_enable_plugin(self, cmd):
        name = cmd.get('name')
        args = cmd.get('args', {})
        if not name:
            raise ValueError("Missing 'name'")

        p = plugins.get_plugin_by_name(name)
        if not p:
            return {"status": "error", "message": f"Plugin '{name}' is not loaded"}

        if hasattr(p, 'enable') and callable(p.enable):
            try:
                p.enable(**args)
                self.logger.info(f"Enabled plugin: {name} with args: {args}")
                return {"status": "success", "message": f"Plugin '{name}' enabled successfully"}
            except Exception as e:
                self.logger.error(f"Error enabling plugin '{name}': {e}")
                return {"status": "error", "message": f"Error enabling plugin '{name}': {e}"}
        else:
            return {"status": "error", "message": f"Plugin '{name}' does not implement 'enable'"}

    def _handle_disable_plugin(self, cmd):
        name = cmd.get('name')
        if not name:
            raise ValueError("Missing 'name'")

        p = plugins.get_plugin_by_name(name)
        if not p:
            return {"status": "error", "message": f"Plugin '{name}' is not loaded"}

        if hasattr(p, 'disable') and callable(p.disable):
            try:
                p.disable()
                return {"status": "success", "message": f"Plugin '{name}' disabled successfully"}
            except Exception as e:
                self.logger.error(f"Error disabling plugin '{name}': {e}")
                return {"status": "error", "message": f"Error disabling plugin '{name}': {e}"}
        else:
            return {"status": "error", "message": f"Plugin '{name}' does not implement 'disable'"}

    def _handle_uprobe(self, cmd):
        path = cmd.get('path')
        symbol = cmd.get('symbol')
        action = cmd.get('action')
        pid = cmd.get('pid_filter')
        proc = cmd.get('process_filter')
        logfile = cmd.get('logfile', None)

        hid = hooklogger.register_uprobe(
            path, symbol, action, pid, proc, logfile)
        return {"id": hid}

    def _handle_syscall(self, cmd):
        name = cmd.get('name')
        action = cmd.get('action')
        pid = cmd.get('pid_filter')
        proc = cmd.get('process_filter')
        logfile = cmd.get('logfile', None)

        hid = hooklogger.register_syscall(name, action, pid, proc, logfile)
        return {"id": hid}

    def _handle_snapshot(self, cmd):
        """Host-driven snapshot request.

        cmd fields: action ('save'|'load', default 'save'), tag, and for save:
        when ('next_syscall'|'symbol'|'now'), process_filter/proc, symbol.
        Forwards to the Snapshot plugin's request_save/request_restore so the
        capture is armed at a safe execution boundary.
        """
        snap = plugins.get_plugin_by_name("Snapshot")
        if not snap:
            return {"status": "error", "message": "Snapshot plugin not loaded"}

        action = cmd.get("action", "save")
        tag = cmd.get("tag")
        if action == "save":
            when = cmd.get("when", "next_syscall")
            proc = cmd.get("process_filter") or cmd.get("proc")
            symbol = cmd.get("symbol")
            ok = snap.request_save(tag, when=when, proc=proc, symbol=symbol)
            if ok and when == "now":
                error = snap.wait(timeout=300)
                if error:
                    return {"status": "error", "message": f"snapshot was not saved: {error}"}
                return {"status": "success", "message": "snapshot saved"}
            if ok:
                return {"status": "success",
                        "message": f"snapshot save armed (when={when}); the log says when it is saved"}
            return {"status": "error", "message": "failed to arm snapshot save (the log says why)"}
        elif action == "load":
            ok = snap.request_restore(tag)
            if ok:
                return {"status": "success", "message": "snapshot restore scheduled"}
            return {"status": "error", "message": "failed to schedule restore (the log says why)"}
        return {"status": "error", "message": f"unknown snapshot action: {action}"}

    def _handle_list(self, cmd):
        return {"hooks": hooklogger.list_hooks()}

    def _handle_disable(self, cmd):
        hook_id = cmd.get('id')
        if hook_id is not None:
            try:
                hook_id = int(hook_id)
            except (ValueError, TypeError):
                raise ValueError("Invalid 'id' format")

            hooklogger.disable_hook(hook_id)
            return {"message": f"Hook {hook_id} disabled"}
        else:
            count = hooklogger.disable_all()
            return {"message": f"All {count} hooks disabled"}
