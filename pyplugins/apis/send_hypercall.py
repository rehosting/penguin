"""
SendHypercall Plugin (send_hypercall.py) for Penguin
====================================================

This module provides the SendHypercall plugin for the Penguin framework, enabling the registration and handling of custom hypercalls from the guest OS. It allows plugins to subscribe to specific hypercall events, receive arguments from the guest, process them, and return results back to the guest memory. The plugin is designed for extensibility and safe event-driven communication between guest and host.

Features
--------

- Register and handle custom hypercall events from the guest.
- Safely read arguments and write results to guest memory.
- Supports both string and bytes output.
- Handles architecture-specific pointer sizes and endianness.
- Provides error handling and logging for robust operation.

Unreadable guest memory
-----------------------

The guest passes user addresses, and the host reads them through the CPU's
current address translation. On MIPS that is only the TLB, which the guest
kernel fills in software: if another process runs between the helper touching
its buffers and the hypercall, their entries can be gone and the host cannot
read memory that is mapped and valid. The host cannot fault it back in, so it
returns ``RETRY`` without running the handler, and the guest helper touches the
memory and issues the hypercall again (see ``hc()`` in
``guest-utils/native/hypercall.h``). After ``MAX_TRIES`` the call is given up:
an error is logged and the helper exits with status 255.

Example Usage
-------------

.. code-block:: python

    from penguin import plugins

    def my_hypercall_handler(arg1, arg2):
        # Process arguments and return (retval, output)
        return 0, f"Received: {arg1}, {arg2}"

    # Direct registration
    plugins.send_hypercall.subscribe("mycmd", my_hypercall_handler)

    # Decorator usage
    @plugins.send_hypercall.subscribe("mycmd2")
    def my_hypercall_handler2(arg1):
        # Process arguments and return (retval, output)
        return 0, f"Handled by decorator: {arg1}"

    # You can also use a bound method as a decorator:
    class MyPlugin:
        @plugins.send_hypercall.subscribe("mycmd3")
        def my_method(self, arg):
            return 0, f"Handled in class: {arg}"
"""

import struct
from penguin import Plugin, plugins
from penguin.plugin_manager import resolve_bound_method_from_class
from typing import Callable, Union, Tuple, Dict, Any

# Return value that makes the guest's hc() touch its memory and call again.
# Must match guest-utils/native/hypercall.h.
RETRY = 0xDEADBEEF
# Return value for a call that was given up: the helper exits with status 255.
FAILED = -1
# Tries per call. A try only fails if the guest was interrupted within a few
# instructions, so a second one nearly always works. The bound is for memory
# that is really not there. Keep it small: helpers built before every page was
# touched read 4 bytes further into each argument on each try.
MAX_TRIES = 8
# Size of the helper's output buffer.
OUTPUT_SIZE = 0x1000


class SendHypercall(Plugin):
    """
    SendHypercall Plugin
    ====================
    Handles registration and processing of custom hypercall events from the guest OS.

    Attributes
    ----------
    outdir : str
        Output directory for plugin data.
    registered_events : Dict[str, Callable[..., Tuple[int, Union[str, bytes]]]]
        Registered event handlers.
    """

    def __init__(self) -> None:
        """
        Initialize the SendHypercall plugin.

        Sets up logging, event registration, and subscribes to the igloo_send_hypercall event.
        """
        self.outdir = self.get_arg("outdir")
        if self.get_arg_bool("verbose"):
            self.logger.setLevel("DEBUG")
        self.registered_events: Dict[str, Callable[...,
                                                   Tuple[int, Union[str, bytes]]]] = {}
        self._unhandled_warned: set = set()
        # (buf_addr, buf_num_ptrs) -> tries that found unreadable memory
        self._failed_tries: Dict[Tuple[int, int], int] = {}
        plugins.subscribe(
            plugins.Events, "igloo_send_hypercall", self.on_send_hypercall)

    def subscribe(self, event: str,
                  callback: Callable[..., Tuple[int, Union[str, bytes]]] = None):
        """
        Register a callback for a specific hypercall event.

        Can be used as a decorator or called directly.

        Parameters
        ----------
        event : str
            Event name to subscribe to.
        callback : Callable[..., Tuple[int, Union[str, bytes]]], optional
            Callback function that processes the event.

        Raises
        ------
        ValueError
            If already subscribed to the event.

        Returns
        -------
        decorator or None
            If used as a decorator, returns the decorator function.
            If called directly, returns None.
        """
        if callback is None:
            def decorator(cb):
                # Handle bound methods as in plugin_manager
                if event in self.registered_events:
                    raise ValueError(f"Already subscribed to event {event}")
                self.registered_events[event] = cb
                return cb
            return decorator

        # Handle bound methods as in plugin_manager
        if event in self.registered_events:
            raise ValueError(f"Already subscribed to event {event}")
        self.registered_events[event] = callback

    def _ask_again(self, cpu: Any, call: Tuple[int, int]) -> bool:
        """
        Make the guest touch its memory and repeat ``call``.

        Returns
        -------
        bool
            False if the call has used up its tries.
        """
        tries = self._failed_tries.pop(call, 0) + 1
        if tries >= MAX_TRIES:
            return False
        self._failed_tries[call] = tries
        self.panda.arch.set_retval(cpu, RETRY)
        return True

    def _output_mapped(self, cpu: Any, out_addr: int) -> bool:
        """Whether the host can reach the guest's whole output buffer."""
        try:
            plugins.mem.read_bytes_panda(cpu, out_addr, OUTPUT_SIZE)
        except ValueError:
            return False
        return True

    def on_send_hypercall(self, cpu: Any, buf_addr: int,
                          buf_num_ptrs: int) -> None:
        """
        Handle an incoming hypercall from the guest.

        Reads arguments from guest memory, dispatches to the registered handler, and writes the result back.

        Parameters
        ----------
        cpu : Any
            CPU context from PANDA.
        buf_addr : int
            Address of the pointer array in guest memory.
        buf_num_ptrs : int
            Number of pointers in the array.

        Returns
        -------
        None
        """
        arch_bytes = self.panda.bits // 8

        call = (buf_addr, buf_num_ptrs)
        word_char = "I" if arch_bytes == 4 else "Q"
        endianness = ">" if getattr(self.panda, "endianness", "little") == "big" else "<"

        try:
            # Read list of pointers
            buf = plugins.mem.read_bytes_panda(
                cpu, buf_addr, buf_num_ptrs * arch_bytes)
            ptrs = struct.unpack_from(
                f"{endianness}{buf_num_ptrs}{word_char}", buf)
            str_ptrs, out_addr = ptrs[:-1], ptrs[-1]

            # Read command and arg strings
            strs = [plugins.mem.read_str_panda(cpu, ptr, required=True)
                    for ptr in str_ptrs]
        except ValueError as e:
            if not self._ask_again(cpu, call):
                self.logger.error(
                    f"send_hypercall: could not read the arguments from guest "
                    f"memory in {MAX_TRIES} tries ({e}). The command was not "
                    f"run and the guest gets a failure")
                self.panda.arch.set_retval(cpu, FAILED)
            return
        # Check the output buffer before the handler runs, so that a retry
        # never runs it twice. On the last try go ahead: a caller's buffer may
        # be smaller than the helper's, and the output may still fit.
        if not self._output_mapped(cpu, out_addr) and self._ask_again(cpu, call):
            return
        self._failed_tries.pop(call, None)
        cmd, args = strs[0], strs[1:]

        # Simulate command
        cb = self.registered_events.get(cmd)
        if cb is None:
            # Guest-side init scripts fire some hypercalls (e.g. readiness,
            # core_pattern_lock) best-effort: a config generated by an older
            # penguin may not load the plugin that subscribes to them. That is
            # benign, so warn once per command instead of erroring every boot.
            if cmd not in self._unhandled_warned:
                self._unhandled_warned.add(cmd)
                self.logger.warning(
                    f"No subscriber for send_hypercall command {cmd!r}; "
                    f"if this project predates the plugin that handles it, "
                    f"add that plugin to the config or regenerate the config"
                )
            return

        cb_to_call = resolve_bound_method_from_class(cb)

        if cb != cb_to_call:
            self.registered_events[cmd] = cb_to_call

        try:
            ret_val, out = cb_to_call(*args)
        except Exception as e:
            self.logger.error(f"Exception while processing {cmd}:")
            self.logger.exception(e)
            return

        # Send output to guest
        out_bytes = out if isinstance(out, bytes) else out.encode()
        try:
            plugins.mem.write_bytes_panda(cpu, out_addr, out_bytes)
        except ValueError as e:
            self.logger.error(
                f"send_hypercall: {cmd} ran, but its output could not be "
                f"written to guest memory at {out_addr:#x} ({e}). The guest "
                f"gets a failure")
            ret_val = FAILED
        self.panda.arch.set_retval(cpu, ret_val)
