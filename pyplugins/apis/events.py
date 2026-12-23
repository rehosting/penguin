"""
Events API Plugin
=================

This plugin provides a generic interface for handling hypercall-based events in the penguin system.
It maps event numbers (MAGIC values) to named events and their argument types, sets up hypercall handlers,
and allows other plugins to register callbacks for these events.

Purpose
-------

- Maps hypercall event numbers to named events and argument types.
- Sets up hypercall handlers that parse arguments and publish events.
- Allows plugins to register for named events and receive parsed arguments.

Usage
-----

This plugin is loaded automatically as part of the penguin plugin system. Other plugins can register
for named events (e.g., igloo_open, igloo_string_cmp) and receive callbacks with parsed arguments.

Event Format
------------

Each event is published with the parsed arguments as specified in the EVENTS mapping.

.. code-block:: python

    EVENTS = {
        MAGIC_NUMBER: ('event_name', (arg_type1, arg_type2, ...)),
        ...
    }

For example:

.. code-block:: python

    0xB335A535: ('igloo_send_hypercall', (None, int, int)),

Example
-------

.. code-block:: python

    from penguin import plugins

    def on_open(cpu, filename, flags):
        print(f"Open: {filename} (flags={flags})")

    plugins.subscribe(plugin_instance, "igloo_open", on_open)
"""

from penguin import plugins, Plugin
from penguin.plugin_manager import resolve_bound_method_from_class
from hyper.consts import igloo_hypercall_constants as iconsts
from typing import Iterator


EVENTS = {
    # MAGIC ->  (NAME,              (ARG1,...,ARGN))
    iconsts.IGLOO_OPEN:         ('igloo_open',            (str, int)),
    101:                ('igloo_string_cmp',      (str,)),
    102:                ('igloo_string_cmp',      (str,)),
    103:                ('igloo_getenv',          (str,)),
    104:                ('igloo_strstr',          (str, str)),
    107:                ('igloo_nvram_get_miss',  (str,)),
    108:                ('igloo_nvram_get_hit',   (str,)),
    109:                ('igloo_nvram_set',       (str, str)),
    110:                ('igloo_nvram_clear',     (str,)),
    111:                ('igloo_nvram_logging_enabled',     ()),
    iconsts.IGLOO_IPV4_SETUP:   ('igloo_ipv4_setup',      (str, int)),
    iconsts.IGLOO_IPV4_BIND:    ('igloo_ipv4_bind',       (str, bool)),
    iconsts.IGLOO_IPV6_SETUP:   ('igloo_ipv6_setup',      (str, int)),
    iconsts.IGLOO_IPV6_BIND:    ('igloo_ipv6_bind',       (str, bool)),
    iconsts.IGLOO_IPV4_RELEASE: ('igloo_ipv4_release',    (str, int)),
    iconsts.IGLOO_IPV6_RELEASE: ('igloo_ipv6_release',    (str, int)),
    iconsts.IGLOO_HYP_UNAME:    ('igloo_uname',           (int, int)),
    0xB335A535:         ('igloo_send_hypercall',  (None, int, int)),
    # crc32("busybox")
    0x8507FAE1: ('igloo_shell', (int, int, int)),
}

# Longest value of igloo_nvram_set. Other strings stop at mem.read_str's default.
NVRAM_VALUE_MAX = 64 * 1024


class Events(Plugin):
    """
    Events Plugin
    =============
    Handles hypercall-based events and publishes them as named events for other plugins to subscribe to.

    Features
    --------

    - Registers all known event names for notification.
    - Sets up hypercall handlers for each event.
    - Publishes events with parsed arguments to subscribers.
    """

    def __init__(self):
        """
        Initialize the Events plugin.

        Registers all known event names for notification and sets up callback storage.
        """
        # MAGIC -> [fn1, fn2, fn3,...]
        self.callbacks = {}
        self._portalcall_handlers = set()

        for event_num, (name, args) in EVENTS.items():
            plugins.register(self, name, register_notify=self.register_notify)

    def _setup_hypercall_handler(self, magic, arg_types):
        """
        Set up a hypercall handler for a given magic number and argument types.

        Parameters
        ----------
        magic : int
            The hypercall magic number.
        arg_types : tuple
            Tuple of argument types (int, str, bool, or None).

        The handler parses arguments from the CPU context and publishes the event.
        """
        @plugins.hypercall.hypercall(magic)
        def generic_hypercall(cpu):
            # argument parsing
            args = [cpu]
            for i, arg in enumerate(arg_types):
                argval = self.panda.arch.get_arg(
                    cpu, i + 1, convention="syscall")
                if arg is int:
                    args.append(argval)
                elif arg is str:
                    try:
                        s = plugins.mem.read_str_panda(cpu, argval)
                    except ValueError:
                        self.logger.debug(
                            f"arg read fail: {magic} {argval:x} {i} {arg}"
                        )
                        self.panda.arch.set_retval(cpu, 1)
                        return
                    args.append(s)
                elif arg is bool:
                    args.append(argval != 0)
                elif arg is None:
                    # ignore this argument
                    pass
                else:
                    raise ValueError(f"Unknown argument type {arg}")
            plugins.publish(self, self.callbacks[magic], *args)

    def _setup_portalcall_handler(self, magic, arg_types):
        if magic in self._portalcall_handlers:
            return
        self._portalcall_handlers.add(magic)

        @plugins.portalcall.portalcall(magic)
        def generic_portalcall(*raw_args):
            args = [None]
            for i, arg in enumerate(arg_types):
                argval = raw_args[i] if i < len(raw_args) else 0
                if arg is int:
                    args.append(argval)
                elif arg is str:
                    try:
                        if EVENTS[magic][0] == 'igloo_nvram_set' and i == 1:
                            value = yield from plugins.mem.read_str(argval, max_len=NVRAM_VALUE_MAX)
                            if len(value) >= NVRAM_VALUE_MAX:
                                self.logger.warning(f"value of {args[1]} cut to {NVRAM_VALUE_MAX} bytes")
                            args.append(value)
                        else:
                            args.append((yield from plugins.mem.read_str(argval)))
                    except ValueError:
                        self.logger.debug(
                            f"arg read fail: {magic} {argval:x} {i} {arg}"
                        )
                        return 1
                elif arg is bool:
                    args.append(argval != 0)
                elif arg is None:
                    pass
                else:
                    raise ValueError(f"Unknown argument type {arg}")

            # Portalcalls arrive via a syscall hypercall on the vCPU thread,
            # so the current CPU is valid here. Subscribers receive the same
            # (cpu, *args) signature as on the hypercall delivery path.
            cpu = self.panda.get_cpu()
            if cpu == self.panda.ffi.NULL:
                cpu = None
            args[0] = cpu

            result = 0
            for cb in plugins.plugin_cbs[self][self.callbacks[magic]]:
                if not hasattr(cb, '__self__') and hasattr(cb, '__qualname__') and '.' in cb.__qualname__:
                    cb = resolve_bound_method_from_class(cb)
                cb_result = cb(*args)
                if isinstance(cb_result, Iterator):
                    cb_result = yield from cb_result
                if isinstance(cb_result, int):
                    result = cb_result
            return result

    def register_notify(self, name, callback):
        """
        Register a callback for an event.

        Parameters
        ----------
        name : str
            The event name.
        callback : callable
            The callback function to register.

        Registers the callback for the specified event name.
        Raises a ValueError if the event name is not found.
        """
        for magic, (ename, arg_types) in EVENTS.items():
            if ename == name:
                if self.callbacks.get(magic, None) is None:
                    self._setup_hypercall_handler(magic, arg_types)
                    self._setup_portalcall_handler(magic, arg_types)
                    self.callbacks[magic] = []
                self.callbacks[magic] = name
                return
        raise ValueError(f"Events has no event {name}")
