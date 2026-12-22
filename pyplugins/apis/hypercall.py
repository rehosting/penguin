from collections import defaultdict
from collections.abc import Iterator
from typing import Any, Callable, DefaultDict, List

from penguin import Plugin, plugins


def _hypercall_aliases(nr: int) -> tuple[int, ...]:
    raw = int(nr)
    unsigned32 = raw & 0xFFFFFFFF
    signed32 = unsigned32 - 0x100000000 if unsigned32 & 0x80000000 else unsigned32
    unsigned64 = raw & 0xFFFFFFFFFFFFFFFF
    return tuple(dict.fromkeys((raw, unsigned32, signed32, unsigned64)))


class Hypercall(Plugin):
    """
    QEMU backend hypercall registry.

    This replaces the old PANDA C hypercall plugin with a Penguin pyplugin that
    owns the magic-number to callback mapping. qemu_compat only forwards backend
    hypercall exits here.
    """

    def __init__(self) -> None:
        self.handlers: DefaultDict[int, List[Callable]] = defaultdict(list)
        # run before any hypercall's handlers (the log ring's drain), except
        # for the numbers in _pre_skip
        self._pre_dispatch: List[Callable] = []
        self._pre_skip: set = set()
        self.qemu_compats = []
        self._bind_active_qemu_compats()

    def _bind_active_qemu_compats(self) -> None:
        try:
            from compat.qemu_compat import QemuCompat
        except Exception:
            try:
                from pyplugins.compat.qemu_compat import QemuCompat
            except Exception:
                return

        for qemu_compat in QemuCompat.active_instances():
            self.bind_qemu_compat(qemu_compat)

    def bind_qemu_compat(self, qemu_compat) -> None:
        if qemu_compat not in self.qemu_compats:
            self.qemu_compats.append(qemu_compat)
        for nr in self.handlers:
            self._register_qemu_hypercall(nr, qemu_compat)

    def _register_qemu_hypercall(self, nr: int, qemu_compat=None) -> None:
        qemu_compats = [qemu_compat] if qemu_compat is not None else self.qemu_compats
        for qemu in qemu_compats:
            qemu.register_guest_hypercall(nr)

    def register(self, nr: int, func: Callable) -> Callable:
        for alias in _hypercall_aliases(nr):
            self.handlers[alias].append(func)
            self._register_qemu_hypercall(alias)
        return func

    def add_pre_dispatch(self, func: Callable, skip=()) -> None:
        """Call ``func(cpu, nr)`` before handling any hypercall whose number
        is not in ``skip``."""
        self._pre_dispatch.append(func)
        for nr in skip:
            self._pre_skip.update(_hypercall_aliases(nr))

    def hypercall(self, nr: int) -> Callable[[Callable], Callable]:
        def decorator(func: Callable) -> Callable:
            return self.register(nr, func)
        return decorator

    def __call__(self, nr: int) -> Callable[[Callable], Callable]:
        return self.hypercall(nr)

    def _handle_portal_cmd(self, cmd: Any) -> Any:
        from hyper.consts import HYPER_OP as hop

        if cmd.op in {hop.HYPER_OP_READ, hop.HYPER_OP_READ_STR}:
            return self.panda.virtual_memory_read(self.panda.get_cpu(), cmd.addr, cmd.size)
        if cmd.op == hop.HYPER_OP_WRITE:
            self.panda.virtual_memory_write(self.panda.get_cpu(), cmd.addr, cmd.data or b"")
            return cmd.size

        raise RuntimeError(
            f"Hypercall compatibility layer cannot service PortalCmd op={cmd.op:#x} "
            "without the guest portal interrupt path"
        )

    def _run_result(self, result: Any) -> Any:
        if not isinstance(result, Iterator):
            return result

        value = None
        while True:
            try:
                cmd = result.send(value)
            except StopIteration as stop:
                return stop.value

            value = None
            if cmd.__class__.__name__ == "PortalCmd":
                value = self._handle_portal_cmd(cmd)

    def dispatch(self, cpu, nr: int, ret_ptr) -> int:
        handlers = None
        for alias in _hypercall_aliases(nr):
            handlers = self.handlers.get(alias)
            if handlers:
                break
        if not handlers:
            return 1

        if self._pre_dispatch and nr not in self._pre_skip:
            for pre in self._pre_dispatch:
                try:
                    pre(cpu, nr)
                except Exception as exc:
                    self.logger.exception("pre-dispatch %r failed before %#x: %s", pre, nr, exc)

        for handler in handlers:
            try:
                result = handler(cpu)
                result = self._run_result(result)
                if isinstance(result, int):
                    self.panda._set_current_retval(result)
            except Exception as exc:
                # Fail fast (PyPANDA parity): record the error and stop the
                # emulation rather than letting the guest continue with a
                # half-serviced hypercall.
                self.logger.exception("Fatal error in hypercall handler for %#x: %s", nr, exc)
                if getattr(plugins, "unloading", False) is True:
                    # The run already ended (say, at its timeout) and the guest
                    # called a plugin that has unloaded. Not why it ended.
                    break
                record = getattr(self.panda, "_record_callback_exception", None)
                if record is None:
                    raise
                record(exc)
                break

        if ret_ptr[0] == 0:
            ret_ptr[0] = self.panda._current_retval
        return 0
