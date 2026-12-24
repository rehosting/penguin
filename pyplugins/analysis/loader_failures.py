"""
Loader Failures (loader_failures.py)
====================================

Writes ``cannot_start.yaml``: the programs that the guest tried to run and that
could not start, because a shared library they need or their loader is missing.

An entry is a fact, not a guess. For a library, the program's loader printed
that it can't find it, and the same process then exited with the status that
loader uses, so the program's own code never ran. For a loader, the kernel
refused to run a file that exists (from ``penguin init``'s
``static/MissingLibraries.yaml``) with "No such file or directory".

The loader's message is read from the write to standard error, so it is seen
even if the firmware sends that to /dev/null. Only writes with the loader's
words or a library's name reach the host, except for writev(), which glibc and
musl use.

Output::

    cannot_start:
    - program: /usr/sbin/httpd
      missing: libssl.so.1.0.0
      loader: false             # true: the loader itself is missing
      needed_by: null           # the library that needs it, if musl's loader says so
      preload: false            # true: LD_PRELOAD names it, not the program
      exit_status: 127
      count: 2                  # how often it was tried
      firmware: 'agrees: the firmware has no such file'

``firmware`` compares with ``penguin init``'s look at the filesystem, null if
the project has none. It can disagree if the config deletes or replaces files.
"""

from os.path import join, normpath

from apis.syscalls import ValueFilter
from penguin import Plugin, plugins, yaml
from penguin.missing_libraries import UCLIBC_PRELOAD_STATUS, LoaderWatch, compare

REPORT = "cannot_start.yaml"
STATIC_RESULT = "static/MissingLibraries.yaml"
STDERR = 2
ENOENT = 2
MAX_TEXT = 1024
MAX_PARTS = 16


def identity(proc) -> tuple:
    """One program in one process. The start time tells processes with the same
    pid apart. The rest changes with execve(), which gives the process new
    memory, and saves a hook on every execve()."""
    return (proc.pid, proc.create_time, proc.pgd, proc.start_stack, proc.arg_start, proc.end_code)


class LoaderFailures(Plugin):
    def __init__(self):
        self.outdir = self.get_arg("outdir")
        self.firmware = self._load_static_result()
        self.without_loader = {
            path: entry["missing"]
            for kind in ("cant_start", "maybe") for entry in self.firmware.get(kind, [])
            if entry["loader"] for path in entry["programs"]}
        self.watch = LoaderWatch()
        self.records = {}
        self._write_report()

        hook = plugins.syscalls.syscall
        for text in ("can't load library '", ".so"):
            hook("on_sys_write_enter", arg_filters=[STDERR, ValueFilter.string_contains(text)])(self.on_write)
        hook("on_sys_writev_enter", arg_filters=[STDERR])(self.on_writev)
        for name in ("exit", "exit_group"):
            for status in (ValueFilter.range(15, 16), ValueFilter.exact(127)):
                hook(f"on_sys_{name}_enter", arg_filters=[status])(self.on_exit)
        if self.without_loader:
            hook("on_sys_execve_return", retval_filter=ValueFilter.exact(-ENOENT))(self.on_execve_failed)

    def _load_static_result(self) -> dict:
        path = join(self.get_arg("proj_dir") or "", STATIC_RESULT)
        try:
            with open(path) as f:
                result = yaml.safe_load(f)
            for kind in ("cant_start", "maybe"):
                for entry in result[kind]:
                    if not (isinstance(entry["missing"], str) and isinstance(entry["programs"], dict)
                            and {"loader", "why"} <= entry.keys()):
                        raise ValueError(f"unexpected entry under {kind}")
            return result
        except OSError:
            return {}
        except (yaml.YAMLError, ValueError, TypeError, KeyError, AttributeError) as e:
            self.logger.warning(f"Ignoring {path}, it is damaged ({type(e).__name__})")
            return {}

    def on_write(self, regs, proto, syscall, fd, buf, count):
        data = yield from plugins.mem.read_bytes(buf, min(count, MAX_TEXT))
        yield from self._wrote(data)

    def on_writev(self, regs, proto, syscall, fd, vec, count):
        count = min(count, MAX_PARTS)

        def pairs(word):
            raw = yield from plugins.mem.read_bytes(vec, count * 2 * word)
            return [int.from_bytes(raw[i:i + word], self.panda.endianness) for i in range(0, len(raw), word)]

        numbers = yield from pairs(self.panda.bits // 8)
        if self.panda.bits == 64 and count > 1 and numbers[1] >> 32:
            # No write is that long: a 32-bit program, whose second part was read as a length
            numbers = yield from pairs(4)
        data = b""
        for base, size in zip(numbers[::2], numbers[1::2]):
            size = min(size, MAX_TEXT - len(data))
            if size > 0:
                data += yield from plugins.mem.read_bytes(base, size)
        yield from self._wrote(data)

    def _wrote(self, data):
        proc = yield from plugins.OSI.get_proc()
        if proc:
            self.watch.wrote(identity(proc), data.decode("utf-8", "replace"))

    def on_exit(self, regs, proto, syscall, status):
        proc = yield from plugins.OSI.get_proc()
        messages = self.watch.exits(identity(proc), status & 0xFF) if proc else []
        if messages:
            program = yield from plugins.OSI.get_proc_exe()
        for message in messages:
            by = message.needed_by if message.needed_by != program else None
            self._record(program, message.library, needed_by=by, exit_status=status & 0xFF,
                         preload=message.exit_status != (127,) and status & 0xFF == UCLIBC_PRELOAD_STATUS)

    def on_execve_failed(self, regs, proto, syscall, filename, *args):
        name = yield from plugins.mem.read_str(filename)
        path = normpath(name) if name else ""
        if path in self.without_loader:
            self._record(path, self.without_loader[path], loader=True)

    def _record(self, program, missing, loader=False, needed_by=None, preload=False, exit_status=None):
        record = self.records.get((program, missing))
        if record:
            record["count"] += 1
        else:
            self.records[program, missing] = {
                "program": program, "missing": missing, "loader": loader, "needed_by": needed_by,
                "preload": preload, "exit_status": exit_status, "count": 1,
                "firmware": None if preload else compare(self.firmware, program, missing)}
            what = "loader" if loader else "LD_PRELOAD library" if preload else "library"
            self.logger.warning(f"{program} can't start: its {what} {missing} is missing")
        self._write_report()

    def _write_report(self):
        with open(join(self.outdir, REPORT), "w") as f:
            yaml.safe_dump({"cannot_start": list(self.records.values())}, f, sort_keys=False)
