"""
What the firmware's kernel modules were, and what became of each.

Used by the ``kmods`` plugin to write ``kernel_modules.yaml``. Everything here is
host-side: it reads command lines seen in the guest and ``.ko`` files from the
firmware's filesystem. No module code runs.
"""

import io
import os
import re
import struct
from collections import Counter
from typing import IO, List, Optional

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

# Larger files are not read
MAX_MODULE_SIZE = 64 << 20

# modprobe options that take a value as the next argument
MODPROBE_VALUE_OPTIONS = ("-C", "--config", "-d", "--dirname", "-S", "--set-version")
# modprobe options that ask for something other than loading a module
MODPROBE_NOT_A_LOAD = re.compile(
    r"-[a-zA-Z]*[rclDnV]|--(remove|show\w*|show-\w+|list|dry-run|version|resolve-alias)")

# Kernel functions a module calls to make something the firmware can use
PROVIDES = {
    "device": re.compile(
        r"misc_register|_*register_chrdev|cdev_add|cdev_device_add|_*register_blkdev"
        r"|_*tty_register_driver|uart_register_driver|_*video_register_device"
        r"|snd_card_register"),
    "proc": re.compile(
        r"_*proc_create\w*|create_proc_\w+|proc_net_(fops_)?create"),
    "netdev": re.compile(r"register_netdev(ice)?|devm_register_netdev"),
    "netlink": re.compile(r"_*netlink_kernel_create|_*genl_register_family\w*"),
}


def module_name(path: str) -> str:
    """The kernel's name for a module, from a path or a name."""
    name = os.path.basename(path)
    return name.removesuffix(".ko").replace("-", "_")


def requested_modules(argv: List[str]) -> List[str]:
    """
    The modules a command line asks to load: paths or names, as written.

    Knows ``insmod`` and ``modprobe``, also as ``busybox insmod``. Any other
    command, and a ``modprobe`` that removes or lists, gives an empty list.
    """
    args = [arg for arg in argv if arg]
    if args and os.path.basename(args[0]) in ("busybox", "toybox", "kmod"):
        args = args[1:]
    tool = os.path.basename(args[0]) if args else ""
    if tool == "insmod":
        # insmod [-options] FILE [param=value ...]
        return next(([arg] for arg in args[1:] if not arg.startswith("-")), [])
    if tool != "modprobe":
        return []
    names, load_all = [], False
    words = iter(args[1:])
    for word in words:
        if word in MODPROBE_VALUE_OPTIONS:
            next(words, None)
        elif MODPROBE_NOT_A_LOAD.fullmatch(word):
            return []
        elif word in ("-a", "--all"):
            load_all = True
        elif not word.startswith("-"):
            names.append(word)
    # Without -a, what follows the name is the module's parameters
    return names if load_all else names[:1]


def provides(stream: IO[bytes]) -> Optional[List[str]]:
    """
    What a module can add to the system, judged by the kernel functions it
    calls: any of ``device``, ``proc``, ``netdev`` and ``netlink``.

    This is a hint. A module may call such a function only for some hardware,
    or through another module. None if the file can't be read as a module.
    """
    data = stream.read(MAX_MODULE_SIZE + 1)
    if len(data) > MAX_MODULE_SIZE:
        return None
    try:
        elf = ELFFile(io.BytesIO(data))
        table = elf.get_section_by_name(".symtab")
        if table is None:
            return None
        names = elf.get_section(table["sh_link"]).data()
        order = "<" if elf.little_endian else ">"
        # Elf64_Sym: name info other shndx value size; Elf32_Sym: name value size info other shndx
        symbol, shndx = (("IBBHQQ", 3) if elf.elfclass == 64 else ("IIIBBH", 5))
        called = set()
        for fields in struct.iter_unpack(order + symbol, table.data()):
            if fields[shndx] == 0 and fields[0]:
                end = names.find(b"\0", fields[0])
                called.add(names[fields[0]:end].decode("latin-1"))
    except (ELFError, struct.error, ValueError, KeyError, IndexError, AttributeError,
            TypeError, OverflowError):
        # The file comes from the firmware, and may be damaged on purpose
        return None
    return [kind for kind, calls in PROVIDES.items()
            if any(calls.fullmatch(name) for name in called)]


class ModuleAttempts:
    """Collects load attempts during a run, and sums them up per module."""

    def __init__(self):
        self._commands = {}   # number -> (pid, argv, module as written, faked by a shim)
        self._last = {}       # pid -> numbers of its latest command
        self._loads = {}      # name -> Counter of allowed / faked / denied
        self._paths = {}      # name -> path seen
        self._count = 0

    def command(self, pid: int, argv: List[str], modules: List[str], shimmed: bool) -> None:
        """A program was started to load ``modules``."""
        # A shell looks for a program by starting it in each folder of PATH, so
        # one process can try the same command several times. Only the last can
        # have worked.
        for number in self._last.get(pid, ()):
            if self._commands[number][1] == argv:
                del self._commands[number]
        self._last[pid] = []
        for module in modules:
            self._count += 1
            self._commands[self._count] = (pid, argv, module, shimmed)
            self._last[pid].append(self._count)

    def load(self, path: Optional[str], action: str) -> None:
        """A load reached the kernel's system call."""
        name = module_name(path or "")
        self._loads.setdefault(name, Counter())[action] += 1
        if path and "/" in path:
            self._paths[name] = path

    def summary(self, find, describe) -> List[dict]:
        """
        One entry per module, in the order first seen.

        ``find(name, path)`` gives the module's path in the firmware or None,
        ``describe(path)`` what it provides.
        """
        results = {name: Counter(loads) for name, loads in self._loads.items()}
        asked = {}
        for _, _, module, shimmed in self._commands.values():
            name = module_name(module)
            asked.setdefault(name, Counter())["faked" if shimmed else "asked"] += 1
            if "/" in module:
                self._paths.setdefault(name, module)
        entries = []
        for name in dict.fromkeys([*asked, *results]):
            result = results.get(name, Counter())
            commands = asked.get(name, Counter())
            path = find(name, self._paths.get(name)) if name else None
            result["faked"] += commands["faked"]
            # The program ran for real, but never made the system call
            if commands["asked"] and name not in self._loads:
                result["not loaded" if path else "missing"] += commands["asked"]
            entries.append({
                "module": name or None,
                "path": path,
                "result": {k: v for k, v in result.items() if v},
                "provides": describe(path) if path else None,
            })
        return entries
