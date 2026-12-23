"""
plugin_manager.py - IGLOO Plugin Manager for Penguin

This module provides the IGLOOPluginManager and Plugin base class for the Penguin emulation environment.

It is responsible for:

- Discovering, loading, and unloading plugin classes.
- Managing plugin lifecycles and dependencies.
- Providing a singleton ``plugins`` object for global plugin access.
- Registering, subscribing, and publishing plugin events.
- Supporting Penguin Plugin interfaces.
- Providing utility functions for plugin name resolution and file discovery.

Arguments
---------
- ``panda``: The active emulator compatibility object.
- ``args`` (``dict``): Dictionary of arguments and configuration for plugins.

Plugin Interface
----------------
Plugins should subclass :class:`Plugin` and will be automatically discovered and managed.
Plugins can register, subscribe, and publish events using the ``plugins`` singleton::

    plugins.register(plugin_instance, "event_name")
    plugins.subscribe(other_plugin, "event_name", callback)
    plugins.publish(plugin_instance, "event_name", *args, **kwargs)

Plugins can be loaded by name or class, and arguments can be passed via the plugin manager.

Overall Purpose
---------------
The plugin manager provides a flexible, extensible, and event-driven system for managing plugins in the
Penguin emulation environment, enabling modular analysis, automation, and extension of the emulation workflow.
"""

import ast
import collections
import os
import sys
from os.path import join, isfile, basename, splitext, isdir
from contextlib import contextmanager
from penguin import getColoredLogger
import shutil
from typing import List, Dict, Union, Callable, Tuple, Optional, Any, Type, TypeVar, Iterator
import glob
import re
import importlib
import inspect
import datetime
import functools
import threading
import time

from pydantic import BaseModel, ConfigDict, ValidationError

# Forward reference for type annotations
T = TypeVar('T', bound='Plugin')
PluginManagerType = TypeVar('PluginManagerType', bound='IGLOOPluginManager')

# Longest a shutdown request waits for pending work that gave no expected duration.
SHUTDOWN_WAIT = 120.0

# Longest unload() waits for another thread to finish a plugin's uninit().
# Kept well under docker's default 60 s stop grace period, so a stuck
# uninit() leaves time for the rest of teardown before the container is killed.
UNINIT_WAIT = 30.0


# Keys of a plugin's config section that are not arguments of the plugin.
PLUGIN_CONFIG_KEYS = frozenset({"enabled", "depends_on", "description", "version"})


class PendingWork:
    """Work registered with ``begin_work``. ``done()`` releases it and is idempotent."""

    def __init__(self, release: Callable[['PendingWork'], None], description: str,
                 expected_s: Optional[float] = None) -> None:
        self.done = lambda: release(self)
        self.description = description
        #: When the work should be done (``time.monotonic()``), if it said how long it takes.
        self.due = None if expected_s is None else time.monotonic() + expected_s


def resolve_bound_method_from_class(f: Callable, manager: Any = None) -> Callable:
    """
    Resolve a method from a class given a function reference.

    :param f: The function reference to resolve.
    :type f: Callable

    :return: The resolved method or the original function if not found.
    :rtype: Callable
    """
    if hasattr(f, '__qualname__') and '.' in f.__qualname__ and not hasattr(f, '__self__'):
        class_name = f.__qualname__.split('.')[0]
        method_name = f.__qualname__.split('.')[-1]

        # Use provided manager or fall back to global singleton
        mgr = manager if manager is not None else plugins

        # Use getattr with default to avoid crashing if plugin isn't loaded yet
        instance = getattr(mgr, class_name, None)
        if instance and hasattr(instance, method_name):
            return getattr(instance, method_name)
    return f


class ArgsBox:
    __slots__ = ('args',)

    def __init__(self, args: Dict[str, Any]) -> None:
        """
        Initialize ArgsBox with a dictionary of arguments.

        :param args: Dictionary of arguments.
        :type args: Dict[str, Any]
        """
        super().__setattr__('args', args)

    def __getitem__(self, key: str) -> Any:
        return self.args[key]

    def __getattr__(self, key: str) -> Any:
        if key == 'args':
            return super().__getattribute__('args')
        try:
            return self.args[key]
        except KeyError:
            raise AttributeError(f"ArgsBox has no attribute '{key}'")

    def __setitem__(self, key: str, value: Any) -> None:
        if key == 'args':
            super().__setattr__('args', value)
        else:
            self.args[key] = value

    def __setattr__(self, key: str, value: Any) -> None:
        if key == 'args':
            super().__setattr__('args', value)
        else:
            self.args[key] = value

    def get(self, key: str, default: Any = None) -> Any:
        return self.args.get(key, default)

    def get_bool(self, key: str, default: bool = False) -> bool:
        """
        Get a boolean argument value by name.

        :param key: The argument name.
        :type key: str
        :param default: Default value if the argument is not set.
        :type default: bool

        :return: The argument value interpreted as a boolean.
        :rtype: bool
        """
        if key not in self.args:
            return default
        x = interpret_bool(self.args[key])
        if x is not None:
            return x
        raise ValueError(f"Unsupported arg type: {type(self.args[key])}")

    def __contains__(self, key: str) -> bool:
        return key in self.args

    def __repr__(self) -> str:
        return f"ArgsBox({self.args!r})"


class _TrackedArgs(dict):
    """
    Plugin arguments that remember which keys were looked up, so that
    ``load_plugin`` can report configured arguments the plugin never uses.
    Reading the dict as a whole (iterating, copying) counts as reading every key.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.keys_read = set()
        self.all_read = False

    def __getitem__(self, key):
        self.keys_read.add(key)
        return super().__getitem__(key)

    def __contains__(self, key):
        self.keys_read.add(key)
        return super().__contains__(key)

    def get(self, key, default=None):
        self.keys_read.add(key)
        return super().get(key, default)

    def __iter__(self):
        self.all_read = True
        return super().__iter__()

    def keys(self):
        self.all_read = True
        return super().keys()

    def values(self):
        self.all_read = True
        return super().values()

    def items(self):
        self.all_read = True
        return super().items()

    def copy(self):
        self.all_read = True
        return super().copy()


class PluginArgs(BaseModel):
    """
    Base class for declaring a plugin's accepted arguments.

    Declare a nested ``Args`` class inheriting from ``PluginArgs`` on a plugin to
    opt into argument validation, defaults, schema/docs generation, and the
    first-class top-level config syntax (``pluginname: {...}``). Plugins that do
    not declare ``Args`` keep the legacy behavior: any args are accepted (with a
    warning for ones the plugin never reads) and no defaults are applied.

    Example::

        class Kmods(Plugin):
            class Args(PluginArgs):
                allowlist: list[str] = []
                quiet: bool = Field(False, description="Reduce logging verbosity")
    """

    model_config = ConfigDict(extra="forbid")


class Plugin:
    """
    Base class for all IGLOO plugins.

    Plugins should inherit from this class to be managed by the plugin manager.
    Provides argument access, logging, and emulator compatibility object access.
    """

    # Opt-in argument schema. None means "legacy" (accept any args, no defaults).
    Args: Optional[Type[PluginArgs]] = None

    # Set True on a plugin whose uninit() reads what other plugins write in
    # their own uninit() (the verifier). unload_all() then unloads it after
    # every plugin without the flag, whatever the load order.
    unload_last: bool = False

    @classmethod
    def declares_args(cls) -> bool:
        """True if this class declares its own ``Args`` schema (not inherited)."""
        a = cls.__dict__.get("Args")
        return isinstance(a, type) and issubclass(a, PluginArgs)

    def __preinit__(self, plugins: 'IGLOOPluginManager', args: Dict[str, Any]) -> None:
        """
        Internal initialization method called by the plugin manager before ``__init__``.

        :param plugins: The plugin manager instance.
        :type plugins: IGLOOPluginManager
        :param args: Dictionary of arguments for this plugin.
        :type args: Dict
        """
        self.plugins = plugins
        self.panda = plugins.panda
        cls = type(self)
        if cls.declares_args():
            args_model = cls.__dict__["Args"]
            # Only feed declared fields to the (extra="forbid") model; global
            # args like outdir/conf/proj_dir must not reach it. (Unknown user-
            # supplied keys are caught earlier, at config load, via the static
            # AST check; here we just validate types/values of declared args.)
            declared = {k: v for k, v in args.items() if k in args_model.model_fields}
            try:
                validated = args_model(**declared)
            except ValidationError as e:
                from penguin.penguin_config.errors import format_validation_error
                self.logger = getColoredLogger(f"plugins.{camel_to_snake(self.name)}")
                self.logger.error(
                    "\n" + format_validation_error(
                        e, root_model=args_model,
                        header=f"Invalid arguments for plugin '{self.name}':",
                    )
                )
                sys.exit(1)
            merged = dict(args)
            merged.update(validated.model_dump())  # fill in declared defaults
            self.args = ArgsBox(merged)
            self._args_model = validated
        else:
            self.args = ArgsBox(args)
        logname = camel_to_snake(self.name)
        self.logger = getColoredLogger(f"plugins.{logname}")

    def ensure_init(self):
        """Ensure that the plugin is fully initialized before use."""
        pass

    def on_snapshot(self, tag: str) -> None:
        """Hook called after a VM snapshot is saved.

        Override to persist any host-side state that must be reproduced when
        the snapshot is later restored. No-op by default. Plugins may also
        subscribe to the Snapshot plugin's ``on_snapshot`` event instead.
        """
        pass

    def on_restore(self, tag: str) -> None:
        """Hook called after a VM snapshot is restored (or booted via -loadvm).

        Called after :meth:`load_state` has run, so any state captured at save
        time is already available. Override to rehydrate host-side state (e.g.
        re-establish bridges, replay recorded bindings) so it matches the
        restored guest. No-op by default.
        """
        pass

    def save_state(self):
        """Opt-in: return JSON-serialisable host-side state to bundle with a
        snapshot, or None to save nothing (default).

        A snapshot does not capture host-side plugin state; plugins that hold
        in-memory state needed for continuity after a cross-process restore
        should return it here. File-backed state (e.g. NVRAM's nvram_state.yaml)
        can self-heal via the statedir and need not be returned. The returned
        value is stored in the snapshot's host sidecar and handed back to
        :meth:`load_state` on restore.
        """
        return None

    def load_state(self, data) -> None:
        """Opt-in: rehydrate state previously returned by :meth:`save_state`.

        Called on restore before :meth:`on_restore`. No-op by default.
        """
        pass

    def reset_state(self) -> None:
        """Opt-in: reset host-side state to a pristine baseline.

        Reserved for fork/restore-many (restoring the same point repeatedly),
        where each restore needs a clean host-side slate (fresh counters, port
        maps, etc.). Not exercised by once-and-continue restore. No-op by
        default; this is the designed seam, not yet driven by any caller.
        """
        pass

    @property
    def name(self) -> str:
        """
        Returns the name of this plugin, which is its class name.

        :return: The class name of this plugin.
        :rtype: str
        """
        return self.__class__.__name__

    def get_arg(self, arg_name: str) -> Any:
        """
        Get an argument value by name.

        :param arg_name: The argument name.
        :type arg_name: str

        :return: The argument value or None if not set.
        :rtype: Any
        """
        if arg_name in self.args:
            return self.args[arg_name]

        return None

    def get_arg_bool(self, arg_name: str, default: bool = False) -> bool:
        """
        Returns True if the argument is set and has a truthy value.

        :param arg_name: The name of the argument to retrieve.
        :type arg_name: str

        :param default: The default value to return if the argument is not set.
        :type arg_name: bool

        :return: True if the argument exists and has a truthy value, False otherwise.
        :rtype: bool

        :raises ValueError: If the argument exists but has an unsupported type.
        """
        if arg_name not in self.args:
            return default
        if (x := interpret_bool(self.args[arg_name])) is not None:
            return x

        raise ValueError(f"Unsupported arg type: {type(self.args[arg_name])}")


class ScriptingPlugin(Plugin):
    """
    A plugin that loads and executes a Python script as its ``__init__``.

    The script will have access to ``plugins`` and ``self`` (the plugin instance).
    """
    script: str | None = None

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        import runpy
        self.script_path = self.script
        self.logger.info(f"ScriptingPlugin loading script: {self.script_path}")
        if not hasattr(self, 'args'):
            self.args = {}
        self.init_globals = {
            "plugins": self.plugins,
            "logger": self.logger,
            "panda": self.panda,
            "args": ArgsBox(self.args),
        }
        self.module = runpy.run_path(self.script_path, init_globals=self.init_globals)

    @property
    def name(self) -> str:
        """
        Returns the name of this plugin, which is its class name.

        :return: The class name of this plugin.
        :rtype: str
        """
        if hasattr(self, "script_path"):
            return basename(self.script_path).split('.')[0]
        else:
            return super().name

    def uninit(self) -> None:
        """
        Uninitialize the plugin, if needed.

        This method can be overridden by subclasses to perform cleanup.
        """
        if hasattr(self, "module") and self.module.get("uninit", None) is not None:
            self.module["uninit"]()


def interpret_bool(val: Any) -> bool:
    """
    Interpret a value as a boolean, supporting bool, str, and int types.

    :param val: The value to interpret.
    :type val: Any

    :return: The interpreted boolean value.
    :rtype: bool

    :raises ValueError: If the value has an unsupported type.
    """
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.lower() in ['true', 'y', '1']
    if isinstance(val, int):
        return val != 0


# 2. Pre-compile Regexes
RE_SNAKE_1 = re.compile(r'(.)([A-Z][a-z]+)')
RE_SNAKE_2 = re.compile(r'([a-z0-9])([A-Z])')


@functools.lru_cache(maxsize=128)
def camel_to_snake(name: str) -> str:
    """
    Convert CamelCase to snake_case.

    :param name: The CamelCase string to convert
    :type name: str

    :return: The converted snake_case string
    :rtype: str
    """
    s1 = RE_SNAKE_1.sub(r'\1_\2', name)
    return RE_SNAKE_2.sub(r'\1_\2', s1).lower()


def snake_to_camel(name: str) -> str:
    """
    Convert snake_case to CamelCase.

    :param name: The snake_case string to convert
    :type name: str

    :return: The converted CamelCase string
    :rtype: str
    """
    return ''.join(word.capitalize() for word in name.split('_'))


def gen_search_locations(plugin_name: str, proj_dir: str,
                         plugin_path: str) -> List[str]:
    """
    Generate a list of possible file paths to look for a plugin.

    :param plugin_name: The name of the plugin to search for
    :type plugin_name: str
    :param proj_dir: The project directory
    :type proj_dir: str
    :param plugin_path: The plugin path
    :type plugin_path: str

    :return: List of possible file paths to search for the plugin
    :rtype: List[str]
    """
    search_locations = [
        join(plugin_path, '**', plugin_name),
        join(plugin_path, '**', plugin_name + ".py"),
        join(proj_dir, plugin_name),
        join(proj_dir, plugin_name + ".py"),
        join(proj_dir, "plugins", plugin_name),
        join(proj_dir, "plugins", plugin_name + ".py"),
        join(proj_dir, "plugins.d", plugin_name),
        join(proj_dir, "plugins.d", plugin_name + ".py"),
    ]
    return search_locations


def _find_file(g: List[str]) -> Optional[str]:
    """Helper function to find the first matching file from a list of patterns"""
    for f in g:
        if '*' in f:
            p = glob.glob(f, recursive=True)
            if len(p) == 1:
                if isfile(p[0]) and not isdir(p[0]):
                    return p[0]
            elif len(p) > 1:
                raise ValueError(f"Multiple files found for {f}: {p}")
        else:
            if isfile(f) and not isdir(f):
                return f
    return None


class AmbiguousPluginName(ValueError):
    """A plugin name that fits more than one plugin file."""


def _other_spellings(plugin_name: str) -> List[str]:
    """The file names a plugin name can stand for, besides itself."""
    names = [plugin_name.lower(), camel_to_snake(plugin_name)]
    if '_' in plugin_name:
        names.append(snake_to_camel(plugin_name))
    return [n for n in dict.fromkeys(names) if n != plugin_name]


def find_plugin_by_name(plugin_name: str, proj_dir: str,
                        plugin_path: str) -> Tuple[str, bool]:
    """
    Find a plugin file by name, trying various naming conventions.

    A file with exactly this name wins. Otherwise the other spellings
    (``FetchWeb`` for ``fetch_web.py``) must lead to one file.

    :param plugin_name: The name of the plugin to find
    :type plugin_name: str
    :param proj_dir: The project directory
    :type proj_dir: str
    :param plugin_path: The plugin path
    :type plugin_path: str

    :return: Tuple of (file_path, is_local_plugin)
    :rtype: Tuple[str, bool]

    :raises AmbiguousPluginName: If the name fits several files
    :raises ValueError: If the plugin cannot be found
    """
    found = _find_file(gen_search_locations(plugin_name, proj_dir, plugin_path))
    if not found:
        paths = {_find_file(gen_search_locations(pn, proj_dir, plugin_path))
                 for pn in _other_spellings(plugin_name)} - {None}
        if len(paths) > 1:
            raise AmbiguousPluginName(
                f"Plugin name '{plugin_name}' fits more than one file: {', '.join(sorted(paths))}. "
                "Use the file's name without .py.")
        found = next(iter(paths), None)
    if found:
        return found, found.startswith(proj_dir)
    raise ValueError(
        f"Plugin not found: with name={plugin_name} and plugin_path={plugin_path}"
    )


def canonical_plugin_name(plugin_name: str, find: Callable[[str], Tuple[str, bool]]) -> str:
    """
    The one name that stands for every spelling of a plugin: its file's name
    without ``.py``. ``VPN``, ``vpn`` and ``actuation/vpn`` are all ``vpn``.

    A name that has no file is returned as it is, and so is a path that is the
    only way to name its file, because another file has the same name.

    :param find: Gives a name's file, see :func:`find_plugin_by_name`.
    :raises AmbiguousPluginName: If the name fits several files
    """
    try:
        path = find(plugin_name)[0]
    except AmbiguousPluginName:
        raise
    except ValueError:
        return plugin_name
    name = splitext(basename(path))[0]
    try:
        return name if find(name)[0] == path else plugin_name
    except ValueError:
        return plugin_name


def canonical_plugin_sections(sections: Dict[str, Any],
                              find: Callable[[str], Tuple[str, bool]]) -> Dict[str, Any]:
    """
    A config's ``plugins:`` section with each plugin under its canonical name.

    :raises ValueError: If two names stand for one plugin, with different settings
    """
    out, written = {}, {}
    for key, section in sections.items():
        name = canonical_plugin_name(key, find)
        if name in out and (out[name] or {}) != (section or {}):
            raise ValueError(
                f"Plugin '{name}' is configured twice, as '{written[name]}' and as '{key}'. "
                "Use one section for it.")
        out[name], written[name] = section, key
    return out


def find_local_plugins(plugin_names: List[str], proj_dir: str) -> List[str]:
    """
    Find all local plugin files for a given list of plugin names.

    :param plugin_names: List of plugin names to search for.
    :type plugin_names: List[str]
    :param proj_dir: The project directory.
    :type proj_dir: str

    :return: List of valid local file paths for the discovered plugins.
    :rtype: List[str]
    """
    local_paths = []
    for plugin_name in plugin_names:
        for pn in [plugin_name] + _other_spellings(plugin_name):
            search_locations = [
                join(proj_dir, pn),
                join(proj_dir, pn + ".py"),
                join(proj_dir, "plugins", pn),
                join(proj_dir, "plugins", pn + ".py"),
            ]
            if o := _find_file(search_locations):
                local_paths.append(o)
                break  # Found the local plugin, move to next plugin_name

    return local_paths


class _IntrospectionStub:
    """
    A recursive no-op stand-in for the plugin manager, used only while importing
    a plugin module for introspection. Class- and module-body code such as
    ``@plugins.syscalls.syscall(...)`` resolves to harmless no-ops, so the module
    imports without a live emulator/manager and we can read declared ``Args``.
    """

    def __getattr__(self, _):
        return self

    def __call__(self, *a, **k):
        # Behave as a decorator factory and a decorator: @x(...) and @x.
        if len(a) == 1 and not k and callable(a[0]):
            return a[0]
        return self

    def __getitem__(self, _):
        return self

    # Behave as an empty container too, so class-body code that does
    # ``len(plugins.x)``, ``for y in plugins.x``, ``if plugins.x`` etc. against
    # the stub gets harmless no-op results instead of a TypeError.
    def __len__(self):
        return 0

    def __iter__(self):
        return iter(())

    def __bool__(self):
        return False

    def __contains__(self, _):
        return False


@contextmanager
def _plugin_root_on_path(plugin_path: str):
    """
    Temporarily put ``plugin_path`` on ``sys.path`` so that introspection imports
    of plugins that reference sibling packages (``import hyper``, ``from apis
    import ...``) resolve the same way they do at runtime. Restores ``sys.path``
    on exit. A no-op if the path is missing or already present.
    """
    root = os.path.realpath(plugin_path) if plugin_path else None
    added = bool(root and isdir(root) and root not in sys.path)
    if added:
        sys.path.insert(0, root)
    try:
        yield
    finally:
        if added:
            try:
                sys.path.remove(root)
            except ValueError:
                pass


def _exec_plugin_module(path, singleton, panda):
    """
    Import a plugin module under a throwaway name with ``singleton`` bound as the
    ``plugins`` object (both as a module global and as ``penguin.plugins``, so
    ``from penguin import plugins`` resolves to it) and return its ``Plugin``
    subclasses WITHOUT instantiating them. Raises on import failure.
    """
    import penguin  # lazy to avoid an import cycle

    realpath = os.path.realpath(path)
    spec = importlib.util.spec_from_file_location("plugin_introspect", realpath)
    if spec is None:
        raise ValueError(f"Unable to load {path}")
    module = importlib.util.module_from_spec(spec)
    module.__dict__.update({
        "plugins": singleton,
        "logger": getColoredLogger("plugins.introspect"),
        "panda": panda,
        "args": ArgsBox({}),
    })
    saved = getattr(penguin, "plugins", None)
    penguin.plugins = singleton
    try:
        spec.loader.exec_module(module)
    finally:
        penguin.plugins = saved
    out = []
    for name, cls in inspect.getmembers(module, inspect.isclass):
        if issubclass(cls, Plugin) and cls is not Plugin and cls is not ScriptingPlugin:
            out.append((name, cls))
    return tuple(out)


@functools.lru_cache(maxsize=None)
def _import_plugin_classes(path: str) -> Tuple[Tuple[str, type], ...]:
    """
    Import a plugin module for introspection with the ``plugins`` singleton
    neutralized by a no-op stub, so plugins that wire callbacks in their
    class/module body still import cleanly without a live emulator/manager.

    Cached by real path. This is the standalone path (CLI ``penguin schema``,
    config-load first-class detection); plugins whose import needs real runtime
    state (e.g. ``hyper.consts`` calling ``plugins.kffi.get_enum_dict``) will
    raise here. Inside a live run, use :func:`_import_plugin_classes_live`.
    """
    return _exec_plugin_module(path, _IntrospectionStub(), None)


def _import_plugin_classes_live(path, manager, panda):
    """
    Like :func:`_import_plugin_classes` but binds the real ``manager`` and
    ``panda`` during import, so plugins that read live runtime state at import
    time (kernel-FFI enums, etc.) resolve. Not cached (manager/panda are
    process state). Used by introspection that runs inside a real penguin
    process, e.g. the docgen plugin.
    """
    return _exec_plugin_module(path, manager, panda)


def plugin_declared_arg_fields(name: str, proj_dir: str,
                               plugin_path: str) -> Optional[set]:
    """
    Statically determine whether plugin ``name`` declares an ``Args`` schema, and
    if so the set of field names it declares — **without importing the module**.

    Parses the plugin file with ``ast`` and looks for a nested
    ``class Args(PluginArgs)``. Returns the declared field names (possibly empty)
    if found, else ``None``. Because it never executes plugin code, it is safe to
    call during config load in the run's own process (unlike importing, which
    drags in sibling/third-party modules — see ``_exec_plugin_module``).
    """
    try:
        path, _ = find_plugin_by_name(name, proj_dir, plugin_path)
    except ValueError:
        return None
    try:
        with open(path, "r") as f:
            tree = ast.parse(f.read(), filename=path)
    except (OSError, SyntaxError):
        return None
    for node in ast.walk(tree):
        if not (isinstance(node, ast.ClassDef) and node.name == "Args"):
            continue
        declares = any(
            (isinstance(b, ast.Name) and b.id == "PluginArgs")
            or (isinstance(b, ast.Attribute) and b.attr == "PluginArgs")
            for b in node.bases
        )
        if not declares:
            continue
        fields = set()
        for stmt in node.body:
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                fields.add(stmt.target.id)
            elif isinstance(stmt, ast.Assign):
                fields.update(t.id for t in stmt.targets if isinstance(t, ast.Name))
        # model_config / dunders are pydantic machinery, not user-facing fields.
        return {f for f in fields if f != "model_config" and not f.startswith("_")}
    return None


def _names_in_source(path: str) -> Tuple[set, set]:
    """
    Names a plugin file could read an argument by, found with ``ast``.

    :return: ``(mentioned, arguments)``: every string constant and attribute
        name in the file, and the constant names passed to ``get_arg`` /
        ``get_arg_bool``. Both empty if the file cannot be parsed.
    """
    try:
        with open(path, "r") as f:
            tree = ast.parse(f.read(), filename=path)
    except (OSError, SyntaxError, UnicodeDecodeError):
        return set(), set()
    mentioned, arguments = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            mentioned.add(node.value)
        elif isinstance(node, ast.Attribute):
            mentioned.add(node.attr)
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("get_arg", "get_arg_bool") and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)):
            arguments.add(node.args[0].value)
    return mentioned, arguments


# A statically-extracted plugin argument. ``default`` is one of:
#   None                      -> required (no default), or default unknown
#   ("literal", value)        -> a literal default we could evaluate (e.g. 3, [], False)
#   ("src", "source text")    -> a non-literal default, kept as source (e.g. a factory)
# ``required`` is True when the field has no usable default. ``type`` is the
# annotation rendered back to source (e.g. "Optional[List[str]]"), or None.
ArgSpec = collections.namedtuple("ArgSpec", "name type default required description")


def _ast_field_default(node):
    """Classify a default-value AST node into the ``ArgSpec.default`` form."""
    try:
        return ("literal", ast.literal_eval(node))
    except (ValueError, SyntaxError, TypeError):
        return ("src", ast.unparse(node))


def _ast_is_field_call(node) -> bool:
    """True if ``node`` is a pydantic ``Field(...)`` call (``Field`` or ``x.Field``)."""
    return isinstance(node, ast.Call) and (
        (isinstance(node.func, ast.Name) and node.func.id == "Field")
        or (isinstance(node.func, ast.Attribute) and node.func.attr == "Field")
    )


def _ast_parse_field_call(call):
    """
    Extract ``(default, required, description)`` from a ``Field(...)`` call node.

    Mirrors pydantic's rules closely enough for docs: a positional first arg or a
    ``default=`` keyword sets the default (``...`` means required); ``default_factory``
    means not-required with a non-literal default; a bare ``Field()`` is required.
    """
    default = None
    required = False
    description = None
    has_default = has_factory = False

    if call.args:  # Field(<default>, ...)
        default_node = call.args[0]
        has_default = True
    else:
        default_node = None
    for kw in call.keywords:
        if kw.arg == "default":
            default_node = kw.value
            has_default = True
        elif kw.arg == "default_factory":
            has_factory = True
            factory_node = kw.value
        elif kw.arg == "description" and isinstance(kw.value, ast.Constant) \
                and isinstance(kw.value.value, str):
            description = kw.value.value

    if has_default:
        if isinstance(default_node, ast.Constant) and default_node.value is Ellipsis:
            required = True
        else:
            default = _ast_field_default(default_node)
    elif has_factory:
        # Not required; the value comes from a factory we can't evaluate statically.
        default = ("src", f"{ast.unparse(factory_node)}()")
    else:
        required = True  # bare Field() with no default is required
    return default, required, description


def _ast_arg_specs_from_classdef(node) -> List[ArgSpec]:
    """Build the list of :data:`ArgSpec` for an ``class Args(PluginArgs)`` node."""
    specs = []
    for stmt in node.body:
        if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            name = stmt.target.id
            annotation = stmt.annotation
            value = stmt.value
        elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 \
                and isinstance(stmt.targets[0], ast.Name):
            name = stmt.targets[0].id
            annotation = None
            value = stmt.value
        else:
            continue
        if name == "model_config" or name.startswith("_"):
            continue

        type_str = ast.unparse(annotation) if annotation is not None else None
        default = None
        required = False
        description = None
        if value is None:
            required = True  # annotation-only (`x: int`) -> required
        elif _ast_is_field_call(value):
            default, required, description = _ast_parse_field_call(value)
        elif isinstance(value, ast.Constant) and value.value is Ellipsis:
            required = True
        else:
            default = _ast_field_default(value)
        specs.append(ArgSpec(name, type_str, default, required, description))
    return specs


def _ast_find_args_classdef(tree):
    """Return the first ``class Args(PluginArgs)`` ClassDef node in ``tree``, or None."""
    for node in ast.walk(tree):
        if not (isinstance(node, ast.ClassDef) and node.name == "Args"):
            continue
        if any(
            (isinstance(b, ast.Name) and b.id == "PluginArgs")
            or (isinstance(b, ast.Attribute) and b.attr == "PluginArgs")
            for b in node.bases
        ):
            return node
    return None


def plugin_declared_arg_specs(name: str, proj_dir: str,
                              plugin_path: str) -> Optional[List[ArgSpec]]:
    """
    Return the declared :data:`ArgSpec`s for plugin ``name`` via ``ast``, without
    importing it — the rich counterpart to :func:`plugin_declared_arg_fields`.

    Returns the (possibly empty) spec list if the plugin declares an ``Args``
    schema, else ``None`` (plugin not found, unparseable, or no ``Args``).
    """
    try:
        path, _ = find_plugin_by_name(name, proj_dir, plugin_path)
    except ValueError:
        return None
    try:
        with open(path, "r") as f:
            tree = ast.parse(f.read(), filename=path)
    except (OSError, SyntaxError):
        return None
    node = _ast_find_args_classdef(tree)
    return _ast_arg_specs_from_classdef(node) if node is not None else None


def discover_declaring_plugins_static(plugin_path: str
                                      ) -> Tuple[List[Tuple[str, List[ArgSpec]]], List[str]]:
    """
    Like :func:`discover_declaring_plugins`, but reads each plugin's declared
    ``Args`` via ``ast`` **without importing** — so runtime-dependent plugins
    (kernel-FFI enums, sibling imports, a live emulator) are covered too, exactly
    as config-load arg validation already does.

    :return: ``(found, skipped)`` where ``found`` is a sorted list of
        ``(config_name, [ArgSpec])`` and ``skipped`` lists files that failed to
        parse. Lower-fidelity than the imported model (types/defaults are rendered
        from source, not pydantic), but complete without a runtime.
    """
    found: List[Tuple[str, List[ArgSpec]]] = []
    skipped: List[str] = []
    for path in sorted(glob.glob(join(plugin_path, "**", "*.py"), recursive=True)):
        if "__pycache__" in path or basename(path).startswith("_"):
            continue
        try:
            with open(path, "r") as f:
                tree = ast.parse(f.read(), filename=path)
        except (OSError, SyntaxError):
            skipped.append(path)
            continue
        args_node = _ast_find_args_classdef(tree)
        if args_node is not None:
            found.append((splitext(basename(path))[0], _ast_arg_specs_from_classdef(args_node)))
    # De-dup by config name (first wins) and sort for stable output.
    seen = set()
    deduped = []
    for name, specs in sorted(found, key=lambda x: x[0]):
        if name in seen:
            continue
        seen.add(name)
        deduped.append((name, specs))
    return deduped, sorted(skipped)


def get_plugin_class(name: str, proj_dir: str, plugin_path: str) -> Optional[type]:
    """
    Resolve a plugin name to its ``Plugin`` subclass without instantiating it,
    or None if it cannot be discovered/imported. Best effort and side-effect
    tolerant: any failure returns None so callers never regress config load.
    """
    try:
        path, _ = find_plugin_by_name(name, proj_dir, plugin_path)
    except ValueError:
        return None
    try:
        with _plugin_root_on_path(plugin_path):
            classes = _import_plugin_classes(path)
    except Exception:
        return None
    # Prefer a class whose name matches the requested plugin; else the first.
    for cname, cls in classes:
        if cname.lower() == name.lower() or camel_to_snake(cname) == name.lower():
            return cls
    return classes[0][1] if classes else None


def get_plugin_args_model(name: str, proj_dir: str, plugin_path: str) -> Optional[Type[PluginArgs]]:
    """
    Return the declared ``Args`` model for plugin ``name``, or None if the plugin
    can't be found, can't be imported, or doesn't declare an ``Args`` schema.
    """
    cls = get_plugin_class(name, proj_dir, plugin_path)
    if cls is not None and cls.declares_args():
        return cls.__dict__["Args"]
    return None


def discover_declaring_plugins(plugin_path: str, manager=None, panda=None
                               ) -> Tuple[List[Tuple[str, Type[PluginArgs]]], List[str]]:
    """
    Walk ``plugin_path`` and return every plugin that declares an ``Args`` schema.

    :param manager: If given (the live ``plugins`` singleton from inside a real
        penguin process), imports run with the real runtime bound instead of the
        no-op stub, so plugins that read runtime state at import time (kernel-FFI
        enums via ``plugins.kffi``, etc.) resolve and aren't skipped. Pass it
        from the docgen plugin for full coverage; omit it for best-effort
        standalone enumeration.
    :param panda: The live emulator/panda object to bind alongside ``manager``.

    :return: ``(found, skipped)`` where ``found`` is a sorted list of
        ``(config_name, args_model)`` (``config_name`` is the file stem users put
        in ``plugins:``) and ``skipped`` is a sorted list of files that could not
        be imported. With ``manager`` unset, many runtime-dependent plugins land
        in ``skipped``.
    """
    found: List[Tuple[str, Type[PluginArgs]]] = []
    skipped: List[str] = []
    with _plugin_root_on_path(plugin_path):
        for path in sorted(glob.glob(join(plugin_path, "**", "*.py"), recursive=True)):
            if "__pycache__" in path or basename(path).startswith("_"):
                continue
            try:
                if manager is not None:
                    classes = _import_plugin_classes_live(path, manager, panda)
                else:
                    classes = _import_plugin_classes(path)
            except Exception:
                skipped.append(path)
                continue
            stem = splitext(basename(path))[0]
            for _cname, cls in classes:
                if cls.declares_args():
                    found.append((stem, cls.__dict__["Args"]))
    # De-dup by config name (first wins) and sort for stable output.
    seen = set()
    deduped = []
    for name, model in sorted(found, key=lambda x: x[0]):
        if name in seen:
            continue
        seen.add(name)
        deduped.append((name, model))
    return deduped, sorted(skipped)


class IGLOOPluginManager:
    """
    Singleton class that manages the loading, unloading, and interaction with plugins.

    Provides event registration, subscription, publishing, and plugin lifecycle management.
    """
    plugin_cbs: Dict[Plugin, Dict[str, List[Callable]]]
    registered_cbs: Dict[Tuple[Plugin, str], Callable]
    aliases: Dict[str, str]
    plugins: Dict[str, Plugin]

    def __new__(cls) -> 'IGLOOPluginManager':
        """
        Singleton pattern implementation.

        :return: The singleton instance of IGLOOPluginManager.
        :rtype: IGLOOPluginManager
        """
        if not hasattr(cls, 'instance'):
            cls.instance = super(IGLOOPluginManager, cls).__new__(cls)
        return cls.instance

    def initialize(self, panda: Any, args: Dict[str, Any]) -> None:
        """
        Initialize the plugin manager with an emulator compatibility object and arguments.

        :param panda: Emulator compatibility object exposed to plugins as self.panda.
        :type panda: Any
        :param args: Dictionary of arguments.
        :type args: Dict[str, Any]
        """
        self.panda = panda
        self.args = args
        self.logger = getColoredLogger("penguin.plugin_manger")

        self.plugin_cbs: Dict[Plugin, Dict[str, List[Callable]]] = {}
        self.registered_cbs: Dict[Tuple[Plugin, str], Callable] = {}
        self.aliases: Dict[str, str] = {}
        self.plugins: Dict[str, Plugin] = {}
        self._plugin_name_map: Dict[str, Plugin] = {}  # Lowercase name -> instance
        self._found: Dict[str, Tuple[str, bool]] = {}  # Name -> find_plugin_by_name()
        self._loaded_files: Dict[str, List[str]] = {}  # File -> names of its plugins
        self._told_disabled: set = set()  # (file that asked, plugin) already reported
        self._work_lock = threading.Lock()
        # Guards the once-only uninit in unload().
        self._uninit_lock = threading.Lock()
        # unload_all(): the final drain of guest-buffered records, once
        self._drain_lock = threading.Lock()
        self._drain_thread: Optional[int] = None
        self._drained = False
        self._pending_work: List[PendingWork] = []
        self._shutdown_thread: Optional[threading.Thread] = None
        #: Name of the plugin whose :meth:`request_shutdown` ends the run, if any.
        self.shutdown_requested_by: Optional[str] = None
        #: Why it asked.
        self.shutdown_reason: Optional[str] = None

    def load(self, pluginclasses: Union[Type[T], List[Type[T]], Tuple[str, List[str]]],
             args: Dict[str, Any] = None) -> None:
        """
        Load one or more plugin classes.

        :param pluginclasses: Plugin class(es) or (file, classnames) tuple.
        :type pluginclasses: Union[Type[T], List[Type[T]], Tuple[str, List[str]]]
        :param args: Arguments to pass to the plugins.
        :type args: Dict[str, Any], optional
        """
        if args is None:
            args = {}

        pluginpath = None
        if isinstance(pluginclasses, tuple):
            # Tuple: use self.load_plugin_class to load the requested classes from
            # the provided file
            pluginpath, clsnames = pluginclasses
            pluginclasses = self.load_plugin_class(pluginpath, clsnames)

        elif not isinstance(pluginclasses, list):
            # Single element: make it a list with one item
            pluginclasses = [pluginclasses]

        # This is a little tricky - we can't just instantiate
        # an instance of the object- it may use self.get_arg
        # in its init method. To allow this behavior, we create
        # the object, use the __preinit__ function defined above
        # and then ultimately call the __init__ method
        # See https://stackoverflow.com/a/6384982/2796854

        for pluginclass in pluginclasses:
            # If Plugin is in scope it should not be treated as a plugin
            if pluginclass is Plugin:
                continue
            elif isinstance(pluginclass, Plugin) or issubclass(pluginclass, Plugin):
                pass
            else:
                continue

            name = pluginclass.__name__

            self.plugins[name] = pluginclass.__new__(pluginclass)
            self.plugins[name].__preinit__(self, args)
            num_args = len(
                inspect.signature(
                    self.plugins[name].__init__).parameters)
            if num_args == 1:
                self.plugins[name].__init__(self.panda)
            else:
                self.plugins[name].__init__()
            self.plugins[name].load_time = datetime.datetime.now()
            # Update fast lookup map
            self._plugin_name_map[name.lower()] = self.plugins[name]
            # 5. Pre-cache attributes during load
            if not hasattr(self, name):
                setattr(self, name, self.plugins[name])
            if not hasattr(self, name.lower()):
                setattr(self, name.lower(), self.plugins[name])

    def _find(self, plugin_name: str) -> Tuple[str, bool]:
        """find_plugin_by_name() for this run. Remembers what it found."""
        if plugin_name not in self._found:
            self._found[plugin_name] = find_plugin_by_name(
                plugin_name, self.args["proj_dir"], self.args["plugin_path"])
        return self._found[plugin_name]

    def _resolve(self, plugin_name: str) -> Tuple[str, Dict[str, Any]]:
        """
        A plugin's canonical name and its config section, for any spelling.
        Every lookup by name goes through here or :meth:`get_plugin_by_name`.
        """
        name = canonical_plugin_name(plugin_name, self._find)
        sections = canonical_plugin_sections(self.args["plugins"], self._find)
        return name, sections.get(name) or {}

    def load_plugin(self, plugin_name: str, extra_args: Dict[str, Any] = None) -> None:
        """
        Load a plugin by name, unless it is loaded or the config disables it.

        :param plugin_name: Name of the plugin to load, in any spelling.
        :type plugin_name: str

        :raises ValueError: If plugin loading fails.
        """
        if self.get_plugin_by_name(plugin_name):
            return

        plugin_name, plugin_args = self._resolve(plugin_name)
        if plugin_args.get("enabled", True) is False:
            self.logger.debug(f"Plugin {plugin_name} is disabled")
            return

        path, local_plugin = self._find(plugin_name)
        if path in self._loaded_files:
            return  # several plugins, none with the name of the file
        self.logger.debug(f"Loading plugin: {plugin_name}")
        if not local_plugin:
            self._warn_shadowed(path)

        args = dict(self.args)
        supplied = []

        for k, v in plugin_args.items():
            # Extend the args with everything from the config that isn't in our
            # special args
            if k in ["enabled"]:
                continue
            if k in args.keys():
                if args[k] != v:
                    raise ValueError(
                        f"Config for {plugin_name} overwrites argument {k} {args[k]} -> {v}")
                continue
            self.logger.debug(f"Setting {plugin_name} arg: {k} to {v}")
            args[k] = v
            supplied.append(k)
        if extra_args:
            for k, v in extra_args.items():
                if k in args.keys():
                    if args[k] != v:
                        self.logger.error(
                            f"Extra arg for {plugin_name} overwrites argument {k} {args[k]} -> {v}")
                    continue
                self.logger.debug(f"Setting extra arg for {plugin_name}: {k} to {v}")
                args[k] = v
        args = _TrackedArgs(args)
        try:
            plugins_loaded = self.load_all(path, args)
        except SyntaxError as e:
            self.logger.error(f"Syntax error loading pyplugin: {e}")
            raise ValueError(f"Failed to load plugin: {plugin_name}") from e
        if len(plugins_loaded) == 0:
            with open(join(self.args["outdir"], "plugin_errors.txt"), "a") as f:
                f.write(f"Failed to load plugin: {plugin_name}")
            raise ValueError(f"Failed to load plugin: {plugin_name}")
        self._loaded_files[path] = plugins_loaded
        self._warn_unused_args(plugin_name, path, supplied, args, plugins_loaded)
        if len(plugins_loaded) == 1:
            # If the plugin name is different from the file name, add an alias
            loaded_plugin_name = plugins_loaded[0]
            base_fname = splitext(basename(path))[0]
            if base_fname != loaded_plugin_name:
                self.aliases[base_fname] = loaded_plugin_name
        if local_plugin:
            shutil.copy2(path, self.args["outdir"])

    def _warn_unused_args(self, plugin_name: str, path: str, supplied: List[str],
                          args: _TrackedArgs, loaded: List[str]) -> None:
        """
        Warn about configured arguments a plugin without an ``Args`` schema
        does not use, which are usually misspelt.

        An argument counts as used if the plugin read it while loading, or if
        its name appears in the plugin's source, as it may be read later (in a
        hook, say). For plugins that declare ``Args``, config validation has
        already rejected unknown arguments.
        """
        unread = [k for k in supplied
                  if k not in args.keys_read and k not in PLUGIN_CONFIG_KEYS]
        if not unread or args.all_read:
            return
        classes = [type(self.plugins[n]) for n in loaded if n in self.plugins]
        if any(cls.declares_args() for cls in classes):
            return
        # The plugin's own file, and those of any base classes it imports.
        paths = {path}
        for base in {b for cls in classes for b in cls.__mro__} - {object, Plugin, ScriptingPlugin}:
            base_path = getattr(sys.modules.get(base.__module__), "__file__", None)
            if base_path:
                paths.add(base_path)
        mentioned, arguments = set(), set()
        for p in paths:
            m, a = _names_in_source(p)
            mentioned |= m
            arguments |= a
        unused = sorted(str(k) for k in unread if k not in mentioned)
        if not unused:
            return
        # Arguments every plugin gets are not ones to set in the config.
        reads = ", ".join(sorted(arguments - self.args.keys())) or "(none found)"
        self.logger.warning(
            f"Plugin '{plugin_name}' does not use argument(s): {', '.join(unused)}. "
            f"They have no effect. Arguments it reads: {reads}.")

    def _warn_shadowed(self, path: str) -> None:
        """Warn about a project plugin that a built-in one of the same name hides."""
        name = splitext(basename(path))[0]
        own = _find_file([p for p in gen_search_locations(name, self.args["proj_dir"], "")
                          if p.startswith(join(self.args["proj_dir"], "")) and p.endswith(".py")])
        if own:
            self.logger.warning(f"Using the built-in plugin '{name}', not {own}. "
                                "If that file is a plugin, rename it.")

    def load_plugins(self, conf_plugins: List[str]) -> None:
        """
        Load the plugins named in the config.

        :param conf_plugins: List of plugin names to load.
        :type conf_plugins: List[str]
        """
        for plugin in conf_plugins:
            loaded = self.get_plugin_by_name(plugin)
            if loaded is None:
                self.load_plugin(plugin)
                continue
            # A plugin's class can have another name than its file. An entry
            # under the class name, or for another file, is not its section.
            section = self._resolve(plugin)[1]
            try:
                entry_path = self._find(plugin)[0]
            except ValueError:
                entry_path = None
            for path, classes in self._loaded_files.items():
                if type(loaded).__name__ in classes and path != entry_path and (section or entry_path):
                    self.logger.warning(
                        f"'{plugin}' in the config has no effect: a plugin with that name is already "
                        f"loaded from {path}. It is configured as '{splitext(basename(path))[0]}'.")

    def get_plugin_by_name(self, plugin_name: str) -> Union[Plugin, None]:
        """
        Retrieve a loaded plugin by name, in any spelling.

        :param plugin_name: Name of the plugin.
        :type plugin_name: str

        :return: The plugin instance if found, else None.
        :rtype: Plugin or None
        """
        # Resolve alias if present
        if plugin_name in self.aliases:
            plugin_name = self.aliases[plugin_name]
        # Fast lookup using lowercased name
        plugin = self._plugin_name_map.get(plugin_name.lower(), None)
        if plugin is not None or not self._loaded_files:
            return plugin
        # Another spelling, or a file with several plugins
        try:
            path = self._find(plugin_name)[0]
        except ValueError:
            return None
        classes = self._loaded_files.get(path, [])
        if len(classes) > 1:
            own = splitext(basename(path))[0].replace("_", "").lower()
            classes = [c for c in classes if c.replace("_", "").lower() == own]
        return self._plugin_name_map.get(classes[0].lower()) if classes else None

    def _report_missing(self, plugin_name: str) -> None:
        """Say why a plugin that another one asked for is None."""
        name, section = self._resolve(plugin_name)
        path = None if section.get("enabled", True) is False else self._find(name)[0]
        if path in self._loaded_files:
            raise AmbiguousPluginName(
                f"{path} has several plugins: {', '.join(self._loaded_files[path])}. "
                f"Use one of these names instead of '{plugin_name}'.")
        # Who asked: the innermost plugin file on the stack
        roots = tuple(join(d, "") for d in (self.args["plugin_path"], self.args["proj_dir"]) if d)
        frame, asker = sys._getframe(1), "Penguin"
        while frame:
            if frame.f_code.co_filename.startswith(roots):
                asker = basename(frame.f_code.co_filename)
                break
            frame = frame.f_back
        if (asker, name) not in self._told_disabled:
            self._told_disabled.add((asker, name))
            self.logger.warning(
                f"{asker} asks for plugin '{name}', which the config disables, so it runs without it. "
                f"If that fails, enable '{name}' or disable what uses it too.")

    def __contains__(self, plugin: str) -> bool:
        """
        Check if a plugin is loaded by name.

        :param plugin: Plugin name.
        :type plugin: str

        :return: True if loaded, False otherwise.
        :rtype: bool
        """
        return self.get_plugin_by_name(plugin) is not None

    def __getitem__(self, plugin: str) -> Plugin:
        """
        Get a plugin by name, loading it if necessary.

        :param plugin: Plugin name, in any spelling.
        :type plugin: str

        :return: The plugin instance, or None if the config disables it.
        :rtype: Plugin or None
        """
        if not self.get_plugin_by_name(plugin):
            self.load_plugin(plugin)
        found = self.get_plugin_by_name(plugin)
        if found is None:
            self._report_missing(plugin)
        return found

    def __getattr__(self, plugin: str) -> Plugin:
        """
        Attribute access for plugins by name or class name.

        :param plugin: Plugin name or class name.
        :type plugin: str

        :return: The plugin instance.
        :rtype: Plugin
        """
        # First try by plugin name (existing behavior)
        p = self.get_plugin_by_name(plugin)
        if p:
            setattr(self, plugin, p)
            return p
        try:
            self.load_plugin(plugin)
            p = self.get_plugin_by_name(plugin)
            if p:
                setattr(self, plugin, p)
                return p
        except ValueError:
            pass

        # Then try by class name - search through all plugins
        for plugin_name, plugin_instance in self.plugins.items():
            if plugin_instance.__class__.__name__ == plugin:
                return plugin_instance

        # If not found by either method, try to load it
        return self[plugin]

    def load_all(self, plugin_file: str,
                 args: Optional[Dict[str, Any]] = None) -> List[str]:
        """
        Load all Plugin classes from a Python file. If no Plugin classes are found, load as ScriptingPlugin.

        :param plugin_file: Path to the Python file.
        :type plugin_file: str
        :param args: Arguments to pass to the Plugin.
        :type args: Optional[Dict[str, Any]]

        :return: List of Plugin class names loaded from the file.
        :rtype: List[str]

        :raises ValueError: If the plugin file cannot be loaded.
        """
        spec = importlib.util.spec_from_file_location(
            "plugin_file", plugin_file)
        if spec is None:
            # Likely an invalid path
            raise ValueError(f"Unable to load {plugin_file}")

        module = importlib.util.module_from_spec(spec)
        # Prepare a logger for the script/module
        script_logger = getColoredLogger(f"plugins.{camel_to_snake(basename(plugin_file).split('.')[0])}")
        module.__dict__.update({
            "plugins": self,
            "logger": script_logger,
            "panda": self.panda,
            "args": ArgsBox(args or {}),
        })
        spec.loader.exec_module(module)

        names = []
        plugin_classes = []
        for name, cls in inspect.getmembers(
                module, lambda x: inspect.isclass(x)):
            if not issubclass(cls, Plugin) or cls == Plugin:
                continue
            # Imported base classes (e.g. InitPlugin) are not plugins of this file
            if cls.__name__ == "InitPlugin" and cls.__module__ == "penguin.init_plugin":
                continue
            plugin_classes.append((name, cls))

        if not plugin_classes:
            # No Plugin classes found, load as ScriptingPlugin
            name = basename(plugin_file).split('.')[0]
            DynamicScriptingPlugin = type(
                name,
                (ScriptingPlugin,),
                {"script": plugin_file}
            )
            plugin_classes.append((name, DynamicScriptingPlugin))

        for name, cls in plugin_classes:
            cls.__name__ = name
            self.load(cls, args)
            names.append(name)

            # Create alias from class name to plugin instance for method
            # resolution
            if name in self.plugins:
                class_name = cls.__name__
                plugin_instance_name = name
                if class_name != plugin_instance_name:
                    self.aliases[class_name] = plugin_instance_name
                # Update fast lookup map for alias
                self._plugin_name_map[class_name.lower()] = self.plugins[name]
        return names

    def unload(self, pluginclass: Union[Type[Plugin], str]) -> None:
        """
        Unload a plugin by class or name.

        :param pluginclass: Plugin class or name.
        :type pluginclass: Union[Type[Plugin], str]

        :raises ValueError: If the argument is not a loaded plugin.
        """
        if isinstance(pluginclass, str) and pluginclass in self.plugins:
            pluginclass = self.plugins[pluginclass]

        if not issubclass(type(pluginclass), Plugin):
            raise ValueError(
                f"Unload expects a name of a loaded pyplugin or a Plugin instance. Got {pluginclass} with plugin list: {self.plugins}")

        # Call uninit method if it's present, at most once per plugin. A run
        # reaches unload_all() from several places (the timeout thread or
        # SIGUSR1 handler, PANDA's pre-shutdown callback, and the run loop's
        # finally), and plugin uninit() is not written to run twice. Because
        # only the first call counts, unload_all() orders plugins that read
        # other plugins' final output (unload_last) after everything else.
        #
        # A caller that finds another thread still inside this plugin's
        # uninit() waits for it to finish (bounded by UNINIT_WAIT) instead of
        # moving on, so a second concurrent unload_all() cannot reach an
        # unload_last plugin before every other plugin's final files exist.
        # A re-entrant call from the thread running the uninit() returns at
        # once, as waiting on itself would only time out.
        with self._uninit_lock:
            done = getattr(pluginclass, "_penguin_uninit_done", None)
            if done is None:
                done = threading.Event()
                pluginclass._penguin_uninit_done = done
                pluginclass._penguin_uninit_thread = threading.get_ident()
                owner = True
            else:
                owner = False
        if not owner:
            if pluginclass._penguin_uninit_thread != threading.get_ident() \
                    and not done.wait(UNINIT_WAIT):
                self.logger.warning(
                    f"{type(pluginclass).__name__}.uninit() still running after "
                    f"{UNINIT_WAIT:.0f}s in another thread; continuing without it")
            return
        try:
            if callable(getattr(pluginclass, "uninit", None)):
                pluginclass.uninit()
        finally:
            done.set()

    def unload_all(self) -> None:
        """
        Unload all loaded plugins in reverse order of load time, except that
        plugins with ``unload_last`` set go after all the others.

        Each plugin's uninit() runs only on the first call (see unload()), so
        that call must already have every other plugin's final files in place
        when the verifier evaluates: health_final.yaml, the final
        pseudofiles_failures.yaml, netbinds_lifecycle.csv and the db logger's
        last flush are all written in uninit().

        A plugin whose uninit() raises is logged and the others still unload:
        one failure must not cost every later plugin its final files, nor
        stop the caller from ending the run.
        """
        by_load = sorted(self.plugins.values(), key=lambda p: p.load_time, reverse=True)
        ordered = ([p for p in by_load if not getattr(type(p), "unload_last", False)]
                   + [p for p in by_load if getattr(type(p), "unload_last", False)])
        # Publishers of guest-buffered records (drain_before_unload) hand them
        # over before any subscriber's uninit. Only the first caller drains:
        # a later call (the run loop's finally) may come when guest memory
        # is gone. A caller on another thread waits for that drain, at most
        # UNINIT_WAIT, then unloads as before (waiting for each uninit, see
        # unload()). Only a re-entrant call from inside a drain returns at
        # once: unloading there would close subscribers before the drain
        # delivered to them.
        if self._drain_thread == threading.get_ident():
            return
        if not self._drain_lock.acquire(timeout=UNINIT_WAIT):
            self.logger.warning(f"the final drain is still running after {UNINIT_WAIT:.0f}s in "
                                "another thread; unloading without waiting for it")
        else:
            try:
                self._final_drain(ordered)
            finally:
                self._drain_lock.release()
        for plugin in ordered:
            try:
                self.unload(plugin)
            except Exception as e:
                self.logger.exception(
                    f"{type(plugin).__name__}.uninit() failed, unloading the other plugins: {e!r}")

    def _final_drain(self, ordered: List[Plugin]) -> None:
        """unload_all(), with _drain_lock: each drain_before_unload, once."""
        if self._drained:
            return
        self._drain_thread = threading.get_ident()
        try:
            for plugin in ordered:
                if callable(getattr(type(plugin), "drain_before_unload", None)):
                    try:
                        plugin.drain_before_unload()
                    except Exception as e:
                        self.logger.exception(f"{type(plugin).__name__} final drain failed: {e!r}")
        finally:
            self._drain_thread = None
            self._drained = True

    def begin_work(self, description: str, expected_s: Optional[float] = None) -> PendingWork:
        """Register work a shutdown request waits for. Call ``done()`` on the handle when it ends.

        :param expected_s: How long the work may take from now, in seconds. Pass it when
            that can exceed :data:`SHUTDOWN_WAIT`, so a shutdown request waits long enough.
        """
        work = PendingWork(self._release_work, description, expected_s)
        with self._work_lock:
            self._pending_work.append(work)
        return work

    def _release_work(self, work: PendingWork) -> None:
        with self._work_lock:
            if work in self._pending_work:
                self._pending_work.remove(work)

    def request_shutdown(self, requester: Any, reason: str) -> None:
        """End the run once no pending work is left, waiting at most :data:`SHUTDOWN_WAIT`,
        or longer if work pending now said (``expected_s``) that it takes longer.

        Use instead of ``panda.end_analysis()``. Returns immediately; the first request wins.
        """
        with self._work_lock:
            if self._shutdown_thread is not None:
                return
            self._shutdown_thread = threading.Thread(target=self._run_shutdown, daemon=True)
            self.shutdown_requested_by = str(getattr(requester, 'name', requester))
            self.shutdown_reason = reason
        self.logger.info(f"{getattr(requester, 'name', requester)} requested shutdown: {reason}")
        self._shutdown_thread.start()

    def _run_shutdown(self) -> None:
        """Wait for pending work, then end the run."""
        # Computed once: work that starts later must not keep putting off the end.
        with self._work_lock:
            pending = list(self._pending_work)
        deadline = max([time.monotonic() + SHUTDOWN_WAIT] + [w.due for w in pending if w.due is not None])
        if pending:
            self.logger.info(f"Shutdown is waiting for: {[w.description for w in pending]}")
        while self._pending_work and time.monotonic() < deadline:
            time.sleep(0.25)
        if self._pending_work:
            self.logger.warning(
                f"Ending the run with work still pending: {[w.description for w in self._pending_work]}")
        self.panda.end_analysis()

    def register(self, plugin: Plugin, event: str,
                 register_notify: Callable[[str, Callable[..., None]], None] = None) -> None:
        """
        Register a plugin event for callbacks.

        :param plugin: The plugin instance.
        :type plugin: Plugin
        :param event: Event name.
        :type event: str
        :param register_notify: Optional callback for registration notification.
        :type register_notify: Callable, optional
        """
        self.plugin_cbs[plugin] = self.plugin_cbs.get(plugin, {})
        self.plugin_cbs[plugin][event] = self.plugin_cbs[plugin].get(event, [])
        if register_notify is not None:
            self.registered_cbs[(plugin, event)] = register_notify

    def subscribe(self, plugin: Plugin, event: str,
                  callback: Callable[..., None] = None) -> Callable | None:
        """
        Subscribe a callback to a plugin event. Can also be used as a decorator if callback is not provided.

        :param plugin: The plugin instance.
        :type plugin: Plugin
        :param event: Event name.
        :type event: str
        :param callback: Callback function.
        :type callback: Callable, optional

        Usage::

            @plugins.subscribe(plugin, "event_name")
            def handler(...):
                ...

            # or

            plugins.subscribe(plugin, "event_name", handler)
        """
        if callback is None:
            def decorator(cb):
                if plugin not in self.plugin_cbs:
                    raise Exception(
                        f"Attempt to subscribe to unregistered plugin: {plugin}")
                elif event not in self.plugin_cbs[plugin]:
                    raise Exception(
                        f"Attempt to subscribe to unregistered event: {event} for plugin {plugin}")
                self.plugin_cbs[plugin][event].append(cb)
                if (plugin, event) in self.registered_cbs:
                    self.registered_cbs[(plugin, event)](event, cb)
                return cb
            return decorator

        if plugin not in self.plugin_cbs:
            raise Exception(
                f"Attempt to subscribe to unregistered plugin: {plugin}")
        elif event not in self.plugin_cbs[plugin]:
            raise Exception(
                f"Attempt to subscribe to unregistered event: {event} for plugin {plugin}")
        self.plugin_cbs[plugin][event].append(callback)

        if (plugin, event) in self.registered_cbs:
            self.registered_cbs[(plugin, event)](event, callback)

    def publish(self, plugin: Plugin, event: str, *args: Any, **kwargs: Any) -> None:
        """
        Publish an event to all registered callbacks for a plugin event.

        :param plugin: The plugin instance.
        :type plugin: Plugin
        :param event: Event name.
        :type event: str
        :param args: Positional arguments for callbacks.
        :param kwargs: Keyword arguments for callbacks.
        """
        if plugin not in self.plugin_cbs:
            raise Exception(
                f"Attempt to publish to unregistered plugin: {plugin}")
        elif event not in self.plugin_cbs[plugin]:
            raise Exception(
                f"Attempt to publish to unregistered event: {event} for plugin {plugin}")
        for cb in self.plugin_cbs[plugin][event]:
            # Handle unbound method: cb is a function, but its __qualname__
            # contains a dot
            if not hasattr(cb, '__self__') and hasattr(cb, '__qualname__') and '.' in cb.__qualname__:
                cb = resolve_bound_method_from_class(cb, manager=self)
            cb(*args, **kwargs)

    def portal_publish(self, plugin: Plugin, event: str, *args: Any, **kwargs: Any) -> Iterator:
        """
        Publish an event to all registered callbacks for a plugin event, handling generators properly.

        :param plugin: The plugin instance.
        :type plugin: Plugin
        :param event: Event name.
        :type event: str
        :param args: Positional arguments for callbacks.
        :param kwargs: Keyword arguments for callbacks.
        """
        if plugin not in self.plugin_cbs:
            raise Exception(
                f"Attempt to publish to unregistered plugin: {plugin}")
        elif event not in self.plugin_cbs[plugin]:
            raise Exception(
                f"Attempt to publish to unregistered event: {event} for plugin {plugin}")

        for cb in self.plugin_cbs[plugin][event]:
            if not hasattr(cb, '__self__') and hasattr(cb, '__qualname__') and '.' in cb.__qualname__:
                cb = resolve_bound_method_from_class(cb, manager=self)
            result = cb(*args, **kwargs)
            if isinstance(result, Iterator):
                yield from result
            # For non-generator callbacks, we don't need to do anything with
            # the result

    @property
    def resources(self) -> str:
        """
        Returns the path to the plugin resources directory.

        :return: Path to the resources directory.
        :rtype: str
        """
        return join(self.args["plugin_path"], "resources")

    def get_arg(self, arg_name: str) -> Any:
        """
        Get an argument value by name.

        :param arg_name: The argument name.
        :type arg_name: str

        :return: The argument value or None if not set.
        :rtype: Any
        """
        if arg_name in self.args:
            return self.args[arg_name]

        return None

    def get_arg_bool(self, arg_name: str, default: bool = False) -> bool:
        """
        Returns True if the argument is set and has a truthy value.

        :param arg_name: The name of the argument to retrieve.
        :type arg_name: str

        :param default: The default value to return if the argument is not set.
        :type arg_name: bool

        :return: True if the argument exists and has a truthy value, False otherwise.
        :rtype: bool

        :raises ValueError: If the argument exists but has an unsupported type.
        """
        if arg_name not in self.args:
            return default
        if (x := interpret_bool(self.args[arg_name])) is not None:
            return x

        raise ValueError(f"Unsupported arg type: {type(self.args[arg_name])}")


# singleton pattern for the plugin manager
plugins: IGLOOPluginManager = IGLOOPluginManager()
