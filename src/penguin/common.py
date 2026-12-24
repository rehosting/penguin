import contextlib
import hashlib
import logging
import os
import re
import coloredlogs
import yaml
from os.path import join, isfile, basename
from yamlcore import CoreDumper, CoreLoader

_redirect_handler: logging.Handler | None = None


def redirect_logs_to(handler: logging.Handler) -> None:
    """
    Replace StreamHandlers with `handler` for all current and future
    penguin/plugins/config loggers.
    """
    global _redirect_handler
    handler._penguin_redirect = True  # marker for custom_set_level — exclude from per-logger level propagation
    handler.setLevel(logging.NOTSET)
    _redirect_handler = handler
    for name, lg in list(logging.Logger.manager.loggerDict.items()):
        if not isinstance(lg, logging.Logger):
            continue
        if not (name == "penguin" or name.startswith("penguin.")
                or name == "plugins" or name.startswith("plugins.")
                or name == "config"):
            continue
        # Strict type check: drop plain StreamHandler, keep FileHandler/NullHandler/etc.
        lg.handlers = [h for h in lg.handlers if type(h) is not logging.StreamHandler]
        if handler not in lg.handlers:
            lg.addHandler(handler)


# Hex integers
# Integer rendering for dumped configs (see style_config_for_dump). A plain
# YAML scalar representer only receives the value, never the mapping key, so it
# cannot tell a permission `mode` from a port by value alone. Instead, config
# dumping wraps the values it wants specially formatted in these int subclasses
# and we register one representer per subclass. Plain ints fall through to
# CoreDumper's default base-10 rendering.
class HexInt(int):
    """An int that dumps as hex (``0x...``) — for addresses, masks, etc."""


class OctInt(int):
    """An int that dumps as octal (``0o...``) — for file permission modes."""


def _hexint_representer(dumper, data):
    # represent_scalar needs a *string* value; the explicit int tag keeps it an
    # int on load (CoreLoader parses 0x.../0o... per the YAML 1.2 core schema).
    return dumper.represent_scalar("tag:yaml.org,2002:int", hex(int(data)))


def _octint_representer(dumper, data):
    return dumper.represent_scalar("tag:yaml.org,2002:int", oct(int(data)))


# Config keys whose integer values are file permissions and read best as octal.
PERMISSION_KEYS = frozenset({"mode"})
# Integers at or above this render as hex (memory addresses, masks, ...);
# smaller values (ports <=65535, timeouts, counts) stay decimal.
HEX_INT_THRESHOLD = 0x10000


def style_config_for_dump(obj, _key=None):
    """Return a copy of a config with ints wrapped for readable YAML output:
    permission (``mode``) fields as octal, large/address-like ints as hex, and
    everything else left as plain base-10 ints. Booleans are passed through
    untouched (``bool`` is an ``int`` subclass but must stay true/false)."""
    if isinstance(obj, bool):
        return obj
    if isinstance(obj, int):
        if _key in PERMISSION_KEYS:
            return OctInt(obj)
        if obj >= HEX_INT_THRESHOLD:
            return HexInt(obj)
        return obj
    if isinstance(obj, dict):
        return {k: style_config_for_dump(v, k) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [style_config_for_dump(v, _key) for v in obj]
    return obj


# Multi-line strings
# strings are represented as a literal block instead of "line1\nline2"
# so they're like key: | then on the next line we have line1. Then an actual newline, then line2.
def literal_presenter(dumper, data):
    # Multiline strings get |, single line strings get nothing fancy
    if "\n" in data:
        return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")
    return dumper.represent_scalar("tag:yaml.org,2002:str", data)


# Representers: multi-line strings as literal blocks, and the hex/oct int
# subclasses. Plain ints intentionally keep CoreDumper's default base-10 output.
CoreDumper.add_representer(str, literal_presenter)
CoreDumper.add_representer(HexInt, _hexint_representer)
CoreDumper.add_representer(OctInt, _octint_representer)
# Configs can carry binary blobs (e.g. inlined lib_inject .so contents) as
# bytes. yamlcore's CoreDumper lacks a bytes representer, so reuse PyYAML's
# !!binary (base64) one — symmetric with the construct_yaml_binary constructor
# registered on CoreLoader below, so these round-trip.
CoreDumper.add_representer(bytes, yaml.representer.SafeRepresenter.represent_binary)
yaml.add_constructor(
    'tag:yaml.org,2002:binary',
    yaml.constructor.SafeConstructor.construct_yaml_binary,
    Loader=CoreLoader,
)
# yaml.Dumper.add_representer(tuple, tuple_representer)
# yaml.SafeDumper.add_representer(tuple, tuple_representer)


def hash_yaml(section_to_hash):
    section_string = yaml.dump(section_to_hash, sort_keys=False,
                               Dumper=CoreDumper)

    # Encode the string to bytes.
    section_bytes = section_string.encode("utf-8")

    # Create a hash using hashlib.
    hash_object = hashlib.sha256()
    hash_object.update(section_bytes)
    hash_digest = hash_object.hexdigest()
    return hash_digest


def patch_config(logger, base_config, patch, patch_name="patch", origin_map=None, verbose=False,
                 record=None, on_base_override=None, keep_base=None):
    """
    Merge ``patch`` over ``base_config`` and return the result.

    ``origin_map`` ({dotted.path: source}) is updated with the layer that last
    set each option; the base config is recorded as ``"base_config"``.

    ``record(path, source, value, how)``, if given, is called for every value a
    layer sets, in order (``how`` is one of set/override/same/append/merge/
    replace), so callers can explain where a value came from.

    ``on_base_override(path, base_value, new_value, patch_name)``, if given, is
    called when the patch replaces a value that the base config itself set
    with a different one: a scalar, or a whole pseudofile model.

    ``keep_base(path, base_value, new_value, origin_map)``, if given, is asked
    before each merge; when it returns true the patch's value is ignored.
    """
    # Initialize origin map if it wasn't passed in
    if origin_map is None:
        origin_map = {}

    def _note(path, source, value, how):
        if record is not None:
            record(path, source, value, how)

    # Helper to recursively claim ownership of keys in the origin map
    def _record_origins(obj, path_prefix, source_name):
        if hasattr(obj, "model_fields_set"):
            for k in obj.model_fields_set:
                _record_origins(getattr(obj, k), f"{path_prefix}.{k}" if path_prefix else k, source_name)
            if obj.model_extra is not None:
                for k, val in obj.model_extra.items():
                    _record_origins(val, f"{path_prefix}.{k}" if path_prefix else k, source_name)
        elif isinstance(obj, dict):
            for k, val in obj.items():
                _record_origins(val, f"{path_prefix}.{k}" if path_prefix else k, source_name)
        else:
            # Leaves and lists get recorded directly
            origin_map[path_prefix] = source_name
            _note(path_prefix, source_name, obj, "set")

    if not patch:
        # Empty patch, possibly an empty file or one with all comments
        return base_config

    # If this is the very first run, populate the origin map with the base config
    if not origin_map:
        _record_origins(base_config, "", "base_config")

    # Merge configs.
    def _recursive_update(base, new, config_option):
        if base is None:
            _record_origins(new, config_option, patch_name)
            return new
        if new is None:
            return base

        if keep_base is not None and keep_base(config_option, base, new, origin_map):
            _note(config_option, patch_name, new, "ignored")
            return base

        if hasattr(base, "merge"):
            origin_map[config_option] = patch_name
            merged = base.merge(new)
            _note(config_option, patch_name, merged, "merge")
            return merged

        if hasattr(base, "model_fields_set"):
            # Two models of different types cannot be field-merged. The merged
            # result is rebuilt below as type(base), so field-merging a patch
            # that switches a discriminated-union member -- e.g. a pseudofile
            # read model from `zero` to `cycle` -- would hand base's class the
            # new member's fields and fail validation ("Input should be 'zero'",
            # plus "Extra inputs are not permitted" for fields only the new
            # member declares). Switching a member is a replacement, not a
            # merge, so take the new value wholesale.
            #
            # This is what a target patch does whenever it overrides a model
            # that a generated static patch already set (penguin's
            # expert-knowledge defaults model /dev/watchdog, /dev/wdt,
            # /dev/gpio, /dev/nvram and friends as read:zero), which is the
            # normal shape of a delta-only config.
            if type(base) is not type(new):
                replaced = [p for p in origin_map if p.startswith(f"{config_option}.")]
                if on_base_override is not None \
                        and any(origin_map[p] == "base_config" for p in replaced):
                    on_base_override(config_option, base, new, patch_name)
                for p in replaced:
                    del origin_map[p]
                _note(config_option, patch_name, new, "replace")
                _record_origins(new, config_option, patch_name)
                return new

            result = dict()
            # A pseudofile model's provenance tag says who chose that model. A
            # layer that names a model itself doesn't inherit it.
            stale = ({"provenance"} if "model" in new.model_fields_set else set()) - new.model_fields_set
            for base_key in base.model_fields_set - stale:
                result[base_key] = getattr(base, base_key)
            if base.model_extra is not None:
                for base_key, base_value in base.model_extra.items():
                    result[base_key] = base_value
            for new_key in new.model_fields_set:
                new_value = getattr(new, new_key)
                full_path = f"{config_option}.{new_key}" if config_option else new_key
                if new_key in result:
                    result[new_key] = _recursive_update(
                        result[new_key],
                        new_value,
                        full_path,
                    )
                else:
                    result[new_key] = new_value
                    _record_origins(new_value, full_path, patch_name)

            if new.model_extra is not None:
                for new_key, new_value in new.model_extra.items():
                    full_path = f"{config_option}.{new_key}" if config_option else new_key
                    if new_key in result:
                        result[new_key] = _recursive_update(
                            result[new_key],
                            new_value,
                            full_path,
                        )
                    else:
                        result[new_key] = new_value
                        _record_origins(new_value, full_path, patch_name)
            return type(base)(**result)

        if isinstance(base, list):
            # We treat list appends differently, no "conflict" per se, just an addition
            if new:
                _note(config_option, patch_name, new, "append")
            return base + new

        if isinstance(base, dict):
            result = dict()
            for key, base_value in base.items():
                full_path = f"{config_option}.{key}" if config_option else key
                if key in new:
                    new_value = new[key]
                    result[key] = _recursive_update(
                        base_value,
                        new_value,
                        full_path,
                    )
                else:
                    result[key] = base_value
            for new_key, new_value in new.items():
                if new_key not in base:
                    full_path = f"{config_option}.{new_key}" if config_option else new_key
                    result[new_key] = new_value
                    _record_origins(new_value, full_path, patch_name)
            return result

        if base == new:
            _note(config_option, patch_name, new, "same")
            return base

        # --> WE HAVE A CONFLICT <--
        if on_base_override is not None and origin_map.get(config_option) == "base_config":
            on_base_override(config_option, base, new, patch_name)
        previous_source = origin_map.get(config_option, "base_config")

        # Clean up long paths to just the filenames
        prev_file = basename(previous_source)
        new_file = basename(patch_name)

        # Strip out Pydantic '.root' segments from the config key (but not
        # the start of a name like root_shell)
        clean_option = re.sub(r"\.root(?=\.|$)", "", config_option)

        if verbose:
            base_str = yaml.dump(base).strip().removesuffix("...").strip()
            new_str = yaml.dump(new).strip().removesuffix("...").strip()
            change_str = (
                f"\n```\n{base_str}\n```↓\n```\n{new_str}\n```"
                if "\n" in base_str + new_str
                else f"`{base_str}` → `{new_str}`"
            )

            # Use a much tighter logging format
            logger.info(
                f"conflict: {clean_option}: {change_str} ({prev_file} -> {new_file})"
            )

        # Claim ownership of the newly overwritten key
        origin_map[config_option] = patch_name
        _note(config_option, patch_name, new, "override")
        return new

    return _recursive_update(base_config, patch, "")


class PathHighlightingFormatter(coloredlogs.ColoredFormatter):
    def format(self, record):
        message = super().format(record)
        # This regex can be adjusted to better match your specific path formats
        message = re.sub(
            r"(/[^ ]*)", coloredlogs.ansi_wrap(r"\1", color="blue", bold=True), message
        )

        # Also find and replace ip:port with green bold
        message = re.sub(
            r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d{1,5})",
            coloredlogs.ansi_wrap(r"\1", color="green", bold=True),
            message,
        )
        return message


def getColoredLogger(name):
    """
    Get or create a coloredlogger at INFO.
    """
    logger = logging.getLogger(name)
    level = logging.INFO

    # Set formatter with custom path highlighting
    formatter = PathHighlightingFormatter(
        fmt="%(asctime)s %(name)s %(levelname)s %(message)s", datefmt="%H:%M:%S"
    )

    # Check if the logger already has handlers to prevent duplicate logs
    if not logger.handlers:
        if _redirect_handler is not None:
            # Logs are being redirected: skip the default stderr StreamHandler.
            logger.setLevel(level)
            logger.addHandler(_redirect_handler)
        else:
            # Default: stderr.
            handler = logging.StreamHandler()
            logger.setLevel(level)
            handler.setLevel(level)
            handler.setFormatter(formatter)
            logger.addHandler(handler)
    elif _redirect_handler is not None and _redirect_handler not in logger.handlers:
        # Redirect was set after this logger was already created — swap.
        logger.handlers = [h for h in logger.handlers if type(h) is not logging.StreamHandler]
        logger.addHandler(_redirect_handler)

    # Prevent log messages from propagating to parent loggers (i.e., penguin.manager should not also log for penguin)
    logger.propagate = False

    if not hasattr(logger, 'custom_set_level'):
        # Save the original setLevel method before replacing it
        original_set_level = logger.setLevel

        def custom_set_level(level):
            # Call the original method, not the monkeypatched one
            original_set_level(level)
            for handler in logger.handlers:
                if getattr(handler, '_penguin_redirect', False):
                    continue
                handler.setLevel(level)

        logger.custom_set_level = custom_set_level

        # Replace the setLevel method with our custom one
        logger.setLevel = custom_set_level

    return logger


def get_inits_from_proj(proj_dir):
    '''
    Given a project directory, return the statically-identified init
    candidates from static/InitFinder.yaml (a list, shortest path first).

    Returns an empty list when the file is absent or empty -- callers do
    `len(options)` / `options[0]`, so never None.
    '''

    inits_path = join(*[proj_dir, "static", "InitFinder.yaml"])
    if isfile(join(inits_path)):
        with open(inits_path, "r") as f:
            return yaml.safe_load(f) or []
    return []


def dict_to_frozenset(d):
    # Recursively convert dictionaries and lists to frozensets and tuples
    if isinstance(d, dict):
        return frozenset((k, dict_to_frozenset(v)) for k, v in d.items())
    elif isinstance(d, list):
        return tuple(dict_to_frozenset(item) for item in d)
    else:
        return d


def frozenset_to_dict(fs):
    # Recursively convert frozensets and tuples back to dictionaries and lists
    if isinstance(fs, frozenset):
        return {k: frozenset_to_dict(v) for k, v in fs}
    elif isinstance(fs, tuple):
        return [frozenset_to_dict(item) for item in fs]
    else:
        return fs


def ignoring_graceful_stop(cmd):
    """Return ``cmd`` wrapped so the program starts with SIGUSR1 ignored.

    For helper processes the emulation spawns (vsock bridge, host VPN, the
    shell/telnet gateways). They share the emulation's process group, and the
    core plugin's legacy graceful stop is a SIGUSR1, which a caller may send to
    that whole group (``kill -USR1 -<pgid>``, coreutils ``timeout -s SIGUSR1``).
    With the default action the helpers died at once, before plugin uninit(),
    so the VPN's pcap/log could not flush. An ignored disposition survives
    exec, so the helper keeps running until its owner stops it; a group
    SIGKILL still reaches it. ``sh`` rather than a ``preexec_fn``: the
    emulation process is multi-threaded.
    """
    return ["sh", "-c", 'trap "" USR1; exec "$@"', "sh", *cmd]


class EmulationStop:
    """A request to end the emulation, kept until the emulator can act on it.

    The emulation process (``penguin.penguin_run``) is asked to stop by a signal
    (SIGTERM from ``penguin run``, SIGUSR1 to the core plugin). The request can
    arrive while plugins are still loading, before QEMU is initialised; ending
    the run or unloading plugins then would race the loading. So a request is
    recorded, and the QEMU wrapper calls :meth:`machine_up` right after
    ``qemu_init``, which ends the run if a request is already there. A request
    after that ends the run at once. Ending the run means asking QEMU to shut
    down: its main loop returns and the pre-shutdown callback unloads the
    plugins on the main thread.

    Safe to call from a signal handler: it only sets attributes and calls the
    end function, which only sets QEMU's shutdown request flag.
    """

    def __init__(self) -> None:
        self.reason = None
        self._end = None

    @property
    def requested(self) -> bool:
        return self.reason is not None

    def request(self, reason: str) -> None:
        if self.reason is None:
            self.reason = reason
        end = self._end
        if end is not None:
            end()

    def machine_up(self, end) -> None:
        # The order (publish end, then read the request) pairs with request()
        # (record, then read end): one of the two always calls end.
        self._end = end
        if self.reason is not None:
            end()


#: The emulation process's one stop request.
EMULATION_STOP = EmulationStop()

#: Written into the run's output directory: how the emulation ended, as far as
#: it is known ("timeout", "setup_error", the stop signal the emulation process
#: received itself, ...; see ``end_reason`` in penguin.run_summary).
END_REASON_FILE = ".end_reason"
#: Written next to it when, and only when, the run failed (``penguin run``
#: then exits with status 1): what went wrong, in one line.
END_ERROR_FILE = ".end_error"

#: Exceptions that plugins' handlers raised, in the output directory.
HANDLER_ERRORS_FILE = "plugin_errors.yaml"


class RunFailed(Exception):
    """A run failed, after its results were written. ``end_reasons`` says how
    each of its emulations ended."""

    def __init__(self, *end_reasons) -> None:
        super().__init__(", ".join(str(r) for r in end_reasons))
        self.end_reasons = end_reasons


def record_end(out_dir, reason: str, error: str | None = None, replace: bool = False) -> None:
    """Record why the run ended, and the error if it failed. The first record
    is kept: what comes later (plugins unloading, QEMU shutting down) is a
    consequence of it. ``replace``: this failure counts also if the run had
    ended well until now; only an earlier failure is kept."""
    os.makedirs(out_dir, exist_ok=True)
    if replace and read_end_error(out_dir) is None:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(join(out_dir, END_REASON_FILE))
    try:
        with open(join(out_dir, END_REASON_FILE), "x") as f:
            f.write(reason + "\n")
    except FileExistsError:
        return
    if error:
        with open(join(out_dir, END_ERROR_FILE), "w") as f:
            f.write(error + "\n")


def _read_end_file(out_dir, name: str) -> str | None:
    try:
        with open(join(out_dir, name)) as f:
            return f.read().strip() or None
    except OSError:
        return None


def read_end_reason(out_dir) -> str | None:
    """The recorded end reason, if any."""
    return _read_end_file(out_dir, END_REASON_FILE)


def read_end_error(out_dir) -> str | None:
    """The recorded error of a failed run, if any."""
    return _read_end_file(out_dir, END_ERROR_FILE)


def describe_error(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__


SIGUSR1_DEPRECATED = ("SIGUSR1 to stop a run is deprecated; send SIGTERM instead "
                      "(penguin down, docker stop, kill)")
