"""
Read a project's config, and change it through one patch file.

Every change goes into ``patches/zz-agent.yaml``. Patches in ``patches/`` are
applied last and in name order, so it wins over ``config.yaml`` and the other
patches: one file holds everything that was changed, and deleting it undoes
it. ``config.yaml`` is never written.

The config is loaded in a child process (this file run as a script): the
loader exits the process on an error, may ask a question on stdin, and warns
about each thing once per process.
"""
import contextlib
import json
import os
import re
import subprocess
import sys
import tempfile

from penguin.common import CoreDumper, CoreLoader, yaml

from .project import Project, ToolError, clean, is_inside, page, tidy

PATCH = "patches/zz-agent.yaml"
HEADER = "# Written by `penguin mcp`. Delete this file to undo its changes.\n"
MAX_PATCH = 1 << 20
LOAD_TIMEOUT = 120
_HEX = re.compile(r"0[xX][0-9a-fA-F]+")
_DECIMAL = re.compile(r"0|[1-9][0-9]*")

# What a patch may set. Anything not listed is refused, so a new option stays
# refused until someone decides: many reach host files or programs, or connect
# the guest to the network.
SECTIONS = ("core", "env", "nvram", "uboot_env", "netdevs", "blocked_signals",
            "lib_inject", "pseudofiles", "static_files", "plugins")
CORE = ("arch", "kernel", "root_shell", "network", "analysis_scope", "strace", "ltrace", "force_www", "cpu",
        "immutable", "core_dumps", "kernel_cmdline_append", "mem", "kernel_quiet", "smp",
        "timeout", "allow_reboot", "startup_script", "guest_cmd")
# These may only be turned off.
ONLY_OFF = ("core.root_shell", "core.network")
# Shipped plugins that only observe or model the guest.
PLUGINS = ("coverage", "crashes", "db", "env", "exec_logger", "fetch_web", "ficd", "health", "hooklogger",
           "interfaces", "kernelversion", "kmods", "lifeguard", "mount", "netbinds", "nvram2", "processes",
           "pseudofile_tracker", "readiness", "rw_logger", "syscalls_logger")
# With --allow-live, what the tools for a running guest need besides
# core.guest_cmd. The remotectrl plugin can load any other plugin, but those
# tools never ask it to.
LIVE_PLUGINS = ("remotectrl",)
# As a whole: another tag, or none, would replace a snapshot that a person saved.
LIVE_SNAPSHOT = {"save_at": "manual", "tag": "agent"}
# Values penguin_run gives every plugin; one set in the config would replace them.
RUNTIME_ARGS = ("conf", "fs", "fw", "outdir", "plugin_path", "plugins", "proj_dir", "proj_name", "statedir")
# Files shipped with Penguin, which a patch may name besides the project's.
SHIPPED = ("/igloo_static", "/pkg/resources")


def _child(proj: Project, *args: str) -> dict:
    """Run this file as a script and return the JSON it prints."""
    env = dict(os.environ, NO_COLOR="1")
    try:
        p = subprocess.run([sys.executable, "-m", "penguin.mcp.config", *args], env=env,
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=LOAD_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise ToolError(f"loading the config took more than {LOAD_TIMEOUT} s") from None
    log = p.stderr.decode(errors="replace").replace(args[1] + "/", "").replace(proj.root + "/", "")
    if p.returncode:
        raise ToolError("the config is not valid:\n" + clean(log[-8000:].strip(), 8000))
    result = json.loads(p.stdout)
    if isinstance(result, dict) and "config" in result:
        result["warnings"] = [clean(line) for line in log.splitlines() if " WARNING " in line][:20]
    return result


def read_patch(proj: Project) -> dict:
    """The patch file's contents, ``{}`` if there is none."""
    if not os.path.lexists(os.path.join(proj.root, PATCH)):
        return {}
    with proj.open(PATCH) as f:
        try:
            data = yaml.load(f.read(MAX_PATCH), Loader=CoreLoader) or {}
        except yaml.YAMLError as e:
            raise ToolError(f"{PATCH} is not valid YAML ({e}); reset it to start again") from None
    if not isinstance(data, dict):
        raise ToolError(f"{PATCH} is not a mapping; reset it to start again")
    return data


def merge(base: dict, change: dict) -> dict:
    """``change`` applied to ``base`` as a JSON merge patch (RFC 7386): mappings
    merge, null removes a key, and anything else replaces."""
    out = dict(base)
    for key, value in change.items():
        if value is None:
            out.pop(key, None)
        elif isinstance(value, dict):
            old = out.get(key)
            out[key] = merge(old if isinstance(old, dict) else {}, value)
        else:
            out[key] = value
    return out


def _takes_numbers(keys: tuple) -> bool:
    """Whether the schema wants numbers as the keys of this mapping: ioctl
    commands, and the file offsets of a const_map."""
    return len(keys) > 2 and keys[0] == "pseudofiles" and keys[2:] in (("ioctl",), ("read", "vals"))


def _number(key, option: str):
    if key == "*" and option.endswith(".ioctl"):
        return key
    if isinstance(key, int) and not isinstance(key, bool):
        return key
    if isinstance(key, str) and _HEX.fullmatch(key):
        return int(key, 16)
    if isinstance(key, str) and _DECIMAL.fullmatch(key):
        return int(key)
    star = ', or "*" for all others' if option.endswith(".ioctl") else ""
    raise ToolError(f"{option}: {clean(repr(key), 100)} is not a number. Write keys here as decimal or hex, "
                    f'such as "1074030593" or "0x40046801"{star}')


def number_keys(value, base=None, keys: tuple = ()):
    """``value`` with integers for the keys that have to be integers: JSON only
    has strings there. ``base`` is what ``value`` is merged into, because an
    ``ioctl`` can also be one model for all commands, with ordinary keys."""
    if not isinstance(value, dict):
        return value
    base = base if isinstance(base, dict) else {}
    if not _takes_numbers(keys) or (keys[-1] == "ioctl" and ("model" in value or "model" in base)):
        return {k: number_keys(v, base.get(k), keys + (k,)) for k, v in value.items()}
    out, written = {}, {}
    for key, v in value.items():
        number = _number(key, ".".join(map(str, keys)))
        if number in out:
            raise ToolError(f"{'.'.join(map(str, keys))}: {written[number]!r} and {key!r} are the same number; give it once")
        out[number], written[number] = v, key
    return out


def _leaves(value, prefix=()):
    if isinstance(value, dict) and value:
        for k, v in value.items():
            yield from _leaves(v, prefix + (str(k),))
    else:
        yield prefix, value


def _strings(value):
    if isinstance(value, dict):
        value = [*value.keys(), *value.values()]
    if isinstance(value, list):
        for v in value:
            yield from _strings(v)
    elif isinstance(value, str):
        yield value


def _refusal(proj: Project, keys: tuple, value, live: bool = False) -> str | None:
    """Why a patch may not set this option, or None if it may."""
    name = ".".join(keys)
    if live and keys[:2] == ("core", "snapshot"):
        return None          # check_policy looks at it as a whole
    if keys[0] not in SECTIONS or (keys[0] == "core" and len(keys) > 1 and keys[1] not in CORE):
        return "this option can reach outside the guest"
    if name in ONLY_OFF and value is not False:
        return "this can only be set to false"
    if name == "core.kernel" and "/" in str(value):
        return "give a kernel version, not a path"
    if keys[0] == "plugins" and len(keys) > 1:
        if keys[1].lower() not in PLUGINS + (LIVE_PLUGINS if live else ()):
            return "this plugin can reach outside the guest, or is not a shipped one"
        if len(keys) > 2 and keys[2] in RUNTIME_ARGS:
            return "Penguin sets this argument"
    if keys[0] == "pseudofiles" and "filename" in keys[2:]:
        return "models that use a host file are not available; put the contents in the model"
    if keys[0] == "pseudofiles" and keys[-1] == "plugin" and str(value).lower() not in PLUGINS:
        return "this plugin is not an allowed one"
    if keys[0] == "static_files" and keys[-1] == "host_path":
        real = os.path.realpath(os.path.join(proj.root, str(value)))
        if any(c in str(value) for c in "*?["):
            return "name one file, without a wildcard"
        if not any(is_inside(real, os.path.realpath(d)) for d in (proj.root, *SHIPPED)):
            return "the file is outside the project directory"
    return None


def check_policy(proj: Project, patch: dict, live: bool = False) -> None:
    """Refuse what a patch may not set (see :data:`SECTIONS`). ``live`` also
    allows what the tools for a running guest need."""
    refused = {}
    for keys, value in _leaves(patch):
        if keys and (why := _refusal(proj, keys, value, live)):
            refused[".".join(keys)] = why
    core = patch.get("core")
    if live and isinstance(core, dict) and core.get("snapshot", LIVE_SNAPSHOT) != LIVE_SNAPSHOT:
        refused["core.snapshot"] = f"this can only be {json.dumps(LIVE_SNAPSHOT)}"
    if any("{{" in s or "{%" in s or "{#" in s for s in _strings(patch)):
        refused["templates"] = "write values out, without {{ }}, {% %} or {# #}"
    if refused:
        raise ToolError("not allowed here; a person can set it in config.yaml or in another patch:\n"
                        + "\n".join(f"{k}: {why}" for k, why in refused.items()))


def check_run(proj: Project) -> None:
    """Refuse to run a config that is not valid, or that opens the guest to
    the network, whoever wrote it."""
    loaded = _child(proj, "load", proj.root)
    for option in ONLY_OFF:
        if loaded["config"]["core"].get(option.removeprefix("core.")):
            raise ToolError(
                f"{option} is on, set by {_source_of(loaded, option)}. It opens the guest to the network, so the "
                "server does not run it: set it to false with a config patch, or ask the person to allow it "
                "with `penguin mcp --allow-host-config`")


@contextlib.contextmanager
def _candidate(proj: Project, text: str):
    """A temporary directory that looks like the project with ``text`` as its
    patch file: the real loader checks a change before it is written."""
    with tempfile.TemporaryDirectory(prefix="penguin-mcp-") as tmp:
        for name in os.listdir(proj.root):
            if name != "patches":
                os.symlink(os.path.join(proj.root, name), os.path.join(tmp, name))
        os.mkdir(os.path.join(tmp, "patches"))
        real = proj.path("patches")
        for name in os.listdir(real) if os.path.isdir(real) else []:
            if name != os.path.basename(PATCH):
                os.symlink(os.path.join(real, name), os.path.join(tmp, "patches", name))
        if text:
            with open(os.path.join(tmp, PATCH), "w") as f:
                f.write(text)
        yield tmp


def _source_of(loaded: dict, option: str) -> str | None:
    """The layer that set ``option``: its own, a parent's, or ours if a part
    of it is ours (``shared_dir: true`` becomes a mapping when loaded)."""
    origin = loaded["origin"]
    if any(src == PATCH and path.startswith(option + ".") for path, src in origin.items()):
        return PATCH
    while option:
        if option in origin:
            return origin[option]
        option = option.rpartition(".")[0]
    return None


def apply(proj: Project, change: dict, replace: bool = False, dry_run: bool = False,
          unrestricted: bool = False, live: bool = False) -> dict:
    """Merge ``change`` into the patch file, if the whole config is then valid.
    ``unrestricted`` skips :func:`check_policy`; ``live`` is passed to it."""
    if not isinstance(change, dict):
        raise ToolError("the change must be a mapping of config sections, such as {\"env\": {...}}")
    old = {} if replace else read_patch(proj)
    old = number_keys(old)
    change = number_keys(change, old)
    patch = merge(old, change)
    if not unrestricted:
        check_policy(proj, patch, live)
    text = HEADER + yaml.dump(patch, Dumper=CoreDumper, sort_keys=False) if patch else ""
    if len(text) > MAX_PATCH:
        raise ToolError(f"the patch would be {len(text)} characters long; the limit is {MAX_PATCH}")
    with _candidate(proj, text) as tmp:
        loaded = _child(proj, "load", tmp)
    if patch and not loaded["config"]["core"].get("auto_patching", True):
        raise ToolError(f"core.auto_patching is false in this project, so {PATCH} would have no effect; "
                        "a person has to turn it on in config.yaml")
    ignored = {}
    for keys, value in _leaves(change):
        option = ".".join(keys)
        if value is not None and _source_of(loaded, option) not in (None, PATCH):
            ignored[option] = _source_of(loaded, option)
    if not dry_run:
        write_patch(proj, text)
    return {
        "written": not dry_run,
        "patch_file": PATCH,
        "patch": tidy(patch),
        "overridden_by": ignored,
        "warnings": loaded["warnings"],
    }


def write_patch(proj: Project, text: str) -> None:
    """Replace the patch file, or remove it if ``text`` is empty."""
    folder = proj.path("patches")
    path = os.path.join(folder, os.path.basename(PATCH))
    if not text:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        return
    os.makedirs(folder, exist_ok=True)
    # A rename: a run that is starting reads the old file or the new one, and a
    # link in its place is replaced, not followed.
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".zz-agent.")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def reset(proj: Project) -> dict:
    """Remove the patch file. Returns what it held."""
    try:
        old = tidy(read_patch(proj))
    except ToolError as e:
        old = str(e)
    write_patch(proj, "")
    return {"removed": old}


def show(proj: Project, option: str = "", offset: int = 0, limit: int = 100) -> dict:
    """The effective config: an overview, or one option and the layers that set it."""
    loaded = _child(proj, "load", proj.root, option)
    config = loaded["config"]
    if not option:
        return {
            "patch_file": PATCH,
            "patch": tidy(read_patch(proj)),
            "core": tidy(config["core"]),
            "env": tidy(config["env"]),
            "plugins": sorted(k for k, v in config["plugins"].items() if (v or {}).get("enabled", True)),
            "sections": {k: len(v) if isinstance(v, (dict, list)) else 1 for k, v in config.items() if v},
            "warnings": loaded["warnings"],
        }
    if not loaded["found"]:
        raise ToolError(f"{option} is not set, and has no default. See the schema for the options there are")
    value = loaded["value"]
    if isinstance(value, dict):
        value = page([{"key": k, "value": v} for k, v in value.items()], offset, limit)
    else:
        value = tidy(value)
    return {"option": option, "value": value, "set_by": tidy(loaded["events"][-20:], 4000)}


def schema(section: str = "", offset: int = 0, limit: int = 200) -> dict:
    """Documentation of a config section or a plugin's arguments, by lines."""
    try:
        p = subprocess.run([sys.executable, "-m", "penguin.mcp.config", "schema", section],
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=LOAD_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise ToolError("reading the schema took too long") from None
    if p.returncode:
        raise ToolError(clean(p.stderr.decode(errors="replace")[-2000:].strip()))
    return page(json.loads(p.stdout).splitlines(), offset, limit)


def _load_main(folder: str, option: str = "") -> dict:
    from pydantic import ValidationError
    from penguin.penguin_config import errors, load_config, provenance, structure
    patch = os.path.join(folder, PATCH)
    if os.path.exists(patch):
        # The loader does not say which patch, or which option, is wrong.
        with open(patch) as f:
            data = yaml.load(f, Loader=CoreLoader)
        try:
            structure.Patch(**data)
        except ValidationError as e:
            sys.exit(errors.format_validation_error(e, config_path=PATCH, root_model=structure.Patch))
    prov = provenance.Provenance()
    config = load_config(folder, os.path.join(folder, "config.yaml"), provenance=prov)
    out = {"config": config, "origin": prov.origin}
    if option:
        value = provenance._get(config, option)
        out["found"] = value is not provenance.MISSING
        out["value"] = provenance.plain(value) if out["found"] else None
        out["events"] = [{"option": e.path, "file": e.source, "value": e.value, "how": e.how}
                         for e in prov.events if e.path == option or e.path.startswith(option + ".")]
    return out


def _schema_main(section: str) -> str:
    from penguin.penguin_config import gen_docs, structure
    from penguin.plugin_manager import plugin_declared_arg_specs
    if not section:
        return "\n".join(f"{name}: {title}" for name, title in gen_docs.list_sections())
    if gen_docs.resolve_section(section) is not None:
        return gen_docs.gen_docs(path=section.split("."), docs_field=gen_docs.resolve_section_docs_field(section))
    name = section.removeprefix("plugins.")
    specs = plugin_declared_arg_specs(name, "/nonexistent", structure.Core.model_fields["plugin_path"].default)
    if specs is None:
        sys.exit(f"there is no config section, or plugin with declared arguments, called {section}")
    return gen_docs.gen_plugin_args_docs_from_specs(name, specs)


if __name__ == "__main__":
    # Anything the loader prints must not mix with the answer.
    answer = os.fdopen(os.dup(1), "w")
    os.dup2(2, 1)
    main = {"load": _load_main, "schema": _schema_main}[sys.argv[1]]
    try:
        result = main(*sys.argv[2:])
    except Exception as e:
        sys.exit(f"{type(e).__name__}: {e}")
    json.dump(result, answer, default=lambda v: v.hex() if isinstance(v, bytes) else str(v))
    answer.close()
