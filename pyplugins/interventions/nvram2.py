"""
NVRAM Tracker Plugin
====================

This module provides a plugin for tracking NVRAM (non-volatile RAM) operations in the guest environment.
It is intended for use with the Penguin analysis framework and is implemented as a plugin.

Purpose
-------

- Tracks NVRAM get (hit/miss), set, and clear operations.
- Logs all operations to a CSV file for later analysis.
- Optionally enables debug logging for set operations.
- With `persist: true`, carries the guest's changes over to the next run.

Persistence
-----------

`persist: true` saves the guest's changes to `state/nvram_state.yaml` in the
project, and the next run applies them on top of the config's `nvram` section:

.. code-block:: yaml

    nvram:            # values the guest set
      wan_proto: dhcp
    removed:          # keys from the config that the guest unset or cleared
    - lan_ip

The state file wins over the config, also if the config changes later. To go
back to the config's value for a key, delete its line from the state file.

Usage
-----

The plugin can be configured with the following arguments:
- `outdir`: Output directory for logs.
- `verbose`: Enables debug logging for set operations.
- `logging`: Enables or disables logging of NVRAM operations (default: True).
- `persist`: Carries NVRAM changes over to the next run (default: False).

Example
-------

.. code-block:: python

    from penguin import plugins
    plugins.load("interventions.nvram2", outdir="/tmp", verbose=True)

If logging is enabled, NVRAM operations are logged to `nvram.csv` in the specified output directory.

"""

from penguin import Plugin, plugins, PluginArgs, arch_registry
from penguin.abi_info import arch_abi_info, headers_digest
from pydantic import Field
import subprocess
import os
import hashlib
import glob
import re
import shutil
import yaml
from pathlib import Path

log = "nvram.csv"

# Must match the NVRAM_LOG_* defines in libnvram/nvram.c.
NVRAM_LOG_GET = 1
NVRAM_LOG_SET = 2

persisted_file = "nvram_state.yaml"

# access: 0 = miss get, 1 = hit get, 2 = set, 3 = clear


def _lib_inject_dropin_files(proj_dir):
    """Return (sorted .c paths, sorted .h paths) under proj_dir/lib_inject.d/."""
    if not proj_dir:
        return [], []
    d = Path(proj_dir) / "lib_inject.d"
    if not d.is_dir():
        return [], []
    visible = [p for p in d.iterdir() if p.is_file() and not p.name.startswith(".")]
    c_files = sorted(p for p in visible if p.suffix == ".c")
    h_files = sorted(p for p in visible if p.suffix == ".h")
    return c_files, h_files


def _append_build_log(build_log_path, message):
    if not build_log_path:
        return
    with open(build_log_path, "a") as f:
        f.write(message.rstrip() + "\n")


def _discard_link_output(args):
    """Copy `args` with the `-o -` output target redirected to /dev/null."""
    out = list(args)
    for i in range(len(out) - 1):
        if out[i] == "-o" and out[i + 1] == "-":
            out[i + 1] = os.devnull
            break
    return out


def _warn_stub_dropin_conflicts(args, extra, stub_symbols, arch, abi, build_log_path):
    """Warn when a lib_inject.d/ drop-in also defines a stubbed symbol.

    A generated stub aliases its symbol with the linker's ``--defsym``, which
    silently outranks a hand-written definition: the drop-in's function is left
    in the .so with nothing pointing at it, where *two* real definitions would
    be a hard "duplicate symbol" error. ``--trace-symbol`` names every provider
    of a symbol, so it can tell us exactly when that has happened.

    This runs as its own throwaway link rather than riding along on the real
    one. The artifact link writes the .so to **stdout** (``-o -``), and lld
    writes its --trace-symbol report to stdout as well, so those flags on that
    link would corrupt the library. Only reached when a project has both stubs
    and drop-ins, which is the only way to collide.
    """
    from penguin import stubs as stubs_mod

    trace_args = (_discard_link_output(args)
                  + stubs_mod.trace_symbol_flags(stub_symbols))
    try:
        t = subprocess.run(
            trace_args, input=extra.encode(),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
    except OSError as e:  # pragma: no cover - toolchain absent
        _append_build_log(build_log_path, f"[{arch}/{abi}] symbol trace failed: {e}")
        return

    # lld reports on stdout, GNU ld on stderr; read both.
    for sym, providers in sorted(
        stubs_mod.parse_symbol_trace(t.stdout + t.stderr, stub_symbols).items()
    ):
        msg = (
            f"[{arch}/{abi}] WARNING: symbol {sym!r} is stubbed via "
            f"lib_inject.stubs and also defined by {', '.join(providers)} "
            f"(a lib_inject.d/ drop-in). The generated stub wins and the "
            f"hand-written definition is dead code -- define it in only one "
            f"place."
        )
        print(msg)
        _append_build_log(build_log_path, msg)


def _summarize_compiler_stderr(stderr):
    text = stderr.decode(errors="replace") if isinstance(stderr, bytes) else str(stderr)
    patterns = re.compile(r"(error:|fatal error:|undefined reference|ld\.lld: error|clang-\d+: error)", re.IGNORECASE)
    matches = [line for line in text.splitlines() if patterns.search(line)]
    return "\n".join(matches[:20]) if matches else "\n".join(text.splitlines()[-20:])


def add_lib_inject_for_abi(config, abi, cache_dir, proj_dir=None, build_log_path=None):
    """Compile lib_inject for the ABI and put it in /igloo, using cache_dir for caching"""

    arch = config["core"]["arch"]
    lib_inject = config.get("lib_inject", dict())
    arch_info = arch_abi_info(arch)
    abi_info = arch_info["abis"][abi]
    headers_dir = f"/igloo_static/musl-headers/{abi_info['musl_arch_name']}/include"
    libnvram_arch_name = abi_info.get(
        'libnvram_arch_name', None) or arch_info['libnvram_arch_name']
    # Local copy: the declarative `stubs` section is compiled into extra
    # aliases below, and this function is called once per ABI. Mutating the
    # shared config dict would leak stub aliases into later ABIs (and make the
    # precedence check misfire), so never touch lib_inject["aliases"] in place.
    aliases = dict(lib_inject.get("aliases", dict()))

    cache_dir = Path(cache_dir)
    os.makedirs(cache_dir, exist_ok=True)

    dropin_c, dropin_h = _lib_inject_dropin_files(proj_dir)
    dropin_include = []
    if dropin_c or dropin_h:
        dropin_include = ["-I", str(Path(proj_dir) / "lib_inject.d")]

    # Declarative `lib_inject.stubs` -> generated C shims + --defsym aliases.
    # The generated .c files live under a dotted subdir of lib_inject.d/ so the
    # hand-authored dropin scanner (which skips dotfiles) never double-compiles
    # them; we wire them into the build explicitly here and hash their bytes.
    stub_c_paths = []
    stub_include = []
    stub_signature = []
    stub_symbols = set()
    stubs_cfg = lib_inject.get("stubs", dict())
    if stubs_cfg and proj_dir:
        from penguin import stubs as stubs_mod
        resolver = None
        fs_rel = config.get("core", dict()).get("fs")
        if fs_rel:
            resolver = stubs_mod.make_fs_resolver(os.path.join(proj_dir, fs_rel))
        try:
            files, stub_aliases = stubs_mod.generate(
                stubs_cfg, resolver=resolver, existing_aliases=aliases
            )
        except stubs_mod.StubError as e:
            print(f"FATAL: {e}")
            raise
        gen_dir = Path(proj_dir) / "lib_inject.d" / ".generated"
        stub_c_paths = stubs_mod.write_files(gen_dir, files)
        stub_include = ["-I", str(gen_dir)]
        aliases.update(stub_aliases)
        stub_symbols = set(stub_aliases)
        for p in stub_c_paths:
            try:
                stub_signature.append((Path(p).name, Path(p).read_bytes()))
            except Exception:
                pass
        _append_build_log(
            build_log_path,
            f"[{arch}/{abi}] stubs: {len(stub_aliases)} symbol(s) -> "
            f"{sorted(stub_aliases)}",
        )

    hash_options = "-Wl,--hash-style=both" if "mips" not in arch else ""

    args = (
        ["clang-20", "-fuse-ld=lld", "-Oz", "-shared", "-nostdlib", "-nostdinc", "-fPIC",
         hash_options
         ]
        + [
            f"-m{key.replace('_', '-')}={value}"
            for key, value in abi_info["m_flags"].items()
        ]
        + [
            "-target",
            abi_info.get("target_triple", None) or arch_info["target_triple"],
            "-isystem",
            headers_dir,
            f"-DCONFIG_{libnvram_arch_name.upper()}=1",
        ]
        + dropin_include
        + stub_include
        + [
            "/igloo_static/libnvram/nvram.c",
            "/igloo_static/guest-utils/ltrace/inject_ltrace.c",
        ]
        + [str(p) for p in dropin_c]
        + [str(p) for p in stub_c_paths]
        + [
            "--language",
            "c",
            "-",
            "-o",
            "-",
        ]
        +
        ([] if len(aliases) == 0 else ["-Wl," +
         ",".join(
             [
                 f"--defsym={sym}={repl}"
                 for sym, repl in aliases.items()
             ]
         )])
        + abi_info.get("extra_flags", [])
    )
    # Create a hash of all relevant inputs for caching
    source_files_content = []
    source_patterns = [
        "/igloo_static/libnvram/*.c",
        "/igloo_static/libnvram/*.h",
        "/igloo_static/guest-utils/ltrace/inject_ltrace.c",
    ]
    source_file_names = []
    for pattern in source_patterns:
        for file_path in glob.glob(pattern):
            try:
                with open(file_path, 'rb') as f:
                    source_files_content.append(f.read())
                source_file_names.append(file_path)
            except Exception:
                pass  # Ignore files that can't be read
    dropin_signature = []
    for p in dropin_c + dropin_h:
        try:
            dropin_signature.append((p.name, p.read_bytes()))
        except Exception:
            pass

    hash_input = str((arch, abi, aliases, lib_inject.get("extra", ""), args, headers_digest(headers_dir), [n for n, _ in dropin_signature], [n for n, _ in stub_signature])).encode()
    for content in source_files_content:
        hash_input += content
    for _, content in dropin_signature:
        hash_input += content
    for _, content in stub_signature:
        hash_input += content
    cache_key = hashlib.sha256(hash_input).hexdigest()
    cache_path = cache_dir / f"lib_inject_{arch}_{abi}_{cache_key}.so"
    _append_build_log(
        build_log_path,
        f"[{arch}/{abi}] cache_key={cache_key} cache_path={cache_path}",
    )
    _append_build_log(
        build_log_path,
        f"[{arch}/{abi}] hashed_sources={','.join(sorted(source_file_names))}",
    )

    if cache_path.exists():
        so_data = cache_path.read_bytes()
        _append_build_log(build_log_path, f"[{arch}/{abi}] cache hit size={len(so_data)}")
    else:
        _append_build_log(build_log_path, f"[{arch}/{abi}] compiling: {' '.join(args)}")
        p = subprocess.run(
            args,
            input=lib_inject.get("extra", "").encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        _append_build_log(
            build_log_path,
            f"[{arch}/{abi}] returncode={p.returncode} stdout_bytes={len(p.stdout)} stderr_bytes={len(p.stderr)}",
        )
        if p.stderr:
            _append_build_log(build_log_path, f"[{arch}/{abi}] stderr:\n{p.stderr.decode(errors='replace')}")
        if p.returncode != 0:
            print("FATAL: Failed to build lib_inject. Did your config specify an invalid alias target in libinject.aliases? Did you create a new function in libinject.extra with a syntax error?")
            print("Compiler stderr summary:")
            print(_summarize_compiler_stderr(p.stderr))
            raise Exception("Failed to build lib_inject")
        so_data = p.stdout
        if stub_symbols and dropin_c:
            _warn_stub_dropin_conflicts(
                args, lib_inject.get("extra", ""), stub_symbols,
                arch, abi, build_log_path,
            )
        cache_path.write_bytes(so_data)
        _append_build_log(build_log_path, f"[{arch}/{abi}] wrote cache")

    config["static_files"][f"/igloo/lib_inject_{abi}.so"] = dict(
        type="inline_file",
        contents=so_data,
        mode=0o444,
    )


def add_lib_inject_all_abis(conf, cache_dir, proj_dir=None, build_log_path=None):
    """Add lib_inject for all supported ABIs to /igloo"""

    arch = conf["core"]["arch"]
    arch_info = arch_abi_info(arch)
    for abi in arch_info["abis"].keys():
        add_lib_inject_for_abi(conf, abi, cache_dir, proj_dir=proj_dir, build_log_path=build_log_path)

    # This isn't covered by the automatic symlink-adding code,
    # so do it manually here.
    # Having access to lib_inject from the binaries in /igloo/utils is useful
    # for unit tests.
    conf["static_files"]["/igloo/dylibs/lib_inject.so"] = dict(
        type="symlink",
        target=f"/igloo/lib_inject_{arch_info['default_abi']}.so",
    )
    # Use the bare soname (not the absolute /igloo/dylibs path, which is
    # symlinked to the default ABI) so the loader resolves lib_inject per-ABI
    # via the /lib symlinks placed next to each libc.so.  On a mixed 32/64-bit
    # target the absolute path pins the default (64-bit) class, so 32-bit
    # daemons hit "wrong ELF class ELFCLASS64: ignored" and get no
    # interception.  A slashless entry is class-filtered by the loader, matching
    # the env LD_PRELOAD=lib_inject.so mechanism.
    conf["static_files"]["/etc/ld.so.preload"] = dict(
        type="inline_file",
        contents="lib_inject.so\n",
        mode=0o644,
    )

    # Binaries in /igloo/utils (e.g. test_nvram) are compiled with the dynamic
    # linker path /igloo/dylibs/ld-musl-<penguin-arch>.so.1.  The actual loader
    # file mounted under /igloo/dylibs/ uses the musl loader name, which differs
    # for several arches (armel→arm, mipseb→mips, mips64eb→mips64).  Add a
    # symlink so LD_PRELOAD works with these binaries in minimal rootfs envs.
    #
    # We detect the actual loader name by globbing the dylibs directory rather
    # than deriving it from musl_arch_name, because musl_arch_name reflects the
    # headers directory (shared between endianness variants) not the loader
    # filename (which encodes endianness: ld-musl-mipsel.so.1 ≠ ld-musl-mips.so.1).
    dylib_dir = arch_registry.dylib_subdir(arch)
    canonical_loader = f"ld-musl-{arch}.so.1"
    actual_loaders = glob.glob(f"/igloo_static/dylibs/{dylib_dir}/ld-musl-*.so.1")
    if actual_loaders:
        actual_loader = os.path.basename(sorted(actual_loaders)[0])
        if canonical_loader != actual_loader:
            conf["static_files"][f"/igloo/dylibs/{canonical_loader}"] = dict(
                type="symlink",
                target=actual_loader,
            )


def prep_config(conf, cache_dir, proj_dir=None, build_log_path=None):
    config_files = conf["static_files"] if "static_files" in conf else {}
    config_nvram = conf["nvram"] if "nvram" in conf else {}

    config_files["/igloo/libnvram/"] = {
        "type": "dir",
        "mode": 0o755,
    }

    # For each key in config_nvram, we'll just add it to the FS
    for k, val in config_nvram.items():
        if isinstance(val, str):
            encoded = val.encode()
        elif isinstance(val, int):
            encoded = str(val).encode()  # ???
        else:
            raise ValueError(f"Unknown type for nvram value {k}: {type(val)}")

        config_files[f"/igloo/libnvram/{k}"] = {
            "type": "inline_file",
            "contents": encoded,
            "mode": 0o644,
        }

    _append_build_log(build_log_path, "lib_inject build log start")
    add_lib_inject_all_abis(conf, cache_dir, proj_dir=proj_dir, build_log_path=build_log_path)

    # Assembly-body stubs (lib_inject.stubs with a `body:`) compile down to a
    # static_files binary_patch. This is arch-independent, so emit it once here
    # rather than per-ABI in add_lib_inject_for_abi.
    lib_inject = conf.get("lib_inject", dict())
    stubs_cfg = lib_inject.get("stubs", dict())
    if stubs_cfg and proj_dir:
        from penguin import stubs as stubs_mod

        fs_rel = conf.get("core", dict()).get("fs")
        if fs_rel:
            resolver = stubs_mod.make_fs_offset_resolver(os.path.join(proj_dir, fs_rel))
            try:
                patches = stubs_mod.generate_patches(stubs_cfg, resolver)
                if patches:
                    conf.setdefault("static_files", dict())
                    stubs_mod.merge_patches_into_static_files(conf["static_files"], patches)
                    _append_build_log(
                        build_log_path,
                        f"stubs: emitted binary_patch for {sorted(patches)}",
                    )
            except stubs_mod.StubError as e:
                print(f"FATAL: {e}")
                raise


class Nvram2(Plugin):
    """
    Nvram2 Plugin
    =============

    Tracks and logs NVRAM operations in the guest.

    Attributes
    ----------
    outdir : str
        Output directory for logs.

    Behavior
    --------
    - Subscribes to NVRAM get (hit/miss), set, and clear events.
    - Logs each operation to a CSV file.
    """

    class Args(PluginArgs):
        logging: bool = Field(
            default=True, description="Enable logging of NVRAM get/set operations to nvram.csv."
        )
        persist: bool = Field(
            default=False, description="Persist NVRAM changes (sets and removals) across runs via nvram_state.yaml."
        )

    def __init__(self):
        """
        Initialize the Nvram2 plugin.

        Reads configuration arguments, subscribes to NVRAM events, sets up logging and internal state.

        Returns
        -------
        None
        """
        self.outdir = self.get_arg("outdir")
        if self.get_arg_bool("verbose"):
            self.logger.setLevel("DEBUG")

        config = self.get_arg("conf")
        proj_dir = self.get_arg("proj_dir")
        state_dir = self.get_arg("statedir")
        self.logging_enabled = self.get_arg_bool("logging", default=True)
        self.persist = self.get_arg_bool("persist", default=False)
        self.logger.info(f"logging nvram accesses: {self.logging_enabled}")

        self.log_mask = 0
        if self.logging_enabled:
            self.log_mask |= NVRAM_LOG_GET | NVRAM_LOG_SET
        if self.persist:
            self.log_mask |= NVRAM_LOG_SET

        self.persist_path = os.path.join(state_dir, persisted_file) if state_dir else None

        # Migrate legacy nvram_state.yaml from proj_dir root to statedir if present.
        if self.persist and self.persist_path and proj_dir:
            legacy_path = os.path.join(proj_dir, persisted_file)
            if os.path.exists(legacy_path) and not os.path.exists(self.persist_path):
                try:
                    shutil.move(legacy_path, self.persist_path)
                    self.logger.info(f"migrated nvram state from {legacy_path} to {self.persist_path}")
                except Exception as e:
                    self.logger.warning(f"failed to migrate nvram state from {legacy_path}: {e}")

        config_nvram = config["nvram"] if "nvram" in config else {}
        # Only these keys come back on the next run if their removal isn't saved.
        self.config_keys = set(config_nvram)
        self.state, self.removed = self._load_persisted()
        if self.persist and (self.state or self.removed):
            overridden = [k for k in self.state if k in config_nvram]
            if overridden:
                self.logger.info(f"persisted nvram overrides config.yaml keys: {overridden}")
            dropped = [k for k in config_nvram if k in self.removed]
            if dropped:
                self.logger.info(f"persisted nvram removes config.yaml keys: {dropped}")
            config["nvram"] = {k: v for k, v in {**config_nvram, **self.state}.items()
                               if k not in self.removed}

        cache_dir = Path(proj_dir).resolve() / "qcows" / "cache" if proj_dir else Path(os.path.dirname(os.path.abspath(__file__))).resolve() / "qcows" / "cache"
        os.makedirs(cache_dir, exist_ok=True)
        build_log_path = os.path.join(self.outdir, "lib_inject_build.log")
        prep_config(config, cache_dir, proj_dir=proj_dir, build_log_path=build_log_path)
        # Even at debug level, logging every nvram get/clear can be very verbose.
        # As such, we only debug log nvram sets

        self.log_write("key,operation,value\n")

    def _load_persisted(self) -> tuple[dict, set]:
        """Return (values the guest set, config keys it removed) from earlier runs."""
        if not (self.persist and self.persist_path):
            return {}, set()
        if not os.path.exists(self.persist_path):
            self.logger.info(f"no persisted nvram at {self.persist_path} (first run?)")
            return {}, set()
        try:
            with open(self.persist_path) as f:
                saved = yaml.safe_load(f) or {}
            nvram = dict(saved.get("nvram") or {})
            # Files from before removals were saved have no "removed". A key in
            # both, from a hand edit, keeps its value.
            removed = {str(k) for k in saved.get("removed") or []} - set(nvram)
            self.logger.info(f"loaded {len(nvram)} persisted nvram values and "
                             f"{len(removed)} removals from {self.persist_path}")
            return nvram, removed
        except Exception as e:
            self.logger.warning(f"failed to load persisted nvram from {self.persist_path}: {e}")
            return {}, set()

    def uninit(self) -> None:
        if not (self.persist and self.persist_path):
            return
        saved = {"nvram": self.state}
        if self.removed:
            saved["removed"] = sorted(self.removed)
        try:
            with open(self.persist_path, "w") as f:
                yaml.safe_dump(saved, f, sort_keys=True)
            self.logger.info(f"saved {len(self.state)} nvram values and "
                             f"{len(self.removed)} removals to {self.persist_path}")
        except Exception as e:
            self.logger.warning(f"failed to save persisted nvram to {self.persist_path}: {e}")

    def save_state(self):
        """Snapshot the in-memory NVRAM changes for restore continuity."""
        return {"state": dict(self.state), "removed": sorted(self.removed)}

    def load_state(self, data) -> None:
        """Restore the NVRAM changes captured at snapshot time."""
        saved = (data or {}).get("state")
        if isinstance(saved, dict):
            removed = set(data.get("removed") or [])
            self.state = {k: v for k, v in {**self.state, **saved}.items() if k not in removed}
            self.removed = (self.removed | removed) - set(saved)
            self.logger.info("restored %d nvram values and %d removals from snapshot",
                             len(saved), len(removed))

    def log_write(self, entry: str) -> None:
        """
        Write a log entry to the CSV file.

        Parameters
        ----------
        entry : str
            Log entry to write

        Returns
        -------
        None
        """
        if self.logging_enabled:
            with open(f"{self.outdir}/{log}", "a") as f:
                f.write(entry)

    @plugins.subscribe(plugins.Events, "igloo_nvram_get_hit")
    def on_nvram_get_hit(self, regs, key: str) -> None:
        """
        Handles an NVRAM get hit event.

        Parameters
        ----------
        regs : object
            CPU register/context (opaque, framework-specific)
        key : str
            NVRAM key accessed

        Returns
        -------
        None
        """
        return self.on_nvram_get(regs, key, True)

    @plugins.subscribe(plugins.Events, "igloo_nvram_get_miss")
    def on_nvram_get_miss(self, regs, key: str) -> None:
        """
        Handles an NVRAM get miss event.

        Parameters
        ----------
        regs : object
            CPU register/context (opaque, framework-specific)
        key : str
            NVRAM key accessed

        Returns
        -------
        None
        """
        return self.on_nvram_get(regs, key, False)

    def on_nvram_get(self, regs, key: str, hit: bool) -> None:
        """
        Logs an NVRAM get operation (hit or miss).

        Parameters
        ----------
        regs : object
            CPU register/context (opaque, framework-specific)
        key : str
            NVRAM key accessed
        hit : bool
            True if get was a hit, False if miss

        Returns
        -------
        None
        """
        if "/" not in key:
            return 0
        key = key.split("/")[-1]  # It's the full /igloo/libnvram_tmpfs/keyname path

        status = "hit" if hit else "miss"
        self.log_write(f"{key},{status},\n")
        if regs is not None:
            self.panda.arch.set_arg(regs, 1, 0)
        return 0
        # self.logger.debug(f"nvram get {key} {status}")

    @plugins.subscribe(plugins.Events, "igloo_nvram_set")
    def on_nvram_set(self, regs, key: str, newval: str) -> None:
        """
        Handles and logs an NVRAM set operation.

        Parameters
        ----------
        regs : object
            CPU register/context (opaque, framework-specific)
        key : str
            NVRAM key being set
        newval : str
            New value being set

        Returns
        -------
        None
        """
        if "/" not in key:
            return 0
        key = key.split("/")[-1]  # It's the full /igloo/libnvram_tmpfs/keyname path
        self.log_write(f"{key},set,{newval}\n")
        self.state[key] = newval
        self.removed.discard(key)
        if regs is not None:
            self.panda.arch.set_arg(regs, 1, 0)
        self.logger.debug(f"nvram set {key} {newval}")
        return 0

    @plugins.subscribe(plugins.Events, "igloo_nvram_clear")
    def on_nvram_clear(self, regs, key: str) -> None:
        """
        Handles and logs an NVRAM clear operation.

        Parameters
        ----------
        regs : object
            CPU register/context (opaque, framework-specific)
        key : str
            NVRAM key being cleared

        Returns
        -------
        None
        """
        if "/" not in key:
            return 0
        key = key.split("/")[-1]  # It's the full /igloo/libnvram_tmpfs/keyname path
        self.log_write(f"{key},clear,\n")
        self.state.pop(key, None)
        if key in self.config_keys:
            self.removed.add(key)
        if regs is not None:
            self.panda.arch.set_arg(regs, 1, 0)
        return 0
        # self.logger.debug(f"nvram clear {key}")
        # self.logger.debug(f"nvram clear {key}")

    @plugins.subscribe(plugins.Events, "igloo_nvram_logging_enabled")
    def on_nvram_logging_enabled(self, regs,) -> None:
        """
        Returns the NVRAM_LOG_* bitmask telling the guest which nvram ops to report.

        Parameters
        ----------
        regs : object
            CPU register/context (opaque, framework-specific)

        Returns
        -------
        None
        """
        rval = self.log_mask
        self.logger.debug(f"nvram logging enabled query, returning {rval}")
        if regs is not None:
            self.panda.arch.set_retval(regs, rval)
        return rval
