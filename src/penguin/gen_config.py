"""
penguin.gen_config
==================

Configuration generation utilities for the Penguin emulation environment.

This module provides functions and classes for analyzing extracted filesystems,
running static analyses, generating configuration files and patches, and handling
config creation via CLI or programmatically.
"""

import click
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import yaml

from copy import deepcopy

from pathlib import Path
from penguin import getColoredLogger

from .defaults import (
    default_plugin_path,
    default_version as DEFAULT_VERSION,
)
from .init_plugin import InitContext
from .init_runner import (
    InitPluginRunner,
    _norm_name,
    discover_init_plugins,
    load_manifest,
)
from penguin.penguin_config import CONFIG_VALUES, dump_config, load_unpatched_config

logger = getColoredLogger("penguin.gen_config")

# Values the base patch computes that penguin init writes into config.yaml
# instead of static_patches/base.yaml, so editing them there takes effect.
# Projects made before this keep them in base.yaml and keep working: refresh
# only moves a value out of base.yaml when config.yaml already sets it.
BASE_PATCH = "base"
# BasePatch.UNKNOWN_INIT: never proposed back to the user.
UNKNOWN_INIT = "UNKNOWN_FIX_ME"
# First line of a config.yaml.new written by refresh (so a later refresh
# knows it may remove it).
PROPOSAL_HEADER = "# Written by penguin refresh."


def _get_path(d, path):
    """d[a][b] for path "a.b", or None."""
    node = d
    for part in path.split("."):
        if not isinstance(node, dict):
            return None
        node = node.get(part)
    return node


def base_manifest_entry(manifest: dict) -> dict:
    """The manifest entry of the plugin that generated the base patch."""
    for entry in manifest.values():
        if isinstance(entry, dict) and entry.get("patch_name") == BASE_PATCH:
            return entry
    return {}


def record_generated_values(patches: dict, manifest: dict) -> None:
    """
    Record core.arch, core.kernel and env.igloo_init as the base patch
    generated them in its manifest entry (``generated``), wherever they end
    up. Refresh compares against this to tell an analysis change from a
    user edit; the loader uses it to recognise init-written values.
    Call before :func:`lift_config_values` and before the manifest is written.
    """
    entry = patches.get(BASE_PATCH)
    if not entry or not isinstance(entry[0], dict):
        return
    generated = {}
    for key in CONFIG_VALUES:
        value = _get_path(entry[0], key)
        if value is not None:
            generated[key] = str(value)
    target = base_manifest_entry(manifest)
    if target:
        target["generated"] = generated


def lift_config_values(patches: dict, keys=CONFIG_VALUES) -> dict:
    """
    Remove ``keys`` from the generated base patch and return them as
    ``{dotted_key: value}``; the caller writes them into config.yaml.

    When core.arch is lifted, the base patch's ``/igloo/serial`` device goes
    too: its major/minor depend on the arch, and the loader fills it in from
    core.arch when no layer sets it, so an edited arch gets the right one.

    :param patches: ``{patch_name: (patch_dict, enabled)}``; edited in place.
    """
    entry = patches.get(BASE_PATCH)
    if not entry or not isinstance(entry[0], dict):
        return {}
    data = entry[0]
    lifted = {}
    for key in keys:
        section, leaf = key.split(".")
        node = data.get(section)
        if isinstance(node, dict) and leaf in node:
            lifted[key] = node.pop(leaf)
            if not node:
                del data[section]
    if "core.arch" in lifted:
        (data.get("static_files") or {}).pop("/igloo/serial", None)
    return lifted


def init_plugin_search_dirs(proj_dir: str | Path, extra_dirs=()) -> list:
    """
    Directories scanned for init plugins, lowest to highest precedence:
    built-ins under <plugin_path>/init, then the project's plugins.d/, then
    any explicitly passed directories.
    """
    return [
        Path(default_plugin_path, "init"),
        Path(proj_dir, "plugins.d"),
        *[Path(d) for d in extra_dirs],
    ]


class ConfigBuilder:
    '''
    Given a filesystem and an output directory, create a configuration
    and initialize the output directory as necessary.
    '''
    PATCH_DIR: str = "static_patches"

    def __init__(
        self,
        fs_archive: str,
        output_dir: str | Path,
        jobs: int | None = None,
        init_plugin_dirs=(),
        enable=(),
        disable=(),
        arch: str | None = None,
    ) -> None:
        self.arch = arch
        # Create a 'base' directory for analysis results, copy fs into it
        base_dir = Path(output_dir, "base")
        base_dir.mkdir(exist_ok=True, parents=True)
        archive_fs = Path(base_dir, "fs.tar.gz")
        shutil.copy(fs_archive, archive_fs)

        # Extract the filesystem into base_dir/fs
        extracted_fs = base_dir / "extracted"
        extract_fs_archive(archive_fs, extracted_fs)

        try:
            # Run the init plugins: static analyses inform config generation
            # (e.g., what's the arch, what's the init prog) and subsequent
            # analyses after a run (i.e., guiding refinement); patch plugins
            # produce the config patches.
            ctx = InitContext(
                fs_archive=archive_fs,
                extracted_fs=extracted_fs,
                proj_dir=output_dir,
                static_dir=Path(output_dir, "static"),
                patch_dir=Path(output_dir, self.PATCH_DIR),
                options={"enable": tuple(enable), "arch": arch},
            )
            all_classes = discover_init_plugins(
                init_plugin_search_dirs(output_dir, init_plugin_dirs)
            )
            if not all_classes:
                raise RuntimeError(
                    "No init plugins discovered - is the plugin path "
                    f"({default_plugin_path}/init) available?"
                )
            disabled = {_norm_name(d) for d in disable}
            plugin_classes = [
                c for c in all_classes if _norm_name(c.__name__) not in disabled
            ]
            # Recorded in the generated config; drives `penguin refresh`
            init_plugin_record = {
                c.__name__: {"enabled": _norm_name(c.__name__) not in disabled}
                for c in all_classes
            }
            logger.debug(f"Running {len(plugin_classes)} init plugins")
            runner = InitPluginRunner(plugin_classes, ctx, jobs=jobs)
            patches = runner.run()
            # arch, kernel and init go into config.yaml, not base.yaml
            record_generated_values(patches, runner.manifest)
            values = lift_config_values(patches)
            runner.render_patches(patches)

            # Generate our base config including our list of patches
            config = self.generate_initial_config(patches, init_plugin_record, values)

            # Dump it to disk, leaving out schema defaults that a generated
            # patch overrides (they would have no effect, and would look like
            # a setting the user can change there).
            dump_config(config, os.path.join(output_dir, "config.yaml"),
                        omit_defaults=overridden_defaults(patches))

        finally:
            # Always clean up extracted filesystem
            shutil.rmtree(extracted_fs)

    def generate_initial_config(self, patches: dict, init_plugins: dict | None = None,
                                values: dict | None = None) -> dict:
        '''
        Generate the initial configuration dictionary.

        :param patches: Dictionary of patches.
        :type patches: dict
        :param init_plugins: Init plugin record for the init_plugins section.
        :param values: ``{dotted_key: value}`` from :func:`lift_config_values`
            (core.arch, core.kernel, env.igloo_init).
        :return: Initial configuration dictionary.
        :rtype: dict
        '''
        values = values or {}

        patch_filenames = []

        for patch_name, (_, enabled) in patches.items():
            if enabled:
                patch_filenames.append(f"{self.PATCH_DIR}/{patch_name}.yaml")

        core = {}
        # core.arch is also what `penguin refresh` uses instead of detecting.
        arch = values.get("core.arch") or self.arch
        if arch:
            core["arch"] = arch
        if values.get("core.kernel"):
            core["kernel"] = values["core.kernel"]
        env = {}
        if "env.igloo_init" in values:
            env["igloo_init"] = values["env.igloo_init"]
        # core.root_shell is not written: it is set by the interaction-mode
        # patches (manual turns it on), so a value here would have no effect.
        return {
            "core": {
                **core,
                "show_output": False,
                "strace": False,
                "ltrace": False,
                "version": DEFAULT_VERSION,
                "auto_patching": True,
            },
            "patches": patch_filenames,
            "env": env,
            "blocked_signals": [],
            "netdevs": [],
            "lib_inject": {},
            "pseudofiles": {},
            "static_files": {},
            "plugins": {},
            "init_plugins": init_plugins or {},
            "nvram": {},
        }


def overridden_defaults(patches: dict) -> list:
    """
    Option paths that an enabled generated patch sets to something other than
    the schema default. Writing the default for these into config.yaml would
    be overridden by the patch (see ``penguin validate --explain``).

    :param patches: ``{patch_name: (patch_dict, enabled)}`` from the runner.
    """
    from penguin.penguin_config import provenance

    out = []
    for data, enabled in patches.values():
        if not enabled or not isinstance(data, dict):
            continue
        for path, value in provenance.flatten(data):
            default = provenance.schema_default(path)
            if default is provenance.MISSING:
                continue
            if provenance.plain(value) != provenance.plain(default) and path not in out:
                out.append(path)
    return out


def extract_fs_archive(archive: str | Path, dest: str | Path) -> None:
    """Extract a root filesystem archive and normalize permissions so the
    current (fakeroot) user can read everything."""
    dest = Path(dest)
    dest.mkdir()
    subprocess.check_output(["tar", "-xf", str(archive), "-C", str(dest)])

    # ensure every file is readable by the current user
    subprocess.check_output(
        ["find", str(dest), "-type", "f", "-exec", "chmod", "u+r", "{}", "+"])

    # ensure every directory is readable by the current user (requires exec)
    subprocess.check_output(
        ["find", str(dest), "-type", "d", "-exec", "chmod", "u+rx", "{}", "+"])


def initialize_and_build_config(
    fs: str,
    out: str | None = None,
    artifacts_dir: str | None = None,
    jobs: int | None = None,
    init_plugin_dirs=(),
    enable=(),
    disable=(),
    arch: str | None = None,
) -> str:
    """
    Given a filesystem as a .tar.gz analyze it to create a configuration file.
    Out is the path to the config to produce.
    Use artifacts_dir as scratch space while analyzing.

    :param fs: Path to filesystem archive (.tar.gz).
    :type fs: str
    :param out: Path to output config file.
    :type out: str or None
    :param artifacts_dir: Path to artifacts directory.
    :type artifacts_dir: str or None
    :param jobs: Init plugin thread pool size (default: cpu count).
    :param init_plugin_dirs: Extra directories to search for init plugins.
    :param enable: Init plugin names to force-enable (their patches join the
        config's patches list even if disabled by default).
    :param disable: Init plugin names to skip entirely.
    :param arch: Guest architecture to use instead of detecting it.

    :return: Path to generated config file.
    :rtype: str

    :raises RuntimeError: If firmware file is not found.
    :raises ValueError: If input file is not a .tar.gz archive.
    """
    logger.info(f"Generating new configuration for {fs}...")

    if not os.path.isfile(fs):
        raise RuntimeError(f"Fatal: firmware file not found: {fs}")

    if not fs.endswith(".tar.gz"):
        raise ValueError(
            f"Penguin should begin post extraction and be given a .tar.gz archive of a root fs, not {fs}"
        )

    if artifacts_dir is None:
        tmpdir = tempfile.TemporaryDirectory()
        output_dir = tmpdir.name
    else:
        tmpdir = None
        output_dir = Path(artifacts_dir)
        output_dir.mkdir(exist_ok=True)

    if out is None:
        out = os.path.join(*[output_dir, "base", "config.yaml"])

    # If we create files (e.g., base/*.yaml, output/*.yaml), we want them to be
    # readable/writable by everyone since non-container users will want to access them
    os.umask(0o000)

    # Generate our config and patches
    ConfigBuilder(
        fs, output_dir,
        jobs=jobs,
        init_plugin_dirs=init_plugin_dirs,
        enable=enable,
        disable=disable,
        arch=arch,
    )

    outfile = os.path.join(output_dir, "config.yaml")

    # config is a path to output_dir/base/config.yaml
    if not shutil._samefile(outfile, out):
        shutil.copyfile(outfile, out)

    if tmpdir:
        tmpdir.cleanup()

    return out


def refresh_project(
    proj_dir: str,
    jobs: int | None = None,
    init_plugin_dirs=(),
    enable=(),
    disable=(),
    only=(),
    update_config: bool = True,
) -> bool:
    """
    Re-run init plugins inside an existing project, refreshing static/ and
    static_patches/ and (optionally) reconciling the config's patches list.

    The user's config.yaml is never rewritten wholesale: only the `patches:`
    and `init_plugins:` sections are updated, after backing the file up to
    config.yaml.bak. Patch files the user edited since generation are
    preserved (new content lands in <name>.yaml.new), and so are files with no
    record of what penguin generated.

    core.arch, core.kernel and env.igloo_init that config.yaml sets are left
    out of the regenerated base.yaml (projects from ``penguin init`` keep them
    in config.yaml). Refresh does not edit them: when detection now finds a
    different kernel or init, it writes config.yaml.new with the new values.

    The config's init_plugins: section is the source of truth for which
    plugins run; entries with enabled=false are skipped. CLI --enable/--disable
    override per-invocation, and --only restricts execution to the named
    plugins (everything else keeps its current outputs; shared analyses are
    still computed on demand).

    :return: True on success.
    """
    proj = Path(proj_dir)
    config_path = proj / "config.yaml"
    fs_archive = proj / "base" / "fs.tar.gz"
    if not config_path.is_file():
        raise RuntimeError(f"No config.yaml in {proj} - not a penguin project?")
    if not fs_archive.is_file():
        raise RuntimeError(f"No base/fs.tar.gz in {proj} - cannot re-analyze")

    config = load_unpatched_config(config_path)
    recorded = config.get("init_plugins") or {}
    # A core.arch the user set in config.yaml replaces detection, so the
    # regenerated base patch (kernel, serial device, utilities) matches it.
    arch = (config.get("core") or {}).get("arch")
    if arch:
        logger.info(f"Using core.arch {arch!r} from {config_path} instead of detecting it")
    # Values config.yaml holds stay out of base.yaml (else base.yaml would
    # override them); a project from an older penguin keeps them in base.yaml.
    in_config = [k for k in CONFIG_VALUES if _get_path(config, k) is not None]
    base_file = proj / ConfigBuilder.PATCH_DIR / f"{BASE_PATCH}.yaml"
    try:
        old_base = load_unpatched_config(base_file) if base_file.is_file() else {}
    except Exception:  # noqa: BLE001 - unreadable: treat as unset
        old_base = {}
    old_base = old_base if isinstance(old_base, dict) else {}

    all_classes = discover_init_plugins(
        init_plugin_search_dirs(proj, init_plugin_dirs)
    )
    if not all_classes:
        raise RuntimeError(
            "No init plugins discovered - is the plugin path "
            f"({default_plugin_path}/init) available?"
        )

    # Which plugins should run: recorded enabled=false and CLI --disable skip;
    # CLI --enable overrides a recorded disable; --only restricts further.
    cli_enable = {_norm_name(x) for x in enable}
    cli_disable = {_norm_name(x) for x in disable}
    recorded_disabled = {
        _norm_name(name)
        for name, entry in recorded.items()
        if isinstance(entry, dict) and entry.get("enabled") is False
    }
    skip = (recorded_disabled - cli_enable) | cli_disable
    if only:
        only_norm = {_norm_name(x) for x in only}
        unknown = only_norm - {_norm_name(c.__name__) for c in all_classes}
        if unknown:
            raise RuntimeError(f"--only names not found: {sorted(unknown)}")
        skip |= {
            _norm_name(c.__name__)
            for c in all_classes
            if _norm_name(c.__name__) not in only_norm
        }

    previous_manifest = load_manifest(proj / "static")

    extracted_fs = proj / "base" / "extracted.refresh"
    if extracted_fs.exists():
        shutil.rmtree(extracted_fs)
    extract_fs_archive(fs_archive, extracted_fs)
    try:
        ctx = InitContext(
            fs_archive=fs_archive,
            extracted_fs=extracted_fs,
            proj_dir=proj,
            static_dir=proj / "static",
            patch_dir=proj / ConfigBuilder.PATCH_DIR,
            options={"enable": tuple(enable), "arch": arch},
        )
        runner = InitPluginRunner(all_classes, ctx, jobs=jobs, skip=skip)
        patches = runner.run()
        record_generated_values(patches, runner.manifest)
        values = lift_config_values(patches, in_config)
        runner.merge_previous_manifest(previous_manifest)
        rendered = runner.render_patches(patches, previous_manifest=previous_manifest)
    finally:
        shutil.rmtree(extracted_fs)

    ran = [c.__name__ for c in all_classes if _norm_name(c.__name__) not in skip]
    logger.info(
        f"Refreshed {len(ran)} init plugins"
        + (f" ({len(rendered['preserved'])} patch files kept as they were)"
           if rendered["preserved"] else "")
    )

    if update_config:
        _reconcile_config(
            config_path, config, patches, rendered, runner.manifest,
            all_classes, skip, recorded,
        )
    _report_config_values(
        config_path, config, values,
        old_base={k: _get_path(old_base, k) for k in values},
        previous=base_manifest_entry(previous_manifest).get("generated") or {},
        base_preserved=BASE_PATCH in rendered["preserved"],
    )
    logger.info(f"Refreshed init analyses in {proj}")
    _report_kept_patches(rendered)
    return True


def _report_kept_patches(rendered: dict) -> None:
    """Say last, where it is read, that the project does not use the new
    version of some patches yet, and how to change that."""
    if not rendered["preserved"]:
        return
    files = {name: f"{ConfigBuilder.PATCH_DIR}/{name}.yaml" for name in rendered["preserved"]}
    first = next(iter(files.values()))
    logger.warning(
        "Refresh kept these patch files, so the project does not use their new versions yet:\n"
        + "".join(
            f"  {file} ({'may be edited: no record' if name in rendered['unrecorded'] else 'edited'})\n"
            for name, file in files.items())
        + "The new version of each is next to it. In the project directory, for example:\n"
        f"  compare:  diff {first} {first}.new\n"
        f"  take it:  mv {first}.new {first}"
    )


def _report_config_values(
    config_path: Path,
    config: dict,
    values: dict,
    old_base: dict,
    previous: dict,
    base_preserved: bool,
) -> None:
    """
    Refresh never edits core.arch, core.kernel or env.igloo_init in
    config.yaml. For each one config.yaml sets (``values`` holds what the
    analyses generated now):

    - if static_patches/base.yaml used to set it, refresh just moved it out
      (or could not, because base.yaml is user-edited): say so;
    - otherwise, if the analysis result changed since the last init/refresh
      (``previous``, from the manifest) and differs from config.yaml, propose
      the new value in config.yaml.new. A user's own choice is not proposed
      over again while the analysis keeps returning the same thing.

    A config.yaml.new written by an earlier refresh is removed once
    config.yaml agrees with the analyses.
    """
    name = config_path.name
    base_rel = f"{ConfigBuilder.PATCH_DIR}/{BASE_PATCH}.yaml"
    proposals = {}
    agree = True
    for key, new in values.items():
        current = _get_path(config, key)
        if old_base.get(key) is not None:
            was = old_base[key]
            if base_preserved:
                logger.warning(
                    f"{key}: {base_rel} was edited (or its origin is not "
                    f"recorded), so refresh wrote the new version to {base_rel}.new and {base_rel} still sets "
                    f"{was!r}, overriding {current!r} from {name}. Merge "
                    f"{base_rel}.new (it leaves {key} out) or delete {key} "
                    f"from {base_rel}."
                )
            elif str(was) != str(current):
                logger.warning(
                    f"{key}: now taken from {name} ({current!r}); {base_rel} "
                    f"used to set {was!r}"
                )
            else:
                logger.info(f"{key}: now set only in {name}")
            continue
        if key == "core.arch":
            continue  # refresh used config.yaml's arch: nothing to propose
        if str(new) != str(current) and new != UNKNOWN_INIT:
            agree = False
            if key in previous and str(previous[key]) != str(new):
                proposals[key] = (current, new)

    new_path = config_path.with_name(name + ".new")
    if proposals:
        proposed = deepcopy(config)
        for key, (_current, new) in proposals.items():
            section, leaf = key.split(".")
            proposed.setdefault(section, {})[leaf] = new
        header = [PROPOSAL_HEADER,
                  f"# The analyses now pick different values than {name} has for:"]
        header += [f"#   {k}: {cur!r} in {name}, analysis now {new!r}"
                   for k, (cur, new) in proposals.items()]
        header.append(f"# Merge what you want into {name}; the rest of this file "
                      f"is a copy of {name}.")
        with open(new_path, "w") as f:
            f.write("\n".join(header) + "\n")
            yaml.dump(proposed, f, sort_keys=False)
        for key, (cur, new) in proposals.items():
            logger.warning(
                f"{key}: {name} has {cur!r}, the analysis now chose {new!r} "
                f"(it chose {previous[key]!r} before); {name} is unchanged"
            )
        logger.warning(f"Wrote {new_path} with the new values; merge what you want to keep")
    elif agree and new_path.is_file():
        try:
            with open(new_path) as f:
                ours = f.readline().startswith(PROPOSAL_HEADER)
        except OSError:
            ours = False
        if ours:
            new_path.unlink()
            logger.info(f"Removed {new_path}: {name} now matches the analyses")


def _reconcile_config(
    config_path: Path,
    config: dict,
    patches: dict,
    rendered: dict,
    manifest: dict,
    all_classes,
    skip: set,
    recorded: dict,
) -> None:
    """
    Update the patches: and init_plugins: sections of an existing config.
    Everything else in the file is left untouched (but yaml comments and
    formatting are not preserved; a backup is written to config.yaml.bak).
    """
    patch_dir = ConfigBuilder.PATCH_DIR
    existing = list(config.get("patches") or [])

    # Order lookup for insertion position, from the (merged) manifest
    order_of = {}
    for entry in manifest.values():
        if entry.get("patch_file"):
            order_of[f"{patch_dir}/{entry['patch_file']}"] = entry.get("order", 1000)

    added, removed = [], []

    # Add newly generated+enabled patches missing from the list, at the
    # position their order implies (entries with unknown order are skipped
    # when comparing - user patches keep their place).
    for name, (_data, enabled) in patches.items():
        fname = f"{patch_dir}/{name}.yaml"
        if not enabled or name not in rendered["written"] or fname in existing:
            continue
        idx = 0
        for i, entry in enumerate(existing):
            entry_order = order_of.get(entry)
            if entry_order is not None and entry_order <= order_of.get(fname, 1000):
                idx = i + 1
        existing.insert(idx, fname)
        added.append(fname)

    # Drop entries whose patch files no longer exist
    for entry in list(existing):
        if entry.startswith(f"{patch_dir}/") and not Path(config_path.parent, entry).is_file():
            existing.remove(entry)
            removed.append(entry)

    # Refresh the init_plugins record: keep user's enabled=false entries,
    # append newly discovered plugins.
    new_record = dict(recorded)
    for c in all_classes:
        if c.__name__ not in new_record:
            new_record[c.__name__] = {"enabled": _norm_name(c.__name__) not in skip}
            logger.info(f"Recording newly discovered init plugin {c.__name__}")

    if not added and not removed and new_record == recorded:
        logger.info("Config already up to date")
        return

    backup = config_path.with_suffix(".yaml.bak")
    shutil.copy2(config_path, backup)
    config["patches"] = existing
    config["init_plugins"] = new_record
    with open(config_path, "w") as f:
        yaml.dump(config, f, sort_keys=False)

    for fname in added:
        logger.info(f"config patches: added {fname}")
    for fname in removed:
        logger.info(f"config patches: removed {fname} (file no longer exists)")
    logger.info(f"Updated {config_path} (backup at {backup})")


def fakeroot_gen_config(
    fs: str,
    out: str,
    artifacts_dir: str,
    verbose: int,
    jobs: int | None = None,
    init_plugin_dirs=(),
    enable=(),
    disable=(),
    arch: str | None = None,
) -> str | None:
    """
    Run config generation under fakeroot.

    :param fs: Path to filesystem archive.
    :type fs: str
    :param out: Path to output config file.
    :type out: str
    :param artifacts_dir: Path to artifacts directory.
    :type artifacts_dir: str
    :param verbose: Verbosity level.
    :type verbose: int
    :param jobs: Init plugin thread pool size.
    :param init_plugin_dirs: Extra directories to search for init plugins.
    :param enable: Init plugin names to force-enable.
    :param disable: Init plugin names to skip entirely.
    :param arch: Guest architecture to use instead of detecting it.
    :return: Path to generated config file or None.
    :rtype: str or None
    """
    o = Path(out)
    cmd = [
        "fakeroot",
        "gen_config",
        "generate",
        "--fs", str(fs),
        "--out", str(o),
        "--artifacts", artifacts_dir,
    ]
    if jobs:
        cmd.extend(["--jobs", str(jobs)])
    for d in init_plugin_dirs:
        cmd.extend(["--init-plugin-path", str(d)])
    for name in enable:
        cmd.extend(["--enable", name])
    for name in disable:
        cmd.extend(["--disable", name])
    if arch:
        cmd.extend(["--arch", arch])
    if verbose:
        cmd.extend(["--verbose"])
    p = subprocess.Popen(cmd, stdout=sys.stdout, stderr=sys.stderr)
    p.wait()
    if o.exists():
        return str(o)


def fakeroot_refresh(
    proj_dir: str,
    verbose: int = 0,
    jobs: int | None = None,
    init_plugin_dirs=(),
    enable=(),
    disable=(),
    only=(),
    update_config: bool = True,
) -> bool:
    """
    Run `gen_config refresh` under fakeroot (always in a fresh subprocess so
    the plugin-manager singleton never collides with a running emulation).

    :return: True if the refresh subprocess succeeded.
    """
    cmd = [
        "fakeroot",
        "gen_config",
        "refresh",
        "--project", str(proj_dir),
    ]
    if jobs:
        cmd.extend(["--jobs", str(jobs)])
    for d in init_plugin_dirs:
        cmd.extend(["--init-plugin-path", str(d)])
    for name in enable:
        cmd.extend(["--enable", name])
    for name in disable:
        cmd.extend(["--disable", name])
    for name in only:
        cmd.extend(["--only", name])
    if not update_config:
        cmd.append("--no-update-config")
    if verbose:
        cmd.append("--verbose")
    p = subprocess.Popen(cmd, stdout=sys.stdout, stderr=sys.stderr)
    p.wait()
    return p.returncode == 0


@click.group()
def main() -> None:
    """Penguin config generation (runs under fakeroot)."""


@main.command()
@click.option("--fs", required=True, help="Path to a filesystem archive")
@click.option("--out", required=True, help="Path to a config to be created")
@click.option("--artifacts", default=None, help="Path to a directory for artifacts")
@click.option("--jobs", default=None, type=int, help="Init plugin thread pool size (default: cpu count)")
@click.option("--init-plugin-path", multiple=True, help="Extra directory to search for init plugins (repeatable)")
@click.option("--enable", multiple=True, help="Init plugin name to force-enable (repeatable)")
@click.option("--disable", multiple=True, help="Init plugin name to skip (repeatable)")
@click.option("--arch", default=None, help="Guest architecture to use instead of detecting it")
@click.option("-v", "--verbose", count=True)
def generate(
    fs: str,
    out: str,
    artifacts: str | None,
    jobs: int | None,
    init_plugin_path: tuple,
    enable: tuple,
    disable: tuple,
    arch: str | None,
    verbose: int,
) -> str | None:
    """Generate a new config from a filesystem archive."""
    if verbose:
        logger.setLevel(logging.DEBUG)

    try:
        # Return a path to a config if we generate one
        return initialize_and_build_config(
            fs, out, artifacts,
            jobs=jobs,
            init_plugin_dirs=init_plugin_path,
            enable=enable,
            disable=disable,
            arch=arch,
        )
    except NotImplementedError as e:
        # Raised for unsupported architecture - don't need a full traceback, place in result file
        result_dir = os.path.dirname(out)
        if not os.path.isdir(result_dir):
            os.makedirs(result_dir)
        with open(os.path.join(result_dir, "result"), "w") as f:
            f.write(str(e)+"\n")
        logger.error(e)  # Here we use .error to print the message without the traceback
        return None
    except Exception as e:
        # Otherwise log error to results directory and with logger
        # Then return None
        # Ensure we have a directory to write result into
        result_dir = os.path.dirname(out)
        if not os.path.isdir(result_dir):
            os.makedirs(result_dir)
        with open(os.path.join(result_dir, "result"), "w") as f:
            f.write(str(e)+"\n")
        logger.error(f"Error! Could not generate config for {fs}")
        logger.exception(e)  # Full traceback
        return None


@main.command()
@click.option("--project", required=True, help="Path to an existing penguin project")
@click.option("--jobs", default=None, type=int, help="Init plugin thread pool size (default: cpu count)")
@click.option("--init-plugin-path", multiple=True, help="Extra directory to search for init plugins (repeatable)")
@click.option("--enable", multiple=True, help="Init plugin name to force-enable (repeatable)")
@click.option("--disable", multiple=True, help="Init plugin name to skip (repeatable)")
@click.option("--only", multiple=True, help="Only re-run these init plugins (repeatable)")
@click.option("--update-config/--no-update-config", default=True,
              help="Reconcile the config's patches/init_plugins sections (default: on)")
@click.option("-v", "--verbose", count=True)
def refresh(
    project: str,
    jobs: int | None,
    init_plugin_path: tuple,
    enable: tuple,
    disable: tuple,
    only: tuple,
    update_config: bool,
    verbose: int,
) -> None:
    """Re-run init plugins inside an existing project."""
    if verbose:
        logger.setLevel(logging.DEBUG)

    # Match init's umask: generated files must be usable by non-container users
    os.umask(0o000)
    try:
        refresh_project(
            project,
            jobs=jobs,
            init_plugin_dirs=init_plugin_path,
            enable=enable,
            disable=disable,
            only=only,
            update_config=update_config,
        )
    except Exception as e:
        logger.error(f"Refresh failed: {e}")
        if verbose:
            logger.exception(e)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
