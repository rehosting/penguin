#!/usr/bin/env python3

import click
import logging
import os
import shutil
import signal
import subprocess
import glob
from os.path import join
from pathlib import Path
import sys
import hashlib
import json
import tempfile
import time
import art

from penguin import VERSION, getColoredLogger, yaml
from yamlcore import CoreLoader

from .common import get_inits_from_proj
from .gen_config import fakeroot_gen_config, fakeroot_refresh
from .manager import GRACEFUL_STOP, PandaRunner, calculate_score, stop_exit_code
from .run_summary import write_run_summary
from . import snapshots
from penguin.penguin_config import load_config

from .plugin_manager import find_local_plugins
from .compose import drop_empty_output_dir, next_numbered_output_dir, run_compose, scaffold_compose
from .utils_cli import utils as _utils_group

logger = getColoredLogger("penguin")


def _resolve_project_and_config(project_dir, config):
    """
    Normalize a (project_dir, config) pair the way `run` and `validate` expect.

    Accepts a project directory or, for backwards compatibility, a path to a
    config file inside one. Returns (project_dir, config) with both resolved to
    existing absolute paths, raising ValueError if no config can be found.
    """
    if not os.path.isabs(project_dir):
        project_dir = os.path.join(os.getcwd(), project_dir)

    if os.path.isfile(project_dir) or project_dir.endswith("/config.yaml"):
        config = project_dir
        project_dir = os.path.dirname(config)

    if not config and os.path.isdir(project_dir) and os.path.exists(
        os.path.join(project_dir, "config.yaml")
    ):
        config = os.path.join(project_dir, "config.yaml")

    if config is None:
        raise ValueError(
            f"Could not find config and none was provided. Auto-checked {project_dir} for config.yaml"
        )

    if not Path(config).exists():
        raise ValueError(f"Config file does not exist: {config}")

    return project_dir, config


def _validate_project(proj_dir, config_path):
    if not os.path.isdir(proj_dir):
        raise RuntimeError(f"Project directory not found: {proj_dir}")

    if not os.path.isfile(config_path):
        raise RuntimeError(f"Config file not found: {config_path}")

    try:
        config = load_config(proj_dir, config_path)
    except UnicodeDecodeError:
        raise RuntimeError(
            f"Config file {config_path} is not a valid unicode YAML file. Is it a firmware file instead of a configuration?"
        )

    # XXX: Should we put this in results somewhere?
    # from .penguin_config import load_config
    # dump_config(config, config_path+".realized")
    return config


def _warn_if_no_timeout(timeout, config):
    """Say how a run without a timeout should be ended.

    Several result files are written only when plugins unload at the end of a
    run. A run with no timeout ends only when it is stopped, and a hard kill
    skips that step. Returns True if it warned.
    """
    if timeout is not None or config.get("core", {}).get("timeout") is not None:
        return False
    logger.warning(
        "No timeout set (core.timeout / --timeout): the run continues until it "
        "is stopped. Stop it with Ctrl+C, `penguin down` or `docker stop` (not "
        "a hard kill) so plugins unload and the final result files "
        "(health_final.yaml, env_missing.yaml, ...) are written."
    )
    return True


def run_from_config(proj_dir, config_path, output_dir, timeout=None, verbose=False,
                    from_snapshot=None, ignore_saved_config=False):
    """Run one config, score it and write its summary. Returns how the
    emulation ended (``end_reason`` in summary.json), or None if unknown."""
    config = _validate_project(proj_dir, config_path)
    _warn_if_no_timeout(timeout, config)

    # You already have a config, let's just run it. This is what happens
    # in each iterative run normally. Here we just do it directly.
    # Only needs a single thread, regardless of nthreads.

    # PandaRunner allows us to override the init from what's specified in the
    # config if necessary. If we don't have an init, go find a default, otherwise
    # use the one specified in the config.
    specified_init = None
    if config.get("env", {}).get("igloo_init", None) is None:
        options = get_inits_from_proj(proj_dir)
        if len(options):
            logger.info(
                f"Config does not specify init. Selecting first option: {options[0]}."
                + (
                    (" Other options are: " + ", ".join(options[1:]))
                    if len(options) > 1
                    else ""
                )
            )
            specified_init = options[0]
        else:
            raise RuntimeError(
                "Static analysis failed to identify an init script. Please specify one in your config under env.igloo_init"
            )

    extra_env = {}
    if from_snapshot:
        extra_env["PENGUIN_SNAPSHOT_BOOT_FROM"] = from_snapshot
    if ignore_saved_config:
        # Opt out of defaulting to the snapshot's own saved config; drive the
        # restored guest with the provided config instead (fingerprint-gated).
        extra_env["PENGUIN_SNAPSHOT_IGNORE_SAVED_CONFIG"] = "1"
    extra_env = extra_env or None

    run_start = time.time()
    runner = PandaRunner()
    try:
        end_reason = runner.run(
            config_path,
            proj_dir,
            output_dir,
            init=specified_init,
            timeout=timeout,
            show_output=True,
            verbose=verbose,
            resolved_kernel=config["core"]["kernel"],
            extra_env=extra_env,
        )
    except RuntimeError:
        logger.error("No post-run analysis since there was no .run file")
        return getattr(runner, "end_reason", None)
    wallclock_s = time.time() - run_start

    # Single iteration: there is no best - don't report that
    # from manager import report_best_results
    # report_best_results(run_base, output_dir, os.path.dirname(output_dir))

    # But do calculate and report scores. Unlike multi-run mode, we'll write scores right into output dir instead of in parent
    # One value, used twice: the scorer decides whether to look for a panic, and
    # the summary needs to know whether that check actually happened. Only
    # core.graphics runs without a serial console.log; core.show_output prints
    # the console and still writes the log.
    have_console = not config["core"].get("graphics", False)
    try:
        best_scores = calculate_score(output_dir, have_console=have_console)
    except RuntimeError as e:
        logger.error(f"Failed to calculate scores: {e}")
        return end_reason
    with open(os.path.join(output_dir, "scores.txt"), "w") as f:
        f.write("score_type,score\n")
        for k, v in best_scores.items():
            f.write(f"{k},{v:.02f}\n")
    with open(os.path.join(output_dir, "score.txt"), "w") as f:
        total_score = sum(best_scores.values())
        f.write(f"{total_score:.02f}\n")

    try:
        write_run_summary(
            output_dir, best_scores, wallclock_s=wallclock_s,
            have_console=have_console, end_reason=end_reason,
        )
    except Exception as e:
        # Never let a summary failure (I/O or serialization) kill run teardown.
        logger.error(f"Failed to write summary.json: {e}")
    return end_reason


def _exit_status(*end_reasons):
    """Exit status of ``penguin run`` and ``penguin compose``: 128 + the
    signal when the run was stopped by one (143 for SIGTERM and its
    deprecated alias SIGUSR1, 130 for Ctrl+C), even when its results were
    written, so a script can tell it from a run that ended by itself. 0
    otherwise.

    The signal penguin received comes first. A stop signal sent to an
    emulation process directly is known from its ``end_reason``; compose
    passes one per device, and the first stopped device counts."""
    if GRACEFUL_STOP.exit_code:
        return GRACEFUL_STOP.exit_code
    return next((code for code in map(stop_exit_code, end_reasons) if code), 0)


def _run_then_exit(work, what):
    """Run ``work`` (the body of ``penguin run`` or ``penguin compose``,
    returning the end reason of each emulation it ran) with the graceful-stop
    handlers installed, then exit with :func:`_exit_status`."""
    # Before any preparation: a SIGTERM or Ctrl+C now exits at once, and once the
    # emulation runs it becomes a graceful stop.
    GRACEFUL_STOP.install()
    try:
        end_reasons = work()
    except KeyboardInterrupt:
        # Ctrl+C with no emulation running (preparing, or scoring). Exit like
        # a process stopped by SIGINT, not click's "Aborted!" with status 1.
        logger.warning("Interrupted")
        sys.exit(128 + signal.SIGINT)
    status = _exit_status(*end_reasons)
    if status:
        logger.info(f"The {what} was stopped by a signal; exiting with status {status}")
        sys.exit(status)


def get_file_hash(filename):
    sha256 = hashlib.sha256()
    try:
        with open(filename, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256.update(chunk)
    except FileNotFoundError:
        print(f"Error: File '{filename}' not found.")
        exit(1)
    return sha256.hexdigest()


def _ensure_parent_dir(path):
    """Create the parent directory of `path`, if it has one.

    `os.path.dirname("ap")` is `""`, and `os.makedirs("")` raises
    `FileNotFoundError` regardless of `exist_ok` -- so a relative --output with
    no directory component (`penguin init fw.rootfs.tar.gz --output ap`) used to
    crash before the project was created.
    """
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)


def _startup_checks(verbose):
    """Performs hash checks and logging that should only run during execution, not help."""
    if verbose:
        logger.setLevel(logging.DEBUG)
        logger.debug("Verbose logging enabled")

    logger.info("penguin %s", VERSION)

    penguin_hash_env = os.getenv("PENGUIN_HASH")
    if penguin_hash_env is None:
        logger.error("PENGUIN_HASH environment variable is not set.")

    penguin_file = "/usr/local/src/penguin_wrapper"
    if os.path.exists(penguin_file):
        penguin_hash = get_file_hash(penguin_file)

        if penguin_hash != penguin_hash_env:
            logger.warning(
                "Current penguin file does not match /usr/local/src/penguin_wrapper."
            )
            logger.warning(
                'Reinstall global penguin from container with "docker run rehosting/penguin penguin_install | sudo sh"'
            )
            logger.warning(
                'Reinstall local penguin from container with "docker run rehosting/penguin penguin_install.local | sh"'
            )


def _stage_snapshots(project_dir_abs, tags, temp_dir):
    """Stage portable copies of snapshot bundles for packaging.

    Snapshots live in qcows/ (omitted from a normal pack). For each tag we copy
    the overlay that holds it + its base image + sidecars into temp_dir/qcows
    and rebase the overlay COPY to a *relative* backing file (qemu-img rebase
    -u), so the bundle is self-contained and portable — the live project is
    never touched. Raises SnapshotError if a tag can't be included.
    """
    qcow_dir = os.path.join(project_dir_abs, "qcows")
    stage_dir = os.path.join(temp_dir, "qcows")

    # A file can hold several tags; it is packed whole, once.
    for name in dict.fromkeys(snapshots.find(qcow_dir, tag) for tag in tags):
        overlay = snapshots.snapshot_path(qcow_dir, name)
        # The image the overlay was made over. Not the one the current config
        # would use: with another base the snapshot's disk would be garbage.
        base_name = os.path.basename(snapshots.image_info(overlay).get("backing-filename", ""))
        base_path = os.path.join(qcow_dir, base_name)
        if not base_name or not os.path.isfile(base_path):
            raise snapshots.SnapshotError(
                f"The base image {base_name or '(none recorded)'} of {overlay} is missing")
        os.makedirs(stage_dir, exist_ok=True)
        if not os.path.isfile(os.path.join(stage_dir, base_name)):
            shutil.copy2(base_path, os.path.join(stage_dir, base_name))
        staged_overlay = os.path.join(stage_dir, os.path.basename(overlay))
        shutil.copy2(overlay, staged_overlay)
        # Point the COPY at a relative backing so it resolves wherever qcows/
        # lands on unpack. -u is unsafe (metadata-only); no data is rewritten.
        subprocess.run(
            ["qemu-img", "rebase", "-u", "-b", base_name, "-F", "qcow2", staged_overlay],
            check=True)
        held = snapshots.tags_in(overlay)
        for src in (snapshots.snapshot_path(qcow_dir, name, ".meta.json"),
                    snapshots.snapshot_path(qcow_dir, name, ".config.yaml"),
                    *(snapshots.host_state_path(qcow_dir, t) for t in held)):
            if os.path.isfile(src):
                shutil.copy2(src, stage_dir)
        logger.info(f"Staged {os.path.basename(overlay)} (snapshots: {', '.join(held)}), "
                    "its base image and sidecars for packaging")


def _path_nodes(root):
    """The YAML nodes of a config or patch that name files the project needs."""
    def children(node, *keys):
        """Values under ``keys`` ("*": any) of the mapping ``node``."""
        if not keys:
            yield node
        elif isinstance(node, yaml.MappingNode):
            for key, value in node.value:
                if keys[0] in ("*", key.value):
                    yield from children(value, *keys[1:])

    yield from children(root, "core", "fs")
    yield from children(root, "core", "kernel")
    yield from children(root, "static_files", "*", "host_path")
    for patches in (*children(root, "patches"), *children(root, "patches", "root")):
        if isinstance(patches, yaml.SequenceNode):
            yield from patches.value


def _relocate_paths(text, relocate):
    """Replace the file names in the text of a config or patch for which
    ``relocate(name)`` returns a new one. Everything else, comments included,
    stays as it is."""
    root = yaml.compose(text, Loader=CoreLoader)
    changes = {}
    for node in _path_nodes(root):
        # A node with an anchor or a tag starts with that: leave it alone
        if isinstance(node, yaml.ScalarNode) and text[node.start_mark.index] not in "&!":
            new = relocate(node.value)
            if new is not None:
                changes[node.start_mark.index] = (node.end_mark.index, new)
    for start in sorted(changes, reverse=True):
        end, new = changes[start]
        text = text[:start] + json.dumps(new) + text[end:]
    return text


def _do_package(project_dir, output_path, with_snapshots=()):
    project_dir_abs = os.path.abspath(project_dir)
    config_path = os.path.join(project_dir_abs, "config.yaml")

    # This fully validates and resolves auto-patching files into final config state
    config = _validate_project(project_dir_abs, config_path)

    # Always compute base_name from the project directory
    base_name = os.path.basename(project_dir_abs)

    if output_path is None:
        output_path = f"{base_name}.tar.gz"

    # Route relative output paths into the mapped workspace
    if not os.path.isabs(output_path):
        if os.path.exists("/workspace"):
            output_path = os.path.join("/workspace", output_path)
        else:
            output_path = os.path.join(os.path.dirname(project_dir_abs), output_path)

    logger.info(f"Packaging project {project_dir_abs} into {output_path}...")

    # Discover local plugins using the shared logic
    plugins_dict = config.get("plugins", {})
    local_plugins = find_local_plugins(list(plugins_dict.keys()), project_dir_abs)

    for lp in local_plugins:
        logger.info(f"Ensuring local plugin is included: {os.path.relpath(lp, project_dir_abs)}")

    added_project_files = set()
    external_files = {}  # path -> name in the archive
    not_packable = []
    project_files_list = []

    def _in_project(abs_path):
        return os.path.commonpath([abs_path, project_dir_abs]) == project_dir_abs

    def _add_external(abs_path):
        if abs_path in external_files:
            return
        stem, ext = os.path.splitext(os.path.basename(abs_path))
        name, n = f"external_files/{stem}{ext}", 0
        while name in external_files.values() or os.path.lexists(os.path.join(project_dir_abs, name)):
            n += 1
            name = f"external_files/{stem}_{n}{ext}"
        external_files[abs_path] = name

    def _add_file(file_path, absolute_is_container=True):
        if not file_path:
            return

        file_path_str = str(file_path)

        # Treat absolute paths outside the project as container paths and skip
        if os.path.isabs(file_path_str):
            abs_path = os.path.normpath(file_path_str)
            if absolute_is_container and not _in_project(abs_path):
                logger.debug(f"Skipping absolute (container) path: {file_path_str}")
                return
        else:
            abs_path = os.path.abspath(os.path.join(project_dir_abs, file_path_str))

        if not os.path.exists(abs_path):
            if not _in_project(abs_path) and glob.glob(abs_path):
                not_packable.append(file_path_str)
                return
            logger.warning(f"File referenced in config not found: {abs_path}")
            return

        # If it's outside the project dir, scoop it into external_files staging
        if not _in_project(abs_path):
            logger.info(f"Pulling in external local file into archive: {file_path_str}")
            _add_external(abs_path)
        else:
            rel_path = os.path.relpath(abs_path, project_dir_abs)
            if rel_path not in added_project_files:
                project_files_list.append(rel_path)
                added_project_files.add(rel_path)

    # Always include config.yaml
    _add_file("config.yaml")

    # Always include the static directory wholesale
    static_dir = os.path.join(project_dir_abs, "static")
    if os.path.exists(static_dir):
        _add_file("static")

    # Bundle drop-in directories wholesale so .c/.h sources and disabled
    # plugins travel with the project even when nothing references them
    # directly via static_files.
    for dropin in ("init.d", "source.d", "plugins.d"):
        if os.path.exists(os.path.join(project_dir_abs, dropin)):
            _add_file(dropin)

    # Add explicit file references from the VALIDATED config
    core = config.get("core", {})
    _add_file(core.get("fs"))
    _add_file(core.get("kernel"))

    static_files = config.get("static_files", {})
    if isinstance(static_files, dict):
        for guest_path, file_info in static_files.items():
            if isinstance(file_info, dict) and file_info.get("type") == "host_file":
                _add_file(file_info.get("host_path"))

    # Include explicit patches from the UNPATCHED (raw) config
    with open(config_path, "r") as f:
        raw_config = yaml.safe_load(f) or {}

    patches_block = raw_config.get("patches")
    raw_patches = []

    # Gracefully handle both list and dict patch formats
    if isinstance(patches_block, dict):
        raw_patches = patches_block.get("root", [])
    elif isinstance(patches_block, list):
        raw_patches = patches_block

    if isinstance(raw_patches, list):
        for patch in raw_patches:
            _add_file(patch, absolute_is_container=False)

    patch_paths = [os.path.normpath(os.path.join(project_dir_abs, p)) for p in raw_patches or []]

    # Include auto-patching files exactly as PENGUIN computes them
    raw_core = raw_config.get("core", {})
    if raw_core.get("auto_patching", True):
        # Sort so auto-discovered patches match penguin_config ordering and are
        # applied deterministically regardless of filesystem enumeration order.
        patch_files = sorted(Path(project_dir_abs).glob("patch_*.yaml"))
        patches_dir = Path(project_dir_abs, "patches")

        if patches_dir.exists():
            patch_files += sorted(patches_dir.glob("*.yaml"))

        for pf in patch_files:
            _add_file(pf)
            patch_paths.append(str(pf))

        # Catch loose .patch or .diff files too just in case
        for root_file in sorted(os.listdir(project_dir_abs)):
            if root_file.endswith(".patch") or root_file.endswith(".diff"):
                _add_file(root_file)

    # Include discovered local plugins
    for lp in local_plugins:
        _add_file(lp)

    # The archive has its own copies of files from outside the project: make
    # the config and the patches name those.
    named = set()

    def _relocate(name):
        path = os.path.normpath(os.path.join(project_dir_abs, name))
        if path in external_files:
            named.add(path)
            return external_files[path]
        if os.path.isabs(name) and _in_project(path):
            return os.path.relpath(path, project_dir_abs)
        return None

    rewritten = {}
    for path in dict.fromkeys([config_path, *patch_paths]):
        if os.path.isfile(path):
            with open(path) as f:
                text = f.read()
            new_text = _relocate_paths(text, _relocate)
            if new_text != text:
                rewritten[path] = new_text
    # Named some other way, such as with a {{ template }} or by a plugin
    not_packable += sorted(set(external_files) - named)
    if not_packable:
        raise click.ClickException(
            "Cannot pack: the project uses files outside its directory that the unpacked "
            "project would not find. Copy them into the project and change the config to "
            "match:\n  " + "\n  ".join(not_packable))

    # Build the package using tar and pigz
    with tempfile.TemporaryDirectory() as temp_dir:
        # Write the project files list
        files_list_path = os.path.join(temp_dir, "files.txt")
        with open(files_list_path, "w") as f:
            for pf in project_files_list:
                if os.path.join(project_dir_abs, pf) not in rewritten:
                    f.write(f"{pf}\n")

        # Write the version file as structured YAML
        version_file_path = os.path.join(temp_dir, ".penguin_packaged_version")
        package_metadata = {
            "format_version": 1,
            "penguin_version": VERSION,
            "base_name": base_name
        }
        with open(version_file_path, "w") as f:
            yaml.dump(package_metadata, f, default_flow_style=False, sort_keys=False)

        # Stage the external files, and the config files that changed
        staged = []
        for path in {**external_files, **rewritten}:
            name = external_files.get(path) or os.path.relpath(path, project_dir_abs)
            dest = os.path.join(temp_dir, "staged", name)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            if os.path.isdir(path):
                shutil.copytree(path, dest)
            elif path in rewritten:
                with open(dest, "w") as f:
                    f.write(rewritten[path])
                shutil.copystat(path, dest)
            else:
                shutil.copy2(path, dest)  # preserves file metadata
            staged.append(name)

        # Optionally stage portable snapshot bundles (overlay + base + sidecars)
        # into temp_dir/qcows so they travel with the project for 'capture & share'.
        has_snapshots = False
        if with_snapshots:
            try:
                _stage_snapshots(project_dir_abs, with_snapshots, temp_dir)
            except (snapshots.SnapshotError, subprocess.CalledProcessError) as e:
                logger.error(f"Can't include the snapshot: {e}")
                exit(1)
            has_snapshots = True

        # Construct the tar command using -I pigz
        tar_cmd = [
            "tar",
            "-I", "pigz",
            "-cf", output_path,
            "-C", project_dir_abs,
            "-T", files_list_path,
            "-C", temp_dir,
            ".penguin_packaged_version"
        ]

        # Append staged snapshot bundle (qcows/) if present
        if has_snapshots:
            tar_cmd.append("qcows")

        if staged:
            tar_cmd += ["-C", os.path.join(temp_dir, "staged"), "--", *staged]

        logger.debug(f"Running packaging command: {' '.join(tar_cmd)}")
        try:
            subprocess.run(tar_cmd, check=True)
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to package project using tar/pigz: {e}")
            exit(1)

    logger.info(f"Successfully packaged to {output_path}")

# --- Click Utilities ---


class RawHelpGroup(click.Group):
    """
    Overwrites the help formatting to preserve whitespace (for ASCII art).
    """

    def format_help_text(self, ctx, formatter):
        if self.help:
            formatter.write(self.help)
            formatter.write('\n')


def verbose_option(f):
    """
    Common option for commands that support verbose logging.
    Updates the context VERBOSE object so it can be merged with group-level verbose flag.
    """
    def callback(ctx, param, value):
        if value:
            # Update the context object
            ctx.ensure_object(dict)
            ctx.obj['VERBOSE'] = True
        return value
    return click.option("-v", "--verbose", is_flag=True, help="Set log level to debug", expose_value=False, callback=callback)(f)


class ComposeGroup(click.Group):
    """Click group that preserves `penguin compose <target...>` shortcuts."""

    def resolve_command(self, ctx, args):
        try:
            return super().resolve_command(ctx, args)
        except click.UsageError:
            if args:
                cmd = self.get_command(ctx, "_shortcut")
                return "_shortcut", cmd, args
            raise

# --- Click Commands ---


LOGO = f"""
    {art.text2art("PENGUIN", font='tarty1-large')}
\t\t\t\tversion {VERSION}

Configuration based firmware rehosting. Penguin can generate a project with a configuration for a firmware and
run a rehosting as specified in a config.

Before you start with PENGUIN, you'll need an archive of a firmware root filesystem. This is a tarball of the root
filesystem with permissions and ownership preserved. You can generate this with the 'fw2tar' utility or by hand.

    fw2tar your_fw.bin

Once you have a root filesystem, you can generate an initial rehosting configuration based on a static analysis
of the filesystem. This initial configuration is stored within a "project directory" which will hold the config,
static analysis results, and the output from every dynamic analysis you run.

To generate your initial configuration you'll use the "init" subcommand to penguin. This will generate a configuration
for the provided firmware root filesystem. By default the configuration will be stored in
./projects/<firmware_name>/config.yaml. You can specify a different output directory with the --output flag.

    penguin init your_fw.rootfs.tar.gz --output projects/your_fw

Once you have created an initial configuration you can view and edit it if necessary.

To run a configuration, use the "run" subcommand. This will run the rehosting as specified in the configuration file and
report dynamic analysis results in a "results directory." By default this directory will be within the project directory
at <project directory>/results/<auto-incrementing number>.  You can also specify an output directory with the --output
flag; one that is not empty is refused unless --force is given, which deletes what is in it.

    penguin run projects/your_fw

Some dynamic analysis output will be logged into the results directory *during* the emulation, for example the file `console.log`
within the directory will be updated as console output is produced from the guest. Other output will be generated after the emulation
completes such as information on pseudofiles accessed, network binds, and environment variables accessed.


To learn more about PENGUIN view documentation by running the "docs" subcommand. This will list available documentation files which
you can then select to view with the --filename flag. The `README.md` file contains an overview of the project while `schema_doc.md`
contains details on the configuration file format and options.

    penguin docs --filename schema_doc.md
"""


@click.group(cls=RawHelpGroup, help=LOGO)
@click.option("-v", "--verbose", is_flag=True, help="Set log level to debug")
@click.option("--wrapper-help", is_flag=True, help="Show help for host penguin wrapper")
@click.version_option(version=VERSION)
@click.pass_context
def cli(ctx, verbose, wrapper_help):
    # Store verbose in context object for subcommands
    ctx.ensure_object(dict)
    # If already set by callback (rare, usually callbacks run after), or defaults
    if verbose:
        ctx.obj['VERBOSE'] = True
    elif 'VERBOSE' not in ctx.obj:
        ctx.obj['VERBOSE'] = False

    if wrapper_help:
        click.echo(ctx.get_help())
        ctx.exit()


@cli.command()
@click.argument("rootfs", type=str)
@click.option("--output", type=str, default=None, help="Optional argument specifying the path where the project will be created. Default is projects/<basename of firmware file>.")
@click.option("--force", is_flag=True, default=False, help="Forcefully delete project directory if it exists")
@click.option("--output_base", type=str, default="projects", help="Default project directory base. Default is 'projects'")
@click.option("--jobs", type=int, default=None, help="Init plugin thread pool size (default: cpu count)")
@click.option("--init-plugin-path", multiple=True, help="Extra directory to search for init plugins (repeatable)")
@click.option("--enable", multiple=True, help="Init plugin name to force-enable (repeatable)")
@click.option("--disable", multiple=True, help="Init plugin name to skip (repeatable)")
@click.option("--arch", type=str, default=None,
              help="Guest architecture to use instead of detecting it (e.g. armel, mipsel, aarch64). "
                   "Recorded as core.arch in config.yaml.")
@verbose_option
@click.pass_context
def init(ctx, rootfs, output, force, output_base, jobs, init_plugin_path, enable, disable, arch):
    """
    Create project from firmware root filesystem archive.

    ROOTFS is the rootfs path. (e.g. path/to/fw_rootfs.tar.gz)
    """
    _startup_checks(ctx.obj['VERBOSE'])

    firmware = Path(rootfs)

    if not firmware.exists():
        raise ValueError(f"Firmware file not found: {firmware}")

    if rootfs.endswith(".yaml"):
        raise ValueError(
            "FATAL: It looks like you provided a config file (it ends with .yaml)."
            "Please provide a firmware file"
        )

    if arch is not None:
        from penguin import arch_registry
        if not arch_registry.is_known(arch):
            raise click.BadParameter(
                f"unknown architecture {arch!r}; expected one of "
                f"{', '.join(arch_registry.canonical_names())}",
                param_hint="--arch",
            )
        arch = arch_registry.normalize_arch(arch)

    if "/host_" in rootfs or (output and output.startswith("/host_")):
        logger.info(
            "Note messages referencing /host paths reflect automatically-mapped shared directories based on your command line arguments"
        )

    if output is None:
        if rootfs.endswith(".rootfs.tar.gz"):
            basename_stem = os.path.basename(rootfs)[0:-14]
        elif rootfs.endswith(".tar.gz"):
            basename_stem = os.path.basename(rootfs)[0:-7]
        else:
            basename_stem = os.path.splitext(os.path.basename(rootfs))[0]

        if not os.path.exists(output_base):
            print("Creating output_base:", output_base)
            os.makedirs(output_base, exist_ok=True)

        output = output_base + "/" + basename_stem
        output_type = "generated"
    else:
        output_type = "specified"
    logger.info(f"Creating project at {output_type} path: {output}")

    if os.path.isdir(output) and (
        os.path.exists(os.path.join(output, "config.yaml"))
        or os.path.exists(os.path.join(output, "base"))
    ):
        if force:
            logger.info(f"Deleting existing project directory: {output}")
            shutil.rmtree(output, ignore_errors=True)
        else:
            raise ValueError(
                f"Project directory already exists: {output}. Use --force to delete."
            )

    _ensure_parent_dir(output)

    out_config_path = Path(output, "config.yaml")
    config = fakeroot_gen_config(
        rootfs, out_config_path, output, ctx.obj['VERBOSE'],
        jobs=jobs,
        init_plugin_dirs=init_plugin_path,
        enable=enable,
        disable=disable,
        arch=arch,
    )
    if config:
        logger.info(f"Generated config at {config}")
    else:
        logger.error(
            f"Failed to generate config for {rootfs}. See {output}/result for details."
        )
        exit(1)


@cli.command()
@click.argument("project_dir", type=str)
@click.option("--only", multiple=True, help="Only re-run these init plugins (repeatable)")
@click.option("--jobs", type=int, default=None, help="Init plugin thread pool size (default: cpu count)")
@click.option("--init-plugin-path", multiple=True, help="Extra directory to search for init plugins (repeatable)")
@click.option("--enable", multiple=True, help="Init plugin name to force-enable (repeatable)")
@click.option("--disable", multiple=True, help="Init plugin name to skip (repeatable)")
@click.option("--update-config/--no-update-config", default=True,
              help="Reconcile the config's patches/init_plugins sections (default: on)")
@verbose_option
@click.pass_context
def refresh(ctx, project_dir, only, jobs, init_plugin_path, enable, disable, update_config):
    """
    Re-run init plugins inside an existing project.

    Regenerates static/ analysis results and static_patches/ from the
    project's base/fs.tar.gz. Project-local plugins in plugins.d/ are
    included. The config's init_plugins: section selects what runs; the
    patches: list is updated in place (backup in config.yaml.bak) and
    user-edited patch files are preserved (new content goes to *.yaml.new;
    to use it, move it over the patch file).
    If config.yaml sets core.arch, that architecture is used instead of
    detecting one, so the regenerated patches match it. core.arch,
    core.kernel and env.igloo_init in config.yaml are never changed: if the
    analyses pick a different kernel or init than last time, config.yaml.new
    holds them.
    """
    _startup_checks(ctx.obj['VERBOSE'])

    proj = Path(project_dir)
    if proj.name == "config.yaml" and proj.is_file():
        proj = proj.parent  # as `penguin run` accepts it
        project_dir = str(proj)
    if not proj.is_dir():
        raise click.ClickException(
            f"{project_dir} is not a directory. Give a project directory, such as projects/<name>.")
    if not (proj / "config.yaml").is_file():
        raise click.ClickException(
            f"No config.yaml in {project_dir}, so it is not a penguin project. "
            "Give a project directory, such as projects/<name>.")
    if not (proj / "base" / "fs.tar.gz").is_file():
        raise click.ClickException(
            f"No base/fs.tar.gz in {project_dir}: refresh needs the firmware's root "
            "filesystem that `penguin init` put there.")

    ok = fakeroot_refresh(
        project_dir,
        verbose=ctx.obj['VERBOSE'],
        jobs=jobs,
        init_plugin_dirs=init_plugin_path,
        enable=enable,
        disable=disable,
        only=only,
        update_config=update_config,
    )
    if not ok:
        logger.error(f"Refresh failed for {project_dir}")
        exit(1)


@cli.command()
@click.argument("project_dir", type=str)
@click.option("--config", type=str, help="Path to a config file. Defaults to <project_dir>/config.yaml.")
@click.option("--output", type=str, default=None, help="The output directory path. Defaults to results/X in project directory where X auto-increments.")
@click.option("--force", is_flag=True, default=False, help="Delete the output directory first if it exists. Without this, one that is not empty is refused.")
@click.option("--timeout", type=int, default=None, help="Number of seconds that run/iteration should last. Default is None (must manually kill)")
@click.option("-a", "--auto", is_flag=True, help="Run in auto mode (don't start telnet shell).")
@click.option("--from-snapshot", "from_snapshot", type=str, default=None,
              help="Restore from a saved VM snapshot tag at startup (sugar for core.snapshot.boot_from).")
@click.option("--ignore-saved-config", "ignore_saved_config", is_flag=True, default=False,
              help="When restoring, do NOT default to the config the snapshot was saved with; "
                   "use the provided config instead (still gated by the snapshot fingerprint).")
@verbose_option
@click.pass_context
def run(ctx, project_dir, config, output, force, timeout, auto, from_snapshot,
        ignore_saved_config):
    """
    Run from a config.

    PROJECT_DIR is the path to project directory. For backwards compatability, a path to a config file within a project directory is also accepted.
    """
    _run_then_exit(lambda: [_run(ctx, project_dir, config, output, force, timeout,
                                 from_snapshot, ignore_saved_config)], "run")


def _empty_output_dir(output, project_dir, config):
    """Delete ``output`` for ``penguin run --force``, once nothing that is
    known now would stop the run."""
    # Compared as files: the wrapper can map one directory under two names.
    project = Path(project_dir).resolve()
    if any(os.path.samefile(output, p) for p in (project, *project.parents)):
        raise click.ClickException(
            f"--output {output} is the project directory or contains it; "
            "--force would delete the project. Choose another directory.")
    _validate_project(project_dir, config)  # stops at a mistake in the config
    try:
        shutil.rmtree(output)
    except OSError as e:
        raise click.ClickException(
            f"Could not delete everything in the output directory {output}: {e}. "
            "Some of it may be deleted already.")


def _run(ctx, project_dir, config, output, force, timeout, from_snapshot,
         ignore_saved_config):
    _startup_checks(ctx.obj['VERBOSE'])

    project_dir, config = _resolve_project_and_config(project_dir, config)

    if not os.path.isdir(os.path.join(project_dir, "base")):
        raise ValueError(
            f"Project directory does not contain a 'base' directory: {project_dir}."
        )

    # Empty is fine: the host wrapper creates the directory to map it.
    if output and os.path.isdir(output) and os.listdir(output):
        if not force:
            raise click.ClickException(
                f"Output directory is not empty: {output}. Use --force to delete what is in it."
            )
        _empty_output_dir(output, project_dir, config)

    allocated = output is None
    if allocated:
        output = next_numbered_output_dir(os.path.join(project_dir, "results"))

    friendly_config = config
    if friendly_config.startswith(project_dir):
        friendly_config = friendly_config[len(project_dir):]

    logger.info(f"Running project {project_dir} with config {friendly_config}")
    logger.info(f"Saving results to {output}")

    if "/host_" in config or "/host_" in output:
        logger.info(
            "Note messages referencing /host paths reflect automatically-mapped shared directories based on your command line arguments"
        )

    snapshot_failed = os.path.join(output, snapshots.FAILED_FILE)
    try:
        end_reason = run_from_config(project_dir, config, output, timeout=timeout, verbose=ctx.obj['VERBOSE'],
                                     from_snapshot=from_snapshot, ignore_saved_config=ignore_saved_config)
    except Exception:
        if os.path.exists(snapshot_failed):
            logger.error(Path(snapshot_failed).read_text().strip())
        raise
    finally:
        if allocated:
            # A run that stopped before it wrote anything (say, for a mistake
            # in its config) leaves no results directory.
            drop_empty_output_dir(output)
    # With stop_after_save, or a restore, the snapshot is what the run was for.
    if os.path.exists(snapshot_failed) and not _exit_status(end_reason):
        raise click.ClickException(Path(snapshot_failed).read_text().strip())
    return end_reason


@cli.command()
@click.argument("project_dir", type=str)
@click.option("--config", type=str, default=None, help="Path to a config file. Defaults to <project_dir>/config.yaml.")
@click.option("--effective", is_flag=True,
              help="Print the merged config, each value annotated with the file "
                   "(config.yaml, a patch, a drop-in) or loader step that set it.")
@click.option("--explain", "explain_key", metavar="KEY", default=None,
              help="List every layer that sets KEY (e.g. core.arch, env.igloo_init), "
                   "in the order they are applied, and the value that wins.")
@verbose_option
@click.pass_context
def validate(ctx, project_dir, config, effective, explain_key):
    """
    Validate a config without running it.

    Loads the config, applies patches and drop-ins, and runs full schema
    validation. On failure, prints a located, actionable report (which file,
    which option, what was wrong, allowed values) and exits non-zero.

    Patches are applied on top of config.yaml, so a value set there can be
    replaced by a patch. --effective and --explain show where each value of
    the merged config came from.
    """
    from penguin.penguin_config import provenance

    _startup_checks(ctx.obj['VERBOSE'])

    project_dir, config = _resolve_project_and_config(project_dir, config)

    prov = provenance.Provenance() if (effective or explain_key) else None
    # load_config routes schema errors through the friendly formatter and
    # exits non-zero itself; a clean return means the config validated.
    cfg = load_config(project_dir, config, validate=True, verbose=ctx.obj['VERBOSE'],
                      provenance=prov)

    if effective:
        click.echo(provenance.render_effective(cfg, prov), nl=False)
    if explain_key:
        click.echo(provenance.explain(explain_key, cfg, prov), nl=False)
    if effective or explain_key:
        return

    click.secho("Config OK", fg="green", bold=True)
    click.echo(f"  arch:   {cfg['core'].get('arch')}")
    click.echo(f"  kernel: {cfg['core'].get('kernel')}")
    plugin_names = sorted((cfg.get("plugins") or {}).keys())
    click.echo(f"  plugins: {', '.join(plugin_names) if plugin_names else '(none)'}")


@cli.command()
@verbose_option
@click.pass_context
def shell(ctx):
    """Get a shell inside the penguin container"""
    _startup_checks(ctx.obj['VERBOSE'])
    logger.error("The 'shell' command is not available in this context. Please use the 'penguin' wrapper script to start a container shell.")
    sys.exit(1)


@cli.command()
@click.option("--filename", type=str, default=None, help="Documentation file to render. If unset, filenames are printed.")
@verbose_option
@click.pass_context
def docs(ctx, filename):
    """Show documentation"""
    _startup_checks(ctx.obj['VERBOSE'])
    docs_path = "/docs"

    if filename:
        fn = filename
    else:
        doc_files = sorted(glob.glob("**/*.md", root_dir=docs_path, recursive=True))
        if not doc_files:
            logger.error(f"No documentation pages found under {docs_path}")
            sys.exit(1)
        fn = _choose_doc(doc_files)
        if fn is None:
            # No interactive chooser available (no TTY, or no gum): print the
            # list, which is what --filename's help has always promised and
            # what every script and CI job needs.
            click.echo("Available documentation pages:")
            for name in doc_files:
                click.echo(f"  {name}")
            click.echo("\nRender one with: penguin docs --filename <page>")
            return

    if not fn.endswith(".md"):
        fn += ".md"

    full_path = join(docs_path, fn)
    if ".." in fn:
        raise ValueError("Invalid filename")

    if not os.path.isfile(full_path):
        # Was logged at info level with a zero exit, so `penguin docs
        # --filename typo.md` looked like success to a script.
        logger.error(f"Documentation file not found: {fn}")
        sys.exit(1)
    # _render_markdown_file counts the lines itself when it needs them.
    _render_markdown_file(full_path)


def _choose_doc(doc_files):
    """Let the user pick a page interactively, or None if we cannot ask.

    `gum choose` needs a controlling terminal, and is absent outside the
    penguin image, so both failures are normal rather than exceptional: bare
    `penguin docs` used to exit 0 having printed nothing when there was no TTY,
    and raise an uncaught FileNotFoundError when gum was missing.
    """
    if not doc_files:
        return None
    try:
        chosen = subprocess.run(
            ["gum", "choose"] + doc_files,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
    except OSError as e:
        logger.debug(f"interactive doc chooser unavailable: {e}")
        return None
    if chosen.returncode != 0:
        logger.debug(
            f"interactive doc chooser failed (exit {chosen.returncode}): "
            f"{chosen.stderr.strip()}"
        )
        return None
    return chosen.stdout.strip() or None


def _render_markdown_file(path, num_lines=None):
    """Render a markdown file to the terminal via glow, with a pager for long files."""
    if not shutil.which("glow"):
        with open(path, "r") as f:
            click.echo(f.read())
        return
    if num_lines is None:
        with open(path, "r") as f:
            num_lines = len(f.readlines())
    # os.get_terminal_size() returns (columns, lines) -- taking the first
    # field as `rows` compared a line count against the terminal width.
    rows = None
    if sys.stdout.isatty():
        rows = shutil.get_terminal_size(fallback=(80, 24)).lines
    glow_args = ["glow", path]
    if rows and num_lines > rows:
        subprocess.run(glow_args + ["--pager"])
    else:
        subprocess.run(glow_args)


def _render_markdown(text):
    """Render a markdown string to the terminal (reuses the glow file renderer)."""
    with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False) as f:
        f.write(text)
        tmp = f.name
    try:
        _render_markdown_file(tmp, num_lines=text.count("\n") + 1)
    finally:
        os.unlink(tmp)


@cli.command()
@click.argument("section", type=str, required=False)
@click.option("--project_dir", type=str, default=None, help="Project dir used to discover local plugins for `schema <plugin>`.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit the raw JSON schema instead of rendered docs.")
@verbose_option
@click.pass_context
def schema(ctx, section, project_dir, as_json):
    """
    Show the config schema.

    With no SECTION, lists the top-level config sections. With a dotted SECTION
    (e.g. `core`, `pseudofiles.read`, `pseudofiles.read.const_buf`), renders that
    part of the schema. `schema plugins` additionally lists the declared
    arguments of every discovered plugin; `schema <plugin>` (or the dotted
    `schema plugins.<plugin>`) renders one plugin's arguments.
    """
    _startup_checks(ctx.obj['VERBOSE'])
    from penguin.penguin_config import gen_docs

    if not section:
        if as_json:
            click.echo(yaml.dump(structure_json_schema(), indent=2))
            return
        lines = ["# Config sections", ""]
        for name, title in gen_docs.list_sections():
            lines.append(f"- `{name}` — {title}")
        lines.append("")
        lines.append("Run `penguin schema <section>` to see details, e.g. `penguin schema core`.")
        lines.append("Run `penguin schema plugins` to see every plugin's arguments, "
                     "or `penguin schema <plugin>` for a single plugin.")
        _render_markdown("\n".join(lines))
        return

    from penguin.penguin_config import structure as _structure
    plugin_path = _structure.Core.model_fields["plugin_path"].default

    # The `plugins` section is special: its type is just `dict[str, Plugin]`
    # (the generic per-plugin keys), which says nothing about what arguments any
    # given plugin actually accepts. Augment it with every discovered plugin's
    # declared `Args` so `penguin schema plugins` surfaces real plugin arguments.
    if section == "plugins":
        # Read declared Args via AST (no import) so every plugin is covered, not
        # just those importable outside a live emulator — the same static
        # approach config-load validation uses.
        if as_json:
            from penguin.plugin_manager import discover_declaring_plugins_static
            found, _skipped = discover_declaring_plugins_static(plugin_path)
            click.echo(yaml.dump(
                {name: _arg_specs_to_schema(specs) for name, specs in found},
                indent=2, sort_keys=False,
            ))
            return
        section_md = gen_docs.gen_docs(
            path=["plugins"],
            docs_field=gen_docs.resolve_section_docs_field("plugins"),
        )
        args_md = gen_docs.gen_all_plugin_args_docs(
            plugin_path, level=2, show_skipped=True, static=True)
        _render_markdown(section_md + "\n" + args_md)
        return

    resolved = gen_docs.resolve_section(section)
    if resolved is not None:
        if as_json:
            try:
                click.echo(yaml.dump(resolved.model_json_schema(), indent=2))
            except AttributeError:
                click.echo(f"(section '{section}' is a primitive type with no sub-schema)")
            return
        # Resolve through the owning field so field-level metadata (e.g. the
        # `plugins` section's title, which lives on its Field rather than its
        # type) is preserved; DocsField.from_type alone would drop it.
        md = gen_docs.gen_docs(
            path=section.split("."),
            docs_field=gen_docs.resolve_section_docs_field(section),
        )
        _render_markdown(md)
        return

    # Not a config section: maybe it's a plugin name. Accept both the bare name
    # (`schema vpn`) and the dotted form under the section (`schema plugins.vpn`).
    from penguin.plugin_manager import (
        get_plugin_args_model, get_plugin_class, plugin_declared_arg_specs)

    plugin = section[len("plugins."):] if section.startswith("plugins.") else section
    proj = project_dir or os.getcwd()

    # Prefer the imported model (richer types); fall back to AST-extracted specs
    # so plugins that can't be imported outside a live emulator still render —
    # matching `schema plugins`.
    args_model = get_plugin_args_model(plugin, proj, plugin_path)
    if args_model is not None:
        if as_json:
            click.echo(yaml.dump(args_model.model_json_schema(), indent=2))
            return
        _render_markdown(gen_docs.gen_plugin_args_docs(plugin, args_model))
        return

    specs = plugin_declared_arg_specs(plugin, proj, plugin_path)
    if specs is not None:
        if as_json:
            click.echo(yaml.dump(_arg_specs_to_schema(specs), indent=2, sort_keys=False))
            return
        _render_markdown(gen_docs.gen_plugin_args_docs_from_specs(plugin, specs))
        return

    cls = get_plugin_class(plugin, proj, plugin_path)
    if cls is not None:
        doc = cls.__doc__ or "(no docstring)"
        _render_markdown(f"# Plugin `{plugin}`\n\nThis plugin does not declare an `Args` schema.\n\n{doc}")
        return

    logger.error(
        f"Unknown schema section or plugin '{section}'. "
        f"Run `penguin schema` to list available sections."
    )
    sys.exit(1)


def structure_json_schema():
    from penguin.penguin_config import structure
    return structure.Main.model_json_schema()


def _arg_specs_to_schema(arg_specs):
    """
    Turn a list of statically-extracted ``ArgSpec`` into a JSON-serializable dict
    keyed by argument name (type/default rendered from source — see
    ``plugin_manager.discover_declaring_plugins_static``).
    """
    out = {}
    for spec in arg_specs:
        entry = {"type": spec.type, "required": spec.required}
        if not spec.required and spec.default is not None:
            kind, val = spec.default
            entry["default"] = val if kind == "literal" else f"{val}  # (non-literal)"
        if spec.description:
            entry["description"] = spec.description
        out[spec.name] = entry
    return out


@cli.command(context_settings=dict(
    ignore_unknown_options=True,
    allow_extra_args=True,
))
@click.argument("args", nargs=-1, type=click.UNPROCESSED)
@click.pass_context
def guest_cmd(ctx, args):
    """
    Execute a command inside a guest and capture stdout/stderr.

    ARGS are passed as the command to the guest.
    """
    # NOTE: guest_cmd does NOT accept -v for the host script.
    # We pass ctx.obj['VERBOSE'] (set by global flag) to startup checks.
    _startup_checks(ctx.obj['VERBOSE'])

    args = list(args)
    if not any(a == "--socket" or a.startswith("--socket=") for a in args):
        # guest_cmd.py's own discovery matches any "*vsocket*" file under /tmp and
        # refuses on more than one -- but each run also has <uds_path>_<port>
        # listeners beside its UDS (e.g. penguest_vsock's vsocket_49617). Pick
        # the run's UDS by its exact name when that is unambiguous.
        found = sorted(glob.glob("/tmp/*/vsocket"))
        if len(found) == 1:
            args = ["--socket", found[0]] + args
    guest_cmd_args = ["python3", "/igloo_static/guesthopper/guest_cmd.py"] + args
    result = subprocess.run(guest_cmd_args, capture_output=True, text=True, check=False)
    if result.stdout:
        sys.stdout.write(result.stdout)
    if result.stderr:
        sys.stderr.write(result.stderr)
    sys.exit(result.returncode)


@cli.command()
@click.argument("project_dir", type=click.Path(exists=True))
@click.option("-o", "--out", type=str, default=None, help="Output tar.gz file path. Defaults to <project_dir_name>.tar.gz")
@click.option("--with-snapshot", "with_snapshot", multiple=True, metavar="TAG",
              help="Also include the named VM snapshot bundle (overlay + base + sidecars) so the project can boot_from it elsewhere. Repeatable.")
@verbose_option
@click.pass_context
def pack(ctx, project_dir, out, with_snapshot):
    """
    Package a penguin project into a distributable archive.

    Creates a tar.gz pulling in configs, base, and static patches while omitting
    results and qcows. Pass --with-snapshot TAG to additionally bundle a saved
    VM snapshot (made portable via a relative backing rebase) for capture & share.
    """
    _startup_checks(ctx.obj['VERBOSE'])
    _do_package(project_dir, out, with_snapshots=with_snapshot)


@cli.command()
@click.argument("archive", type=click.Path(exists=True))
@click.option("-o", "--output", type=str, default="./projects", help="Output directory path. Defaults to ./projects in current directory.")
@click.option("--force", is_flag=True, default=False, help="Forcefully delete output directory if it exists")
@verbose_option
@click.pass_context
def unpack(ctx, archive, output, force):
    """
    Extract a packaged penguin project.

    ARCHIVE is the path to a .tar.gz file created by 'penguin pack'.
    """
    _startup_checks(ctx.obj['VERBOSE'])

    archive_path = os.path.abspath(archive)
    if not archive_path.endswith('.tar.gz'):
        raise ValueError(f"Archive must be a .tar.gz file: {archive}")

    if not os.path.exists(archive_path):
        raise ValueError(f"Archive file not found: {archive}")

    # Route relative output paths into the mapped workspace, similar to package command
    if output is None:
        output = "./projects"

    if not os.path.isabs(output):
        if os.path.exists("/workspace"):
            output = os.path.join("/workspace", output)
        else:
            output = os.path.abspath(output)
    else:
        output = os.path.abspath(output)

    # Ensure output directory exists
    os.makedirs(output, exist_ok=True)

    # Verify the archive contains the version file and extract metadata
    try:
        subprocess.run(
            ["tar", "-tzf", archive_path, ".penguin_packaged_version"],
            capture_output=True,
            text=True,
            check=True
        )
    except subprocess.CalledProcessError:
        raise ValueError(
            "Archive is not a valid penguin package: missing .penguin_packaged_version file. "
            "This archive was not created with 'penguin pack'."
        )
    except FileNotFoundError:
        logger.error("tar command not found. Please ensure tar is installed.")
        exit(1)

    # Extract metadata to determine the base_name
    with tempfile.TemporaryDirectory() as temp_extract_dir:
        try:
            subprocess.run(
                ["tar", "-I", "pigz", "-xf", archive_path, "-C", temp_extract_dir, ".penguin_packaged_version"],
                check=True
            )
            metadata_path = os.path.join(temp_extract_dir, ".penguin_packaged_version")
            with open(metadata_path, "r") as f:
                metadata = yaml.safe_load(f) or {}

            base_name = metadata.get("base_name")
            if not base_name:
                # Fall back to archive filename without .tar.gz
                base_name = os.path.basename(archive_path)
                if base_name.endswith(".tar.gz"):
                    base_name = base_name[:-7]
                logger.warning(f"No base_name in metadata, using archive filename: {base_name}")
        except (subprocess.CalledProcessError, yaml.YAMLError) as e:
            logger.error(f"Failed to extract metadata: {e}")
            exit(1)

    # Set target directory based on metadata
    target_dir = os.path.join(output, base_name)

    # Check if target directory exists
    if os.path.exists(target_dir):
        if force:
            logger.info(f"Deleting existing directory: {target_dir}")
            shutil.rmtree(target_dir, ignore_errors=True)
        else:
            raise ValueError(
                f"Output directory already exists: {target_dir}. Use --force to delete."
            )

    logger.info(f"Extracting {archive} to {target_dir}...")

    # Create the target directory
    os.makedirs(target_dir, exist_ok=True)

    try:
        subprocess.run(
            ["tar", "-I", "pigz", "-xf", archive_path, "-C", target_dir],
            check=True
        )
    except subprocess.CalledProcessError as e:
        logger.error(f"Failed to extract archive: {e}")
        exit(1)

    logger.info(f"Successfully extracted to {target_dir}")

    # Verify it's a valid penguin project
    config_path = os.path.join(target_dir, "config.yaml")
    if not os.path.exists(config_path):
        logger.warning("Extracted directory does not contain config.yaml")
    else:
        logger.info(f"Project ready at {target_dir}")


@cli.command(hidden=True)
@click.argument("project_dir", type=click.Path(exists=True))
@click.option("-o", "--out", type=str, default=None)
@verbose_option
@click.pass_context
def export(ctx, project_dir, out):
    """Alias for pack"""
    ctx.invoke(pack, project_dir=project_dir, out=out)


@cli.command(name="import", hidden=True)
@click.argument("archive", type=click.Path(exists=True))
@click.option("-o", "--output", type=str, default="./projects")
@click.option("--force", is_flag=True, default=False)
@verbose_option
@click.pass_context
def import_cmd(ctx, archive, output, force):
    """Alias for unpack"""
    ctx.invoke(unpack, archive=archive, output=output, force=force)


def _looks_like_compose_project_dir(path: str) -> bool:
    return os.path.isdir(path) and os.path.isfile(os.path.join(path, "compose.yaml"))


def _looks_like_compose_device_project_dir(path: str) -> bool:
    return (
        os.path.isdir(path)
        and os.path.isfile(os.path.join(path, "config.yaml"))
        and not os.path.isfile(os.path.join(path, "compose.yaml"))
    )


def _compose_file_from_target(target: str) -> str:
    if os.path.isfile(target):
        return target
    if _looks_like_compose_project_dir(target):
        return os.path.join(target, "compose.yaml")
    if _looks_like_compose_device_project_dir(target):
        raise click.ClickException(
            f"'{target}' is a single-device project, not a compose project. "
            "Use `penguin run` for one project, or `penguin compose init` "
            "with two-or-more project directories."
        )
    raise click.ClickException(
        f"Cannot interpret '{target}' as a compose target. Expected a "
        "compose.yaml file or a directory containing compose.yaml."
    )


def _scaffold_compose_from_project_dirs(
    project_dirs: tuple[str, ...] | list[str],
    name: str | None = None,
) -> str:
    if len(project_dirs) < 2:
        raise click.ClickException(
            "Compose init requires two-or-more project directories, each "
            "containing config.yaml and no compose.yaml."
        )
    bad = [p for p in project_dirs if not _looks_like_compose_device_project_dir(p)]
    if bad:
        joined = ", ".join(repr(p) for p in bad)
        raise click.ClickException(
            "Compose init expects only project directories containing config.yaml "
            f"and no compose.yaml. Cannot use: {joined}"
        )
    try:
        return scaffold_compose(list(project_dirs), name=name)
    except (ValueError, RuntimeError) as e:
        raise click.ClickException(str(e))


def _run_compose_target(ctx, target: str, output: str | None, force: bool, timeout: int | None) -> dict:
    compose_file = _compose_file_from_target(target)
    return run_compose(
        compose_file,
        output,
        timeout=timeout,
        force=force,
        verbose=ctx.obj['VERBOSE'],
    )


def _run_compose_shortcut(ctx, targets, output, force, timeout) -> dict:
    project_dirs = [t for t in targets if _looks_like_compose_device_project_dir(t)]

    if len(project_dirs) == len(targets) and len(targets) >= 2:
        try:
            compose_file = scaffold_compose(list(targets))
        except (ValueError, RuntimeError) as e:
            raise click.ClickException(str(e))
        return run_compose(
            compose_file,
            output,
            timeout=timeout,
            force=force,
            verbose=ctx.obj['VERBOSE'],
        )
    elif len(targets) == 1:
        return _run_compose_target(ctx, targets[0], output, force, timeout)
    else:
        raise click.ClickException(
            "Cannot interpret compose arguments. Expected one of: "
            "(a) `penguin compose run <compose.yaml-or-dir>`, "
            "(b) `penguin compose init <project-dir> <project-dir> [...]`, "
            "or (c) the shortcut `penguin compose <project-dir> <project-dir> [...]`."
        )


@cli.group(
    cls=ComposeGroup,
    invoke_without_command=True,
    context_settings={"ignore_unknown_options": True, "allow_extra_args": True},
)
@verbose_option
@click.pass_context
def compose(ctx):
    """
    Manage multi-device firmware rehosting.

    Common workflow:

    \b
    * `penguin compose init ./projects/a ./projects/b`
    * inspect or edit the generated compose.yaml
    * `penguin compose run ./compose_projects/<timestamp>`

    For quick experiments, `penguin compose ./projects/a ./projects/b`
    remains a scaffold-and-run shortcut.
    """
    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())
        ctx.exit()


@compose.command("init")
@click.argument("project_dirs", nargs=-1, required=True, type=click.Path(exists=True, file_okay=False))
@click.option("--name", "name", type=str, default=None,
              help="Name of the scaffolded compose project directory. "
                   "Defaults to the device basenames joined with '_' "
                   "(e.g. projects 'foo' + 'bar' → 'foo_bar').")
@verbose_option
@click.pass_context
def compose_init(ctx, project_dirs, name):
    """
    Create a compose project from two or more device projects.

    PROJECT_DIRS must each contain a config.yaml. The generated compose
    project is written under compose_projects/<name>/ alongside the
    projects' parent directory.
    """
    _startup_checks(ctx.obj['VERBOSE'])
    compose_file = _scaffold_compose_from_project_dirs(project_dirs, name=name)
    click.echo(compose_file)


@compose.command("run")
@click.argument("target", type=click.Path(exists=True))
@click.option("--output", type=str, default=None, help="Exact output directory. Defaults to results/<N> next to compose.yaml with latest symlink.")
@click.option("--force", is_flag=True, default=False, help="Delete existing explicit output directory before running.")
@click.option("--timeout", type=int, default=None, help="Per-device timeout in seconds.")
@verbose_option
@click.pass_context
def compose_run(ctx, target, output, force, timeout):
    """
    Run an existing compose project.

    TARGET is a compose.yaml file or a directory containing compose.yaml.
    """
    def work():
        _startup_checks(ctx.obj['VERBOSE'])
        return _run_compose_target(ctx, target, output, force, timeout).values()
    _run_then_exit(work, "compose run")


@compose.command("_shortcut", hidden=True, context_settings={"ignore_unknown_options": True})
@click.argument("targets", nargs=-1, required=True, type=click.Path(exists=True))
@click.option("--output", type=str, default=None, help="Exact output directory. Defaults to results/<N> next to compose.yaml with latest symlink.")
@click.option("--force", is_flag=True, default=False, help="Delete existing explicit output directory before running.")
@click.option("--timeout", type=int, default=None, help="Per-device timeout in seconds.")
@verbose_option
@click.pass_context
def compose_shortcut(ctx, targets, output, force, timeout):
    """
    Compatibility path for `penguin compose <target...>`.
    """
    def work():
        _startup_checks(ctx.obj['VERBOSE'])
        return _run_compose_shortcut(ctx, targets, output, force, timeout).values()
    _run_then_exit(work, "compose run")


cli.add_command(_utils_group)


if __name__ == "__main__":
    cli()
