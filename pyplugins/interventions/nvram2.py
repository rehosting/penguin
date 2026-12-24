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

from penguin import Plugin, plugins, PluginArgs
from pydantic import Field
import csv
import os
import shutil
import yaml

log = "nvram.csv"

# Must match the NVRAM_LOG_* defines in libnvram/nvram.c.
NVRAM_LOG_GET = 1
NVRAM_LOG_SET = 2

persisted_file = "nvram_state.yaml"

# Where the guest keeps its keys (MOUNT_POINT in libnvram/config.h)
STORE = "/igloo/libnvram_tmpfs/"

# access: 0 = miss get, 1 = hit get, 2 = set, 3 = clear


def _guest_bytes(value):
    """The bytes the guest set. mem.read_str() decodes them as latin-1, so
    encoding as UTF-8 would make every byte over 0x7f two. Anything latin-1
    can't hold was typed into the state file by hand: leave that alone."""
    try:
        return value.encode("latin-1") if isinstance(value, str) else value
    except UnicodeEncodeError:
        return value


def _key_of(path):
    """The key in the path a guest reports. A key can have a "/" itself, such
    as pci/1/1/macaddr."""
    return path[len(STORE):] if path.startswith(STORE) else path.split("/")[-1]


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
            saved = {k: _guest_bytes(v) for k, v in self.state.items()}
            config["nvram"] = {k: v for k, v in {**config_nvram, **saved}.items()
                               if k not in self.removed}

        # Even at debug level, logging every nvram get/clear can be very verbose.
        # As such, we only debug log nvram sets

        self.log_row("key", "operation", "value")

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
            # Out of the way, or the state of this run would replace it
            kept = f"{self.persist_path}.damaged"
            try:
                os.replace(self.persist_path, kept)
            except OSError:
                kept = self.persist_path
            self.logger.warning(f"failed to load persisted nvram, kept as {kept}: {e}")
            return {}, set()

    def uninit(self) -> None:
        if not (self.persist and self.persist_path):
            return
        saved = {"nvram": self.state}
        if self.removed:
            saved["removed"] = sorted(self.removed)
        try:
            # Not in place: a run that is killed here would leave half a file
            tmp = f"{self.persist_path}.tmp"
            with open(tmp, "w") as f:
                yaml.safe_dump(saved, f, sort_keys=True)
            os.replace(tmp, self.persist_path)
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

    def log_row(self, key: str, operation: str, value: str = "") -> None:
        """
        Append a row to nvram.csv. A key or value with a comma, quote or line
        break is quoted, so each operation stays one row.
        """
        if self.logging_enabled:
            with open(f"{self.outdir}/{log}", "a", newline="") as f:
                csv.writer(f, lineterminator="\n").writerow([key, operation, value])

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
        key = _key_of(key)

        status = "hit" if hit else "miss"
        self.log_row(key, status)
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
        key = _key_of(key)
        self.log_row(key, "set", newval)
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
        key = _key_of(key)
        self.log_row(key, "clear")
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
