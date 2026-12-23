"""
Snapshot Plugin (snapshot.py) for Penguin
==========================================

Saves and restores VM snapshots (QEMU savevm/loadvm). Driven by the
``core.snapshot`` config section (snapshotting is active whenever ``save_at`` or
``boot_from`` is set — there is no separate enable flag):

- ``save_at: readiness``: save when Penguin's own setup of the guest is done,
  just before the firmware's init starts. Restoring it skips Penguin's boot
  time, not the firmware's.
- ``save_at: manual``: save/restore on request — from inside the guest via the
  ``snapshot_save`` / ``snapshot_load`` hypercalls, or from the host via the
  RemoteCtrl socket (see ``cli_snapshot``).
- ``boot_from``: the run was already restored at boot via ``-loadvm``; this
  plugin announces the restore so host-side plugins can rehydrate.

All save requests funnel into :meth:`request_save`, which *arms* the capture at a
chosen execution boundary ("find a safe spot") rather than snapping at the
request instant:

- ``when="next_syscall"`` (default for host-driven requests): capture at the next
  syscall return (optionally filtered to a process) — a clean userspace/kernel
  boundary.
- ``when="symbol"``: capture when execution reaches a symbol (one-shot uprobe).
- ``when="now"``: capture immediately (used by the in-guest triggers, which are
  already at a hypercall boundary).

A save runs on QEMU's main loop with the VM stopped
(``KVMQemu.schedule_stopped``), so it is safe to request from a vCPU-thread
callback. :meth:`request_save` only schedules it; :meth:`wait` says how it went.
A snapshot counts as saved, with its host state written, ``on_snapshot`` sent and
the file in place, only once QEMU has written all of it. A failed save leaves the
project's existing snapshots as they were (see ``penguin.snapshots``).

Other plugins that hold host-side state (e.g. the VPN bridge) reconcile by
subscribing to this plugin's ``on_snapshot`` / ``on_restore`` events.
"""

import json
import os
import threading
from datetime import datetime
from os.path import join

import yaml

from penguin import Plugin, plugins
from penguin.snapshots import FAILED_FILE, SnapshotError, check_tag, host_state_path


#: Where the hook APIs keep what was registered but not yet installed in the
#: guest. In a restored run that is everything, see Snapshot._lost_by_restore.
_HOOKS = (("syscall hooks", "Syscalls", "_pending_hooks"),
          ("uprobes", "Uprobes", "_pending_uprobes"),
          ("kprobes", "Kprobes", "_pending_kprobes"))
_FILE_MODELS = (("Proc", "_pending_procs"), ("Devfs", "_pending_devfs"),
                ("Sysctl", "_pending_sysctls"), ("Sysfs", "_pending_sysfs"))


def _owner(handler) -> str:
    """Name of the plugin a hook's handler belongs to."""
    func = getattr(handler, "_original_func", handler)
    if hasattr(func, "__self__"):
        return type(func.__self__).__name__
    return getattr(func, "__qualname__", repr(func)).split(".")[0]


class _Save:
    """One save request."""

    def __init__(self, tag: str) -> None:
        self.tag = tag
        self.finished = threading.Event()
        self.error = None


class Snapshot(Plugin):
    def __init__(self) -> None:
        self.outdir = self.get_arg("outdir")
        self.proj_dir = self.get_arg("proj_dir")
        conf = self.get_arg("conf")
        snap = (conf["core"].get("snapshot") if conf else None) or {}

        self.tag = snap.get("tag", "boot")
        self.save_at = snap.get("save_at")
        self.boot_from = snap.get("boot_from")
        self.stop_after_save = bool(snap.get("stop_after_save"))
        # Snapshotting is active whenever a save or restore is configured;
        # there is no separate enable flag.
        self.enabled = (self.save_at is not None) or (self.boot_from is not None)
        self.saved = False
        # The file the guest runs on (penguin.snapshots.SnapshotDisk), or None
        # if this run's disk is thrown away. Set by penguin_run.
        self.disk = self.get_arg("snapshot_disk")
        self._save = None
        # The single in-flight armed save (one safe-spot at a time), so we can
        # guard against a double-fire.
        self._pending = None

        # Lifecycle events for host-side reconciliation around save/restore.
        plugins.register(self, "on_snapshot")
        plugins.register(self, "on_restore")

        if not self.enabled:
            self.logger.debug("core.snapshot not enabled; plugin idle")
            return

        if self.save_at == "readiness":
            # Observe the Readiness plugin's broadcast (don't steal the
            # single-subscriber send_hypercall "readiness" event).
            plugins.subscribe(plugins.Readiness, "ready", self.on_ready)

        # Manual triggers from inside the guest (no-op unless the guest issues
        # them). Registered regardless of save_at so a user can always poke a
        # save/restore via guest_cmd.
        plugins.send_hypercall.subscribe("snapshot_save", self.on_guest_save)
        plugins.send_hypercall.subscribe("snapshot_load", self.on_guest_load)

        if self.boot_from:
            # The VM was already restored at boot via -loadvm. Defer host-side
            # rehydration until ALL plugins have loaded (some load after us):
            # penguin_run calls dispatch_restore() right after load_plugins,
            # before the guest resumes.
            self.logger.info("Run booted from snapshot '%s'", self.boot_from)

    def dispatch_restore(self) -> None:
        """Rehydrate host-side state for a boot_from restore.

        Called by penguin_run after all plugins are loaded and before the guest
        resumes. Loads the snapshot's host sidecar into each plugin's
        load_state, then fires on_restore so plugins can re-establish bridges /
        replay bindings.
        """
        if not self.boot_from:
            return
        self._restore_host_state(self.boot_from)
        self._warn_about_lost_hooks()
        self._dispatch_lifecycle("on_restore", self.boot_from)
        plugins.publish(self, "on_restore", self.boot_from)

    def _lost_by_restore(self) -> list[str]:
        """What this run's plugins set up that doesn't work after a restore.

        Hooks and modelled files are in the restored guest, but their ids lead
        to handlers in the process that saved it. The guest doesn't ask for
        this run's either: it is past the point where it does.
        """
        loaded = {p.name: p for p in self._iter_plugins()}
        lost, owners = [], set()
        for what, api, attr in _HOOKS:
            handlers = [handler for config, handler in getattr(loaded.get(api), attr, ())
                        if config != "unregister"]
            if names := {_owner(h) for h in handlers}:
                lost.append(f"{what}: {', '.join(sorted(names))}")
                owners |= names
        # Plugins that get their data from those, such as Processes from Execs.
        followers, todo = set(), [loaded[n] for n in owners if n in loaded]
        while todo:
            for callbacks in self.plugins.plugin_cbs.get(todo.pop(), {}).values():
                for name in {_owner(cb) for cb in callbacks} - owners - followers:
                    followers.add(name)
                    if name in loaded:
                        todo.append(loaded[name])
        if followers:
            lost.append(f"events from those plugins: {', '.join(sorted(followers))}")
        files = sorted(entry[0] for api, attr in _FILE_MODELS
                       for entry in getattr(loaded.get(api), attr, ()))
        if files:
            shown = ("such as " if len(files) > 8 else "") + ", ".join(files[:8])
            lost.append(f"all {len(files)} modelled files: {shown}")
        core = (self.get_arg("conf") or {}).get("core") or {}
        used = [f"core.{key}" for key in ("shared_dir", "core_dumps") if core.get(key)]
        if used:
            lost.append(f"/igloo/shared ({', '.join(used)}): the guest gets 'Protocol error'")
        return lost

    def _warn_about_lost_hooks(self) -> None:
        if lost := self._lost_by_restore():
            self.logger.warning(
                "This run is restored from snapshot '%s'. The guest runs, but the following "
                "belonged to the run that saved it and does not work in this one (hooks don't "
                "fire, modelled files return errors or wrong data). See docs/snapshots.md.\n  %s",
                self.boot_from, "\n  ".join(lost))

    # --- triggers -----------------------------------------------------------

    def on_ready(self, kind: str = "igloo_init"):
        # Readiness IS the chosen point; capture at the next main-loop tick.
        if kind == "igloo_init" and not self.saved:
            self.request_save(self.tag, when="now")

    def on_guest_save(self, tag: str = "", when: str = "now", proc: str = ""):
        # The guest explicitly asked, from a hypercall boundary.
        ok = self.request_save(tag or self.tag, when=when or "now",
                               proc=proc or None)
        return (0 if ok else 1), ("snapshot armed" if ok else "not armed")

    def on_guest_load(self, tag: str = ""):
        ok = self.request_restore(tag or self.tag)
        return (0 if ok else 1), ("restore scheduled" if ok else "not scheduled")

    # --- public API ---------------------------------------------------------

    def request_save(self, tag=None, when="next_syscall", proc=None,
                     symbol=None) -> bool:
        """Arm a savevm at a safe execution boundary.

        :param tag: snapshot name (defaults to the configured tag).
        :param when: ``next_syscall`` | ``symbol`` | ``now``.
        :param proc: optional process-name filter for the boundary.
        :param symbol: required when ``when='symbol'``.
        :return: True if the capture was scheduled/armed, which does not mean
            that it will succeed: see :meth:`wait`.
        """
        tag = tag or self.tag
        try:
            check_tag(tag)
        except SnapshotError as e:
            self.logger.error("Not saving a snapshot: %s", e)
            return False
        if when == "now":
            return self._do_save_now(tag)
        if when == "next_syscall":
            return self._arm(tag, "syscall", proc)
        if when == "symbol":
            if not symbol:
                self.logger.error("snapshot when='symbol' needs a symbol")
                return False
            return self._arm(tag, "symbol", proc, symbol)
        self.logger.error("Unknown snapshot 'when': %s", when)
        return False

    def wait(self, timeout: float) -> str | None:
        """Wait for the last scheduled save. Returns what went wrong, or None
        if it succeeded. Not for the guest's or QEMU's own threads: the save
        needs both."""
        save = self._save
        if save is None:
            return "no save was scheduled"
        if not save.finished.wait(timeout):
            return f"still not finished after {timeout:.0f} s"
        return save.error

    def request_restore(self, tag=None) -> bool:
        """Schedule a loadvm of ``tag`` into the running guest."""
        tag = tag or self.tag
        if self.disk is not None and tag not in (have := self.disk.tags()):
            # QEMU would stop the guest first and not start it again.
            self.logger.error("Can't load snapshot '%s': this run's disk only has %s",
                              tag, ", ".join(have) or "no snapshots")
            return False
        self.logger.info("Scheduling snapshot restore '%s'", tag)
        ok = self.panda.schedule_snapshot(tag, load=True)
        if ok:
            plugins.publish(self, "on_restore", tag)
        return ok

    # --- safe-spot arming ---------------------------------------------------

    def _arm(self, tag, kind, proc, symbol=None) -> bool:
        """Register a one-shot boundary hook that fires the save exactly once.

        The hook callback MUST be a bound method (``self._on_boundary``), not a
        closure: the syscalls/uprobes APIs re-resolve callbacks by
        ``__qualname__`` (``Class.method`` -> ``getattr(plugins, Class).method``)
        on each event, so a nested closure would be misdetected as a method that
        doesn't exist on the instance. Only one save is armed at a time.
        """
        if self.boot_from:
            # See _lost_by_restore: the save would never happen.
            self.logger.error("Hooks don't work in a restored run, so a save can't wait for a "
                              "%s; use when=now", kind)
            return False
        if self._pending and not self._pending.get("fired"):
            self.logger.warning("A snapshot is already armed; replacing it")
            self._disarm()
        state = {"tag": tag, "fired": False, "handle": None, "unregister": None}
        try:
            if kind == "syscall":
                state["handle"] = plugins.syscalls.syscall(
                    "on_all_sys_return", comm_filter=proc)(self._on_boundary)
                state["unregister"] = plugins.syscalls.unregister
            else:  # symbol
                state["handle"] = plugins.uprobes.uprobe(
                    symbol=symbol, process_filter=proc)(self._on_boundary)
                state["unregister"] = plugins.uprobes.unregister
        except Exception as e:
            self.logger.error("Failed to arm snapshot boundary: %s", e)
            return False
        self._pending = state
        where = symbol or (f"proc {proc}" if proc else "any process")
        self.logger.info("Armed snapshot '%s' at %s (%s)", tag, kind, where)
        return True

    def _on_boundary(self, *_args, **_kwargs):
        """One-shot boundary callback (bound method — see _arm)."""
        state = self._pending
        if not state or state.get("fired"):
            return
        state["fired"] = True
        self._disarm()
        self._do_save_now(state["tag"])

    def _disarm(self) -> None:
        state = self._pending
        if not state:
            return
        try:
            if state.get("unregister") and state.get("handle") is not None:
                state["unregister"](state["handle"])
        except Exception as e:
            self.logger.debug("snapshot hook unregister failed: %s", e)

    # --- actions ------------------------------------------------------------

    def _do_save_now(self, tag: str) -> bool:
        """Schedule a save of the running guest under ``tag`` immediately."""
        if self._save is not None and not self._save.finished.is_set():
            self.logger.error("Not saving snapshot '%s': still saving '%s'", tag, self._save.tag)
            return False
        self.logger.info("Saving snapshot '%s'", tag)
        save = self._save = _Save(tag)
        try:
            self.panda.schedule_stopped(lambda: self._write_snapshot(save),
                                        lambda error: self._save_done(save, error))
        except RuntimeError as e:
            self._save_done(save, e)
            return False
        return True

    def _write_snapshot(self, save: _Save) -> None:
        """Save guest and host state. On the main loop, with the VM stopped."""
        if save.finished.is_set():
            return  # the run ended first, see uninit
        tag = save.tag
        states = self._collect_host_state()
        if self.disk is None:
            self.logger.warning(
                "core.snapshot.save_at is not set, so snapshot '%s' can only be loaded "
                "into this run and is gone when it ends", tag)
        else:
            self.disk.prepare(tag)
        try:
            if not self.panda.save_snapshot(tag):
                raise SnapshotError("QEMU could not write it (its message is in the log above, "
                                    "or in qemu_stderr.txt)")
        finally:
            if self.disk is not None:
                self.disk.release()
        if self.disk is not None:
            self.disk.commit(tag, json.dumps(states) if states else None)
            self._write_sidecar(tag)
            self.logger.info("Saved snapshot '%s' in %s, with the state of %d plugin(s)",
                             tag, self.disk.path, len(states))

    def _save_done(self, save: _Save, error) -> None:
        if save.finished.is_set():
            return
        if error is not None:
            self._save_failed(save, str(error) or type(error).__name__)
            return
        self.saved = True
        save.finished.set()
        self._dispatch_lifecycle("on_snapshot", save.tag)
        plugins.publish(self, "on_snapshot", save.tag)
        if self.stop_after_save:
            self.logger.info("stop_after_save set; ending analysis")
            self.panda.end_analysis()

    def _save_failed(self, save: _Save, error: str) -> None:
        save.error = error
        save.finished.set()
        self.logger.error("Snapshot '%s' was NOT saved: %s", save.tag, error)
        if self.stop_after_save:
            self._fail_run(f"snapshot '{save.tag}' was not saved: {error}")
            self.panda.end_analysis()

    def _fail_run(self, error: str) -> None:
        os.makedirs(self.outdir, exist_ok=True)
        with open(join(self.outdir, FAILED_FILE), "w") as f:
            f.write(error + "\n")

    def uninit(self) -> None:
        if self._save is not None and not self._save.finished.is_set():
            self._save_failed(self._save, "the run ended first")
        elif self._pending and not self._pending["fired"]:
            self.logger.error("Snapshot '%s' was NOT saved: the run ended before the guest "
                              "got to the point to save at", self._pending["tag"])
        if (self.stop_after_save and self.save_at and not self.boot_from and not self.saved
                and (self._save is None or not self._save.error)):
            error = "the run ended before a snapshot was saved"
            self.logger.error("stop_after_save is set, but %s", error)
            self._fail_run(error)

    # --- host-side state (output-dir carry + opt-in save/load_state) --------

    def _iter_plugins(self):
        # plugins.plugins maps name -> instance for everything loaded.
        return list(getattr(self.plugins, "plugins", {}).values())

    def _collect_host_state(self) -> dict:
        states = {}
        for p in self._iter_plugins():
            try:
                data = p.save_state()
                json.dumps(data)
            except Exception as e:
                self.logger.warning("save_state failed for %s: %s", p.name, e)
                continue
            if data is not None:
                states[p.name] = data
        return states

    def _restore_host_state(self, tag: str) -> None:
        path = host_state_path(join(self.proj_dir, "qcows"), tag)
        if not os.path.isfile(path):
            self.logger.debug("No host sidecar for snapshot '%s'", tag)
            return
        try:
            with open(path) as f:
                states = dict(json.load(f))
        except (ValueError, TypeError) as e:
            raise SnapshotError(f"{path} is damaged ({e}). Without the file the snapshot can be "
                                "restored, but open ports and VPN bridges are lost") from e
        by_name = {p.name: p for p in self._iter_plugins()}
        for name, data in states.items():
            p = by_name.get(name)
            if p is None:
                self.logger.debug("Plugin %s not loaded; skipping its state", name)
                continue
            try:
                p.load_state(data)
            except Exception as e:
                self.logger.warning("load_state failed for %s: %s", name, e)

    def _dispatch_lifecycle(self, method_name: str, tag: str) -> None:
        for p in self._iter_plugins():
            if p is self:
                continue
            try:
                getattr(p, method_name)(tag)
            except Exception as e:
                self.logger.warning("%s.%s failed: %s", p.name, method_name, e)

    # --- helpers ------------------------------------------------------------

    def _write_sidecar(self, tag: str) -> None:
        os.makedirs(self.outdir, exist_ok=True)
        meta = {"tag": tag, "saved_at": datetime.now().isoformat()}
        with open(join(self.outdir, "snapshot.yaml"), "w") as f:
            yaml.safe_dump(meta, f, sort_keys=True)
