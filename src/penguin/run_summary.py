"""
penguin.run_summary
===================

Aggregate a completed run's scattered output artifacts into a single
machine-readable ``summary.json`` in the result directory.

A run's signal is spread across many output files (``health_final.yaml``,
``netbinds.csv``, ``pseudofiles_failures.yaml``, ``scores.txt``, ...). This
module reads the artifacts that already exist — it never recomputes them —
and writes one digest that humans triaging a run and outer loops
(explore / CI / escalation) can parse without re-opening everything.

Schema (``schema_version`` 5)
-----------------------------

- ``score`` (float): total score, the sum of the ``scores`` values (same
  number written to ``score.txt``).
- ``scores`` (dict): the per-metric dict from ``calculate_score``, verbatim.
  A metric whose producer did not run is absent rather than ``0``: ``execs``,
  ``bound_sockets`` and ``devices_accessed`` (health plugin),
  ``script_lines_covered`` (shell plugin), ``crashes`` (crash reporter), and
  ``processes_run``, ``modules_loaded`` and ``blocks_covered``, which need a
  ``coverage.csv`` that nothing in this version writes. ``nopanic``
  stays ``1`` when the console could not be checked; read ``panic`` to tell
  the two apart. Since schema 5 it is absent, not ``1``, when the firmware's
  init never ran (``end_reason`` ``setup_error`` or ``emulator_error``).
- ``binds`` (list|null): one entry per working service bind from ``netbinds.csv``:
  ``{proc, proto, ipvn, ip, port, time}`` plus ``pid`` when the CSV carries a
  pid column and ``{state, closed_time}`` when it carries lifecycle columns.
  Only ``listening``/``closed`` sockets are included — ``pending``/
  ``transient`` binds are not working services and are excluded. ``null`` if
  there is no readable ``netbinds.csv`` (netbinds plugin didn't run). Before
  schema 4 that case was ``[]``.
- ``crashes`` (list|null): entries from ``crashes.yaml``; ``[]`` if the crash
  reporter ran and found none, ``null`` if it did not run (no ``crashes.yaml``)
  or its report is empty, truncated or unparseable (e.g. the run was killed
  while the reporter rewrote it at the end).
  The reporter is off in most runs, so ``[]`` must not be read as "nothing
  crashed" without first establishing that something was watching.
- ``unmodeled_pseudofiles`` (int|null): number of distinct paths in
  ``pseudofiles_failures.yaml``; ``null`` if the tracker didn't run or its
  file is empty or unparseable.
- ``default_answers`` (dict|null): how often the guest was answered by a
  pseudofile model that Penguin chose rather than one written for the target,
  from ``pseudofiles_defaults.yaml``: ``{paths, hits, top}``. ``top`` lists up
  to 5 ``{path, op, cmd, provenance, hits, per_s, callers}``, most hits first;
  ``cmd`` is set for ioctls only, and ``per_s`` is null for a single hit. A
  high ``per_s`` can mean a process spinning on an answer it can't use.
  ``null`` if the tracker didn't run or its file is empty or unparseable.
- ``devfs_failures`` (int|null): number of /dev nodes penguin meant to
  create but did not, from ``devfs_failures.yaml`` (the guest driver refused
  the device, or two modeled paths conflict, e.g. ``/dev/X`` and
  ``/dev/X/Y``); ``null`` if the devfs plugin didn't run or its file is empty
  or unparseable.
- ``stalled_threads`` (int|null): number of blocked threads reported in
  ``waitgraph.yaml``; ``null`` if stall diagnostics didn't run. No plugin in
  this version writes ``waitgraph.yaml``, so this is currently always ``null``;
  the key is kept so consumers have a stable schema.
- ``panic`` (bool|null): kernel panic observed. ``True`` when one was seen,
  ``False`` when the console was read and none was found, and ``null`` when the
  check did not run -- there was no ``console.log`` or it could not be read, or the caller
  scored with ``have_console=False`` (``core.graphics: true`` runs without a
  serial console log, so the detector has nothing to read). A run
  that stopped without panicking and a run whose panic detector never ran are
  different facts and must not both report ``False``. The panic the kernel
  raises because init exited is not counted here; see ``init_exit``.
- ``init_exit`` (str|false|null): init (PID 1) exited or was killed, which
  stops the kernel ("Attempted to kill init!"). The value is the exit code
  as the kernel printed it, e.g. ``"0x00000000"`` for a clean exit or
  ``"0x0000000b"`` for SIGSEGV. ``false`` when the console was read and init
  did not exit; ``null`` under the same conditions as ``panic``. The
  ``nopanic`` score is 0 for either a panic or an init exit.
- ``portal_dropped`` (int|null): portal calls the guest driver dropped
  because it had no region page for them, so the host never saw those
  events. Taken from the driver's ratelimited ``dropped`` messages in
  ``console.log``, each of which carries the running total, so it is a lower
  bound if the last warnings were ratelimited away. ``0`` when the console
  shows none; ``null`` under the same conditions as ``panic``. A non-zero
  value is also logged as a warning.
- ``wallclock_s`` (float|null): wallclock duration of the emulation run,
  measured by the caller; ``null`` if unknown.
- ``end_reason`` (str|null): how the emulation ended (added in schema 3):

  - ``"timeout"``: ``core.timeout`` (or ``--timeout``) ran out.
  - ``"timeout_backstop"``: the run was still going 120 s after its timeout,
    so ``penguin run`` stopped it with a SIGTERM, or killed it 120 s later.
    ``error`` is ``null`` if it then still ended with complete results (a
    plugin that is slow to unload).
  - ``"plugin_request"``: a plugin ended the run (``plugins.request_shutdown``,
    e.g. the verifier once all tests passed, or ``fetch_web`` when done).
  - ``"plugin_error"``: a plugin's handler raised, which ended the emulation
    (see ``plugin_errors``).
  - ``"setup_error"``: the firmware's init never ran: a plugin did not load,
    the emulator could not be set up, or the guest's files could not be put in
    place (added in schema 5).
  - ``"emulator_error"``: the emulator refused to start, crashed or was killed
    (added in schema 5).
  - ``"guest_exit"``: nothing penguin knows of asked it to stop: the guest
    powered off or rebooted, or its kernel panicked.
  - ``"sigterm"``: stopped by SIGTERM (``penguin down``, ``docker stop``,
    ``kill``).
  - ``"sigint"``: stopped by Ctrl+C.
  - ``"sigusr1"``: stopped by SIGUSR1, the deprecated alias for SIGTERM.

  ``null`` if the caller did not say. ``penguin run`` exits with status 1 for
  ``setup_error`` and ``emulator_error``, for ``timeout_backstop`` unless
  the results are complete, and for ``plugin_error`` with ``core.on_plugin_error: fail``; with 128 + the signal
  for the stop signals; and with 0 otherwise.
- ``error`` (str|null): what went wrong if the run failed, that is, when
  ``penguin run`` exits with status 1 for it (added in schema 5).
- ``plugin_errors`` (list): the exceptions plugins' handlers raised, from
  ``plugin_errors.yaml``: ``{error, where, count}`` for each distinct one,
  first seen first (added in schema 5). ``[]`` if there were none. Listed also
  when they did not make the run fail.
- ``suggest`` (list|null): starting models for the unmodeled pseudofiles that
  matter most: the first 10 entries of ``pseudofiles_failures.yaml`` that carry
  a suggestion, in that file's order (highest impact first). Each is
  ``{path, impact, suggest}``, copied verbatim from the tracker. They are
  heuristics to check against the real driver, not fixes to apply blindly: the
  tracker cannot tell what an ioctl should have returned. ``null`` under the
  same conditions as ``unmodeled_pseudofiles``. Before schema 4 this was always
  ``[]``.

Fields sourced from optional artifacts distinguish "producer didn't run"
(``null``) from "producer ran and found nothing" (``0`` / ``[]``). That rule is
the schema's, not a per-field courtesy: every field above obeys it. Schema 1
stated the rule and then contradicted it two paragraphs earlier for ``crashes``
and ``panic``, so both reported a negative finding when nothing had been
measured.

``summary.json`` is written only for runs that completed and scored — outer
loops must treat a missing ``summary.json`` as "run did not complete". The
end reason and error of such a run are in ``.end_reason`` and ``.end_error`` in
the same directory.

This file is *what happened* in a run. Its sibling ``run_manifest.yaml``
(what was run: input hashes, config identity) is a separate artifact with a
different lifecycle — the manifest describes inputs and can be written even
when a run dies; the summary exists only once a run completed and scored.

Functions
---------
- build_run_summary
- write_run_summary
"""
import csv
import json
import os
import re
from penguin import getColoredLogger
from .common import HANDLER_ERRORS_FILE, yaml

logger = getColoredLogger("penguin.run_summary")

SUMMARY_FILE = "summary.json"
SUMMARY_SCHEMA_VERSION = 5

# Most entries copied from pseudofiles_failures.yaml into ``suggest``.
MAX_SUGGESTIONS = 10


def _load_yaml(path):
    """Load a YAML artifact, returning None if absent or unparseable."""
    try:
        with open(path) as f:
            return yaml.safe_load(f)
    except FileNotFoundError:
        return None
    except yaml.YAMLError as e:
        logger.warning(f"Could not parse {path}: {e}")
        return None


def _load_binds(result_dir: str) -> list[dict] | None:
    """Read first-seen binds from netbinds.csv (written by the netbinds plugin).

    Base columns: procname,ipvn,domain,guest_ip,guest_port,[pid,]time. The
    lifecycle rework adds state,closed_time, where state is one of
    pending|listening|transient|closed. Per the lifecycle contract a
    pending/transient socket must not read as a working service, so those rows
    are excluded from ``binds``; listening and (cleanly) closed sockets are
    kept. CSVs without a state column are read as before, all rows included.

    Returns None when there is no readable CSV: nothing was watching for binds.
    """
    binds = []
    path = os.path.join(result_dir, "netbinds.csv")
    try:
        with open(path, newline="") as f:
            for i, row in enumerate(csv.DictReader(f)):
                state = row.get("state") or None
                if state is not None and state not in ("listening", "closed"):
                    continue
                try:
                    bind = {
                        "proc": row["procname"],
                        "proto": row["domain"],
                        "ipvn": int(row["ipvn"]),
                        "ip": row["guest_ip"],
                        "port": int(row["guest_port"]),
                        "time": float(row["time"]),
                    }
                    pid = row.get("pid")
                    if pid:
                        bind["pid"] = int(pid)
                    if state is not None:
                        bind["state"] = state
                        closed_time = row.get("closed_time")
                        bind["closed_time"] = float(closed_time) if closed_time else None
                    binds.append(bind)
                except (KeyError, TypeError, ValueError) as e:
                    logger.warning(f"Skipping malformed row {i + 1} in {path}: {e}")
    except FileNotFoundError:
        return None
    except (IOError, csv.Error) as e:
        logger.warning(f"Could not read {path}: {e}")
        return None
    return binds


def load_crash_records(result_dir: str):
    """Read crash records from crashes.yaml (crash reporter).

    Returns the list of records (``[]`` when the reporter ran and found
    none), or None when there is no usable report: the reporter didn't run
    (no ``crashes.yaml``), or the file is empty, truncated or not a crash
    report. The reporter rewrites the file in its uninit(), so a run killed
    during that rewrite leaves one behind; "could not read the report" is
    not "nothing crashed". The reporter is also off in most runs, so an
    unconditional ``[]`` would report "nothing crashed" where nothing was
    watching. :func:`penguin.manager.calculate_score` reads it through this
    function too, so the score and the summary agree.
    """
    path = os.path.join(result_dir, "crashes.yaml")
    try:
        with open(path) as f:
            data = yaml.safe_load(f)
    except FileNotFoundError:
        return None
    except (OSError, yaml.YAMLError) as e:
        logger.warning(f"Could not read or parse {path}: {e}")
        return None
    # Written as {"crashes": [...]}; tolerate a bare list too.
    if isinstance(data, dict):
        data = data.get("crashes")
    if not isinstance(data, list):
        logger.warning(f"{path} is empty or not a crash report; crashes unknown")
        return None
    return data


_INIT_EXIT = re.compile(r"Attempted to kill init!?\s*exitcode=(0x[0-9a-fA-F]+)")


def scan_console(result_dir: str, have_console: bool | None = True):
    """Look for a kernel panic and for init exiting in the run's console.log.

    Returns ``(panic, init_exit)``. ``panic`` is True when the console shows a
    kernel panic other than the one the kernel raises because init (PID 1)
    exited, and False when the console was read and has none. ``init_exit``
    is init's exit code as printed (``"0x00000000"``) when it exited, and
    False when the console was read and it did not. Both are None when the
    check could not run: the caller scored without a console
    (``have_console=False``), there is no ``console.log``, or it could not be
    read.

    "Attempted to kill init" is not a kernel fault: the kernel stops because
    the firmware's init exited or was killed. Reporting it as a panic sends
    triage to the kernel when the cause is in userspace.
    """
    if have_console is False:
        return None, None
    path = os.path.join(result_dir, "console.log")
    panic, init_exit = False, False
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if "Attempted to kill init" in line:
                    if init_exit is False:
                        m = _INIT_EXIT.search(line)
                        init_exit = m.group(1) if m else "unknown"
                elif "Kernel panic" in line:
                    panic = True
    except FileNotFoundError:
        return None, None
    except OSError as e:
        logger.error(f"Could not read {path}: {e}")
        return None, None
    return panic, init_exit


# preinit.sh gives up with one of these, before the firmware's init starts.
_GUEST_SETUP_FAILURE = re.compile(
    r"\[IGLOO INIT\] (?:FATAL: igloo\.ko failed to load|ERROR: gen_live_image\.sh failed).*")


def guest_setup_failure(result_dir: str) -> str | None:
    """What penguin's own boot script printed to console.log if it gave up
    before starting the firmware's init, else None."""
    try:
        with open(os.path.join(result_dir, "console.log"), encoding="utf-8", errors="ignore") as f:
            for line in f:
                if m := _GUEST_SETUP_FAILURE.search(line):
                    return m.group(0).strip()
    except OSError:
        pass
    return None


def _load_path_map(result_dir: str, name: str) -> dict | None:
    """Read a path-keyed YAML artifact such as pseudofiles_failures.yaml.

    Its producers write ``{}`` when they ran and found nothing. None means
    nothing was measured: the file is absent (producer off), or empty or
    unparseable (run killed while writing it).
    """
    path = os.path.join(result_dir, name)
    if not os.path.isfile(path):
        return None
    data = _load_yaml(path)
    if not isinstance(data, dict):
        logger.warning(f"{path} is empty or malformed; its results are unknown")
        return None
    return data


def _default_answers(result_dir: str):
    """Digest pseudofiles_defaults.yaml; None if it is absent or unusable."""
    data = _load_path_map(result_dir, "pseudofiles_defaults.yaml")
    if data is None:
        return None
    rows = []
    try:
        for name, ops in data.items():
            for op, rec in ops.items():
                # ioctl records are one level deeper, keyed by command
                for cmd, r in [(None, rec)] if "count" in rec else rec.items():
                    span = r["last"] - r["first"]
                    rows.append({
                        "path": name, "op": op, "cmd": cmd,
                        "provenance": r["provenance"], "hits": r["count"],
                        "per_s": round(r["count"] / span, 1) if span > 0 else None,
                        "callers": r["callers"],
                    })
    except (AttributeError, KeyError, TypeError) as e:  # cut short, but still YAML
        logger.warning(f"pseudofiles_defaults.yaml is malformed: {type(e).__name__}: {e}")
        return None
    rows.sort(key=lambda r: r["hits"], reverse=True)
    return {"paths": len(data), "hits": sum(r["hits"] for r in rows), "top": rows[:5]}


def _count(data: dict | None) -> int | None:
    return None if data is None else len(data)


def _suggestions(failures: dict | None) -> list[dict] | None:
    """The top entries of pseudofiles_failures.yaml that suggest a model."""
    if failures is None:
        return None
    # The tracker writes the file ranked by impact, so file order is the rank.
    ranked = [
        {"path": path, "impact": entry.get("impact"), "suggest": entry["suggest"]}
        for path, entry in failures.items()
        if isinstance(entry, dict) and entry.get("suggest")
    ]
    return ranked[:MAX_SUGGESTIONS]


def _count_stalled_threads(result_dir: str):
    """Count blocked threads from waitgraph.yaml (stall diagnostics) when present."""
    path = os.path.join(result_dir, "waitgraph.yaml")
    if not os.path.isfile(path):
        return None
    data = _load_yaml(path)
    if isinstance(data, dict):
        threads = data.get("threads", [])
        return len(threads) if isinstance(threads, list) else 0
    return 0


def _console_state(result_dir: str, scores: dict[str, int], have_console: bool | None):
    """Resolve ``panic`` and ``init_exit`` (see :func:`scan_console`).

    ``nopanic`` is 0 when either was seen, so it can't tell them apart, and a
    1 is both "read the console, found nothing" and "could not read it". The
    console is read again with the same detector. Only if that read fails
    does a 0 still count: it came from a positive match, so something was
    seen, and it is reported as a panic. The presence of ``console.log``
    alone is not enough: an unreadable file is present.
    """
    panic, init_exit = scan_console(result_dir, have_console)
    if panic is None and scores.get("nopanic", 1) == 0:
        return True, None
    return panic, init_exit


# igloo_driver's warning for a portal call dropped for lack of a region page:
# "igloo: portal call <name> (<num>) dropped: no region page (<why>); <n> dropped so far"
_PORTAL_DROP_RE = re.compile(r"igloo: portal call (\S+) \(\S+\) dropped: .*; (\d+) dropped so far")


def _portal_drops(result_dir: str):
    """Portal calls the driver dropped, from its warnings in console.log.

    Returns (count, names): count is the highest running total printed (a
    lower bound, since the warning is ratelimited), names the call names
    seen. (None, []) when there is no console.log.
    """
    path = os.path.join(result_dir, "console.log")
    count, names = 0, []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if "dropped so far" not in line:
                    continue
                m = _PORTAL_DROP_RE.search(line)
                if m:
                    count = max(count, int(m.group(2)))
                    if m.group(1) not in names:
                        names.append(m.group(1))
    except FileNotFoundError:
        return None, []
    except OSError as e:
        logger.warning(f"Could not read {path}: {e}")
        return None, []
    return count, names


def build_run_summary(
    result_dir: str,
    scores: dict[str, int],
    wallclock_s: float | None = None,
    have_console: bool | None = None,
    end_reason: str | None = None,
    error: str | None = None,
) -> dict:
    """
    Aggregate a completed run's artifacts into the summary dict.

    :param result_dir: Directory containing the run's output artifacts.
    :param scores: Per-metric score dict from ``calculate_score`` (embedded
        verbatim; the total is derived from it, matching ``score.txt``).
    :param wallclock_s: Emulation wallclock seconds, if the caller measured it.
    :param have_console: The same value the caller passed to
        ``calculate_score``. Pass it: without it, a run scored with
        ``have_console=False`` that happens to have a stale ``console.log``
        reports ``panic: false`` for a check that never ran. ``None`` means
        "unknown" and falls back to the console log's presence.
    :param end_reason: How the emulation ended, as returned by
        :meth:`penguin.manager.PandaRunner.run`; ``None`` if unknown.
    :param error: What went wrong, if the run failed.
    :return: The summary dict (see module docstring for the schema).
    """
    portal_dropped, portal_drop_calls = (
        _portal_drops(result_dir) if have_console is not False else (None, []))
    if portal_dropped:
        logger.warning(
            f"The guest driver dropped at least {portal_dropped} portal calls "
            f"({', '.join(portal_drop_calls)}): no memory for a region page, so "
            "the host never saw those events. See console.log.")
    panic, init_exit = _console_state(result_dir, scores, have_console)
    failures = _load_path_map(result_dir, "pseudofiles_failures.yaml")
    plugin_errors = _load_yaml(os.path.join(result_dir, HANDLER_ERRORS_FILE)) or []
    if plugin_errors:
        logger.error(
            f"Plugin handlers raised {len(plugin_errors)} different error(s), the first: "
            f"{plugin_errors[0]['error']} ({plugin_errors[0]['where']}). "
            "All are in plugin_errors in summary.json.")
    return {
        "schema_version": SUMMARY_SCHEMA_VERSION,
        "score": float(sum(scores.values())),
        "scores": scores,
        "binds": _load_binds(result_dir),
        "crashes": load_crash_records(result_dir),
        "unmodeled_pseudofiles": _count(failures),
        "default_answers": _default_answers(result_dir),
        "devfs_failures": _count(_load_path_map(result_dir, "devfs_failures.yaml")),
        "stalled_threads": _count_stalled_threads(result_dir),
        "portal_dropped": portal_dropped,
        "panic": panic,
        "init_exit": init_exit,
        "wallclock_s": round(wallclock_s, 3) if wallclock_s is not None else None,
        "end_reason": end_reason,
        "error": error,
        "plugin_errors": plugin_errors,
        "suggest": _suggestions(failures),
    }


def write_run_summary(
    result_dir: str,
    scores: dict[str, int],
    wallclock_s: float | None = None,
    have_console: bool | None = None,
    end_reason: str | None = None,
    error: str | None = None,
) -> str:
    """
    Build and write ``summary.json`` into ``result_dir``. Returns its path.
    """
    summary = build_run_summary(
        result_dir, scores, wallclock_s=wallclock_s, have_console=have_console,
        end_reason=end_reason, error=error,
    )
    path = os.path.join(result_dir, SUMMARY_FILE)
    with open(path, "w") as f:
        json.dump(summary, f, indent=2)
        f.write("\n")
    return path
