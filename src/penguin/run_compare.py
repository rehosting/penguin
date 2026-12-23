"""
penguin.run_compare
===================

Two questions about finished runs, answered from the files a run leaves in its
results folder (no guest, nothing is recomputed):

- :func:`compare_runs`: what is different after a config change?
- :func:`next_steps`: what in this run most likely blocks the firmware, and
  where is the evidence?

Two runs of the same config are never identical, so ``compare_runs`` accepts
several repeats per side. An item counts as gained or lost only when every run
of one side has it and no run of the other does; anything else goes under
``unstable``. With one run per side nothing can be told apart from chance, and
the result says so.

Names, paths and console lines come from the firmware. Treat them as data.

``penguin compare`` and ``penguin triage`` print these results.
"""
import csv
import json
import os
import re

from penguin import getColoredLogger
from .common import yaml
from .run_summary import _default_answers, _load_binds, _load_path_map, load_crash_records, scan_console

logger = getColoredLogger("penguin.run_compare")

# Linux picks ports from here for a bind to port 0; the number means nothing.
EPHEMERAL = 32768
_PROBLEM = re.compile(r"error|fail|cannot|can't|not found|no such|unable|denied|segfault|panic|oops|timed? ?out", re.I)
# Kernel timestamps, addresses and numbers differ between runs.
_VOLATILE = [(re.compile(r"^\[\s*\d+\.\d+\]\s*"), ""), (re.compile(r"\x1b\[[0-9;]*m"), ""),
             (re.compile(r"0x[0-9a-fA-F]+|\b[0-9a-f]{8,}\b"), "#"), (re.compile(r"\d+"), "#")]


def _clean(text, limit=160):
    return "".join(c if c.isprintable() else "?" for c in str(text))[:limit]


def _steady(text):
    """Text without the parts that differ between two runs of one config."""
    for pat, new in _VOLATILE:
        text = pat.sub(new, text)
    return _clean(text.strip())


def _lines(run, name):
    try:
        with open(os.path.join(run, name), errors="replace") as f:
            return f.read().splitlines()
    except OSError:
        return None


def _rows(run, name):
    lines = _lines(run, name)
    return None if lines is None else list(csv.DictReader(lines))


def _pid_free(path):
    return re.sub(r"^/proc/\d+(?=/|$)", "/proc/<pid>", path)


def _programs(run):
    lines = _lines(run, "health_procs.txt")
    return None if lines is None else {_clean(x) for x in lines if x.strip()}


def _binds(run):
    binds = _load_binds(run)
    if binds is None:
        return None
    return {"{proc} {proto}{v} {port}".format(
        proc=_clean(b["proc"]), proto=b["proto"], v="6" if b["ipvn"] == 6 else "",
        port="(any port)" if b["port"] >= EPHEMERAL or not b["port"] else b["port"]) for b in binds}


def _fatal(run):
    """Crash records of signals that ended a program, or None if not measured.

    A handled signal is not a crash. Older reports don't say; those count.
    """
    records = load_crash_records(run)
    return None if records is None else [
        r for r in records if isinstance(r, dict)
        and (not r.get("outcomes") or {"terminated", "unknown"} & set(r["outcomes"]))]


def _crashes(run):
    records = _fatal(run)
    return None if records is None else {
        _clean(f"{r.get('proc')} {r.get('signame') or r.get('signal')}") for r in records}


def _missing(run):
    data = _load_path_map(run, "pseudofiles_failures.yaml")
    return None if data is None else {_clean(_pid_free(p)) for p in data}


def _defaults(run):
    data = _load_path_map(run, "pseudofiles_defaults.yaml")
    if data is None:
        return None
    return {_clean(f"{p} {op}") for p, ops in data.items() if isinstance(ops, dict) for op in ops}


def _devices(run):
    data = _load_path_map(run, "devfs_failures.yaml")
    return None if data is None else {_clean(p) for p in data}


def _scripts(run):
    rows = _rows(run, "shell_cov.csv")
    return None if rows is None else {_clean(r["filename"]) for r in rows
                                      if r.get("filename") and not re.search(r"\d{3,}|^/proc/", r["filename"])}


def _modules(run):
    rows = _rows(run, "kmods.csv")
    return None if rows is None else {_clean(f"{r.get('path')} {r.get('action')}") for r in rows}


def _nvram(run):
    rows = _rows(run, "nvram.csv")
    return None if rows is None else {_clean(r["key"]) for r in rows if "miss" in (r.get("operation") or "")}


def _console(run):
    lines = _lines(run, "console.log")
    return None if lines is None else {
        _steady(x) for x in lines if _PROBLEM.search(x) and "Kernel command line" not in x}


def _end(run):
    s = _summary(run)
    out = {f"ended by {s['end_reason']}"} if s.get("end_reason") else set()
    if s.get("panic"):
        out.add("kernel panic")
    if s.get("init_exit"):
        out.add(f"init exited with {s['init_exit']}")
    return out


# kind -> reader. A reader returns a set, or None if the run didn't measure it.
KINDS = {"binds": _binds, "programs": _programs, "crashes": _crashes, "end": _end, "scripts": _scripts,
         "missing_files": _missing, "default_answers": _defaults, "device_failures": _devices,
         "modules": _modules, "nvram_missing": _nvram, "console_problems": _console}


def _measure(read, run):
    """``read(run)``, or None if the run's file is missing or damaged.

    A run that was killed can leave any of its files cut short.
    """
    try:
        return read(run)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, LookupError, TypeError, AttributeError, RecursionError, csv.Error, yaml.YAMLError) as e:
        logger.warning(f"{run}: {read.__name__.strip('_')} not readable: {type(e).__name__}: {e}")
        return None


def is_results_dir(path):
    """Whether ``path`` holds the output of a run, finished or not."""
    return any(os.path.isfile(os.path.join(path, f)) for f in ("summary.json", "core_config.yaml", "console.log"))


def _summary(run):
    with open(os.path.join(run, "summary.json")) as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("not a summary")
    return data


def _config(run):
    """The effective config as {dotted key: value}, or None."""
    with open(os.path.join(run, "core_config.yaml")) as f:
        data = yaml.safe_load(f)
    if not isinstance(data, dict):
        raise ValueError("not a config")
    flat = {}

    def walk(v, at):
        if isinstance(v, dict) and v:
            for k, x in v.items():
                walk(x, at + (str(k),))
        else:
            flat[".".join(at)] = v
    walk(data, ())
    return flat


def _config_changes(before, after):
    a, b = _measure(_config, before), _measure(_config, after)
    if a is None or b is None:
        return None
    # Leave out the project's name, the list of patch files (their content is
    # already merged in) and defaults the schema fills in next to a new key.
    return {k: {"before": _clean(a[k]) if k in a else None, "after": _clean(b[k]) if k in b else None}
            for k in sorted(a.keys() | b.keys())
            if k not in ("env.PROJ_NAME", "patches") and (a.get(k) or None) != (b.get(k) or None)}


def compare_runs(before, after):
    """What changed between the run(s) ``before`` and the run(s) ``after``.

    Each argument is a results folder or a list of folders with repeats of one
    config. Returns a JSON-ready dict:

    - ``verdict``: ``same``, ``changed``, ``unstable`` (differences, none of
      them in every repeat) or ``unmeasured`` (no kind could be compared);
    - ``gained``, ``lost``: ``{kind: [item, ...]}``, kinds as in :data:`KINDS`;
    - ``unstable``: ``{kind: [{item, before, after}]}`` with ``"1/3"`` counts;
    - ``not_measured``: kinds at least one run has no usable file for;
    - ``config``: ``{key: {before, after}}`` for the first run of each side;
    - ``notes``: reasons to trust the result less.
    """
    before, after = ([x] if isinstance(x, (str, os.PathLike)) else list(x) for x in (before, after))
    if not before or not after:
        raise ValueError("compare_runs needs at least one run on each side")
    for run in before + after:
        if not os.path.isdir(run):
            raise FileNotFoundError(f"no results folder at {run}")
    out = {"verdict": "same", "gained": {}, "lost": {}, "unstable": {}, "not_measured": [],
           "config": _config_changes(before[0], after[0]), "notes": []}
    for kind, read in KINDS.items():
        a, b = [_measure(read, r) for r in before], [_measure(read, r) for r in after]
        if None in a or None in b:
            out["not_measured"].append(kind)
            continue
        for item in sorted(set().union(*a, *b)):
            na, nb = sum(item in s for s in a), sum(item in s for s in b)
            if na == 0 and nb == len(b):
                out["gained"].setdefault(kind, []).append(item)
            elif nb == 0 and na == len(a):
                out["lost"].setdefault(kind, []).append(item)
            elif na != len(a) or nb != len(b):
                out["unstable"].setdefault(kind, []).append(
                    {"item": item, "before": f"{na}/{len(a)}", "after": f"{nb}/{len(b)}"})
    if out["gained"] or out["lost"]:
        out["verdict"] = "changed"
    elif out["unstable"]:
        out["verdict"] = "unstable"
    elif len(out["not_measured"]) == len(KINDS):
        out["verdict"] = "unmeasured"
    if min(len(before), len(after)) < 2:
        out["notes"].append("one run on a side: some differences may be chance, repeat both to tell")
    times = [[(_measure(_summary, r) or {}).get("wallclock_s") for r in side] for side in (before, after)]
    if all(isinstance(x, (int, float)) for t in times for x in t) and max(times[0] + times[1]) > 1.25 * min(times[0] + times[1]):
        out["notes"].append("run lengths differ by more than 25%: a longer run gets further")
    return out


def _find(run, name, text):
    """``file:line`` of the first line holding ``text``, or the file name."""
    for n, line in enumerate(_lines(run, name) or [], 1):
        if text in line:
            return f"{name}:{n}"
    return name


def _lead(rank, kind, what, evidence, hint=None):
    return rank, {"kind": kind, "what": _clean(what, 240), "evidence": evidence, "try": hint}


# One rule per file: a list of leads, or None if the run didn't measure it.
# Rank 0 comes first.

def _console_leads(run):
    panic, init_exit = scan_console(run)
    if panic is None:
        return None
    out = []
    if init_exit:
        out.append(_lead(0, "init_exit", f"init exited with {init_exit}, which stops the system",
                         [_find(run, "console.log", "Attempted to kill init")],
                         "another env.igloo_init, or fix what init needs"))
    if panic:
        out.append(_lead(0, "panic", "the kernel panicked", [_find(run, "console.log", "Kernel panic")]))
    return out


def _crash_leads(run):
    records = _fatal(run)
    if records is None:
        return None
    name = "pseudofiles_failures.yaml"
    wanted = {}     # program name -> missing paths it asked for
    for path, e in (_measure(lambda r: _load_path_map(r, name), run) or {}).items():
        for c in (e.get("callers") or []) if isinstance(e, dict) else []:
            wanted.setdefault(str(c).rsplit(":", 1)[0], []).append(str(path))
    out = []
    for r in records:
        proc = str(r.get("proc"))
        paths = wanted.get(proc, [])[:3]
        what = f"{proc} was hit by {r.get('signame') or 'signal %s' % r.get('signal')} {r.get('count', 1)} time(s)"
        if paths:
            what += "; a program of that name also looked for " + ", ".join(paths)
        out.append(_lead(1 if paths else 2, "crash", what,
                         [_find(run, "crashes.yaml", f"proc: {proc}")] + [_find(run, name, p) for p in paths],
                         "model the missing files" if paths else None))
    return out


def _made_up_leads(run):
    data = _default_answers(run)
    if data is None:
        return None
    out = []
    for d in data["top"]:
        if d["hits"] >= 30 and (d["per_s"] or 0) >= 0.5:
            cmd = f" {d['cmd']}" if d["cmd"] is not None else ""
            out.append(_lead(3, "made_up_answer", f"{d['path']} {d['op']}{cmd}: asked {d['hits']} times, {d['per_s']}/s, "
                             f"by {', '.join(map(str, d['callers'][:3]))}; Penguin made the answer up",
                             [_find(run, "pseudofiles_defaults.yaml", d["path"])], "fail it with EINVAL, then return 1"))
    return out


def _device_leads(run):
    data = _load_path_map(run, "devfs_failures.yaml")
    return None if data is None else [
        _lead(4, "device_not_created", f"{path}: {e.get('reason') if isinstance(e, dict) else e}",
              [_find(run, "devfs_failures.yaml", str(path))]) for path, e in data.items()]


def _service_leads(run):
    binds = _load_binds(run)
    if binds is None:
        return None
    return [] if binds else [_lead(5, "no_service", "nothing listened on the network", ["netbinds.csv"])]


def _nvram_leads(run):
    rows = _rows(run, "nvram.csv")
    if rows is None:
        return None
    misses = {}
    for r in rows:
        if "miss" in (r.get("operation") or ""):
            misses[r["key"]] = misses.get(r["key"], 0) + 1
    top = sorted(misses, key=misses.get, reverse=True)[:5]
    return [_lead(6, "nvram_missing", f"{len(misses)} NVRAM keys had no value, most asked: {', '.join(top)}",
                  [_find(run, "nvram.csv", top[0])], "set them under nvram:")] if misses else []


def _missing_leads(run):
    data = _load_path_map(run, "pseudofiles_failures.yaml")
    if data is None:
        return None
    out = []
    for path, e in data.items():
        impact = e["impact"]
        # A healthy system misses hundreds of /proc and /sys paths; devices are rarer.
        if path.startswith("/dev/") and (impact["distinct_callers"] >= 2 or impact["hits"] >= 10):
            out.append(_lead(7, "missing_device", f"{path}: {impact['hits']} tries by {impact['distinct_callers']} programs",
                             [_find(run, "pseudofiles_failures.yaml", path)],
                             "model it only if a program misbehaves without it"))
    return out


RULES = {"console.log": _console_leads, "crashes.yaml": _crash_leads, "pseudofiles_defaults.yaml": _made_up_leads,
         "devfs_failures.yaml": _device_leads, "netbinds.csv": _service_leads, "nvram.csv": _nvram_leads,
         "pseudofiles_failures.yaml": _missing_leads}


def next_steps(run, limit=8):
    """What most likely blocks the firmware in ``run``, best lead first.

    Returns ``[{kind, what, evidence, try}]``. ``evidence`` points into the
    results folder. ``try`` is a starting point, or None when the files don't
    say. It joins facts other plugins wrote and decides nothing itself.

    If files are missing or damaged, a last entry of kind ``not_measured``
    names them, on top of ``limit``: an empty list means every file was read
    and none holds a lead.
    """
    if not os.path.isdir(run):
        raise FileNotFoundError(f"no results folder at {run}")
    found = {name: _measure(rule, run) for name, rule in RULES.items()}
    # stable: files are already ranked inside
    steps = sorted((lead for leads in found.values() for lead in leads or []), key=lambda s: s[0])
    out = [s for _, s in steps[:limit]]
    unread = [name for name, leads in found.items() if leads is None]
    if unread:
        out.append(_lead(8, "not_measured", "missing or damaged, so problems there are not listed: " + ", ".join(unread),
                         [])[1])
    return out


def to_text(result, limit=12):
    """A short plain-text form of either result, for a terminal or an agent."""
    if isinstance(result, list):
        leads = [s for s in result if s["kind"] != "not_measured"]
        lines = [f"{i}. [{s['kind']}] {s['what']}\n   see {', '.join(s['evidence'])}" +
                 (f"\n   try: {s['try']}" if s["try"] else "") for i, s in enumerate(leads, 1)] or ["no leads found"]
        return "\n".join(lines + [s["what"] for s in result if s["kind"] == "not_measured"])
    lines = [f"verdict: {result['verdict']}"] + [f"note: {n}" for n in result["notes"]]

    def section(title, rows):
        if rows:
            lines.append(f"{title}:")
            lines.extend(f"  {r}" for r in rows[:limit])
            if len(rows) > limit:
                lines.append(f"  ... {len(rows) - limit} more")
    section("config", [f"{k}: {v['before']} -> {v['after']}" for k, v in (result["config"] or {}).items()])
    for word, sign in (("gained", "+"), ("lost", "-")):
        for kind, items in result[word].items():
            section(f"{word} {kind}", [f"{sign} {x}" for x in items])
    if result["unstable"]:
        lines.append("unstable (not in every repeat): " + ", ".join(f"{len(v)} {k}" for k, v in result["unstable"].items()))
    if result["not_measured"]:
        lines.append("not measured: " + ", ".join(result["not_measured"]))
    return "\n".join(lines)
