"""Host-side tests for the summary.json aggregator (penguin.run_summary).

run_summary is not a pyplugin — it's the post-run host aggregator the CLI
invokes after scoring — so it is exercised in two layers:

- **Producer contract, via the harness**: the real ``analysis/netbinds.py``
  pyplugin is loaded with ``penguin.testing.load_pyplugin``, driven with bind
  events, and finalized; ``write_run_summary`` then aggregates the directory
  the plugin actually wrote. No hand-rolled ``netbinds.csv`` fixture — if the
  plugin's CSV shape drifts, this test fails.
- **Format compatibility + optional artifacts, via fixtures**: the artifact
  shapes main produces (draft 01 ``crashes.yaml``, draft 03 ranked
  ``pseudofiles_failures.yaml``), the shapes it doesn't yet (draft 05
  lifecycle columns, draft 06 ``waitgraph.yaml``), and the absent-producer
  null semantics.
"""
import json
from pathlib import Path

import pytest

from penguin import run_summary
from penguin.run_summary import (
    MAX_SUGGESTIONS,
    SUMMARY_SCHEMA_VERSION,
    build_run_summary,
    write_run_summary,
)
from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
NETBINDS = REPO_ROOT / "pyplugins" / "analysis" / "netbinds.py"

SCORES = {
    "execs": 427,
    "bound_sockets": 5,
    "devices_accessed": 199,
    "processes_run": 12,
    "modules_loaded": 3,
    "blocks_covered": 1000,
    "script_lines_covered": 50,
    "nopanic": 1,
    "blocked_signals": 0,
    "crashes": 0,
}

# Pre-pid netbinds.csv shape (no pid/state/closed_time columns).
NETBINDS_CSV = """\
procname,ipvn,domain,guest_ip,guest_port,time
docker,6,tcp,[::1],0,113.273
portmap,4,udp,0.0.0.0,111,114.317
httpd,4,tcp,0.0.0.0,80,120.5
"""

# Lifecycle netbinds.csv shape (draft 05): state pending|listening|transient|closed.
NETBINDS_LIFECYCLE_CSV = """\
procname,ipvn,domain,guest_ip,guest_port,pid,time,state,closed_time
httpd,4,tcp,0.0.0.0,80,412,120.5,listening,
dnsmasq,4,udp,0.0.0.0,53,300,90.1,closed,400.2
flappy,4,tcp,0.0.0.0,8080,500,95.0,transient,96.0
young,4,tcp,0.0.0.0,9090,501,119.9,pending,
"""

# Pre-ranking flat shape: path -> event -> {count}.
PSEUDOFILES_FAILURES_YAML = """\
/dev/gpio:
  open:
    count: 12
/proc/simple_config/lan_ip:
  open:
    count: 3
"""

# Ranked shape (draft 03): header comment block + path -> {impact, callers,
# events, suggest}. The top level is still path-keyed.
PSEUDOFILES_FAILURES_RANKED_YAML = """\
# Guest accesses to unmodeled /dev, /proc, and /sys paths, ranked by impact
# (crashing_callers >> distinct_callers > hits).
/dev/watchdog:
  impact: {hits: 243, distinct_callers: 2, crashing_callers: 0}
  callers: [init:1, watchdogd:412]
  events:
    ioctl:
      2147768064: {count: 240}
    open: {count: 3}
  suggest:
    read: {model: zero}
    ioctl: {'*': {model: return_const, val: 0}}
/proc/simple_config/lan_ip:
  impact: {hits: 3, distinct_callers: 1, crashing_callers: 0}
  callers: [httpd:300]
  events:
    open: {count: 3}
  suggest:
    read: {model: zero}
"""

# Shape written by analysis/crashes.py (pc is a hex string).
CRASHES_YAML = """\
crashes:
  - proc: httpd
    pid: 412
    signal: 11
    signame: SIGSEGV
    pc: '0x004013a8'
    time: 12.481
    count: 3
"""

WAITGRAPH_YAML = """\
trigger: timeout
wallclock_s: 120.0
threads:
  - tid: 412
    comm: httpd
    state: D
  - tid: 419
    comm: httpd
    state: S
"""


# --------------------------------------------------------------------------- #
# Producer contract: aggregate what the real netbinds plugin writes
# --------------------------------------------------------------------------- #
def test_summary_aggregates_real_netbinds_output(tmp_path):
    # Drive the real netbinds plugin host-side (see test_pyplugin_harness.py:
    # endianness="big" keeps the "port:pid" port value un-swapped).
    lp = load_pyplugin(
        str(NETBINDS), outdir=tmp_path,
        # announce_debounce_s=0: announce synchronously so the bind is recorded
        # (state listening) at dispatch time rather than held pending until a
        # timer/sweep -- otherwise finalize() with no elapsed time would leave
        # it pending and run_summary would (correctly) filter it as non-working.
        args={"shutdown_on_www": False, "announce_debounce_s": 0}, endianness="big",
    )
    lp.dispatch("igloo_ipv4_setup", None, "httpd", 0)     # sin_addr 0 -> 0.0.0.0
    lp.dispatch("igloo_ipv4_bind", None, "80:123", True)  # port:pid, TCP
    lp.dispatch("igloo_ipv4_setup", None, "dnsd", 0)
    lp.dispatch("igloo_ipv4_bind", None, "53:99", False)  # UDP
    lp.finalize()

    path = write_run_summary(str(tmp_path), SCORES, wallclock_s=41.2345)
    assert path == str(tmp_path / "summary.json")
    with open(path) as f:
        summary = json.load(f)

    assert summary["schema_version"] == SUMMARY_SCHEMA_VERSION
    assert summary["score"] == float(sum(SCORES.values()))
    assert summary["scores"] == SCORES

    # The binds come from the CSV the plugin actually wrote. It now emits the
    # draft-05 lifecycle columns: both binds were announced synchronously
    # (announce_debounce_s=0) and never released -> state listening, no close.
    for bind, expected in zip(summary["binds"], [
        {"proc": "httpd", "proto": "tcp", "ipvn": 4, "ip": "0.0.0.0", "port": 80,
         "pid": 123, "state": "listening", "closed_time": None},
        {"proc": "dnsd", "proto": "udp", "ipvn": 4, "ip": "0.0.0.0", "port": 53,
         "pid": 99, "state": "listening", "closed_time": None},
    ]):
        time = bind.pop("time")
        assert isinstance(time, float)
        assert bind == expected
    assert len(summary["binds"]) == 2

    # No crashes.yaml and no console.log in this dir: neither producer ran, so
    # both are null rather than a negative finding (schema 2).
    assert summary["crashes"] is None
    assert summary["unmodeled_pseudofiles"] is None
    assert summary["stalled_threads"] is None
    assert summary["panic"] is None
    assert summary["wallclock_s"] == 41.234
    assert summary["end_reason"] is None   # the caller did not say
    assert summary["suggest"] is None


def test_summary_records_how_the_run_ended(tmp_path):
    path = write_run_summary(str(tmp_path), SCORES, end_reason="sigterm")
    with open(path) as f:
        summary = json.load(f)
    assert SUMMARY_SCHEMA_VERSION == 4
    assert summary["end_reason"] == "sigterm"


# --------------------------------------------------------------------------- #
# netbinds.csv format compatibility
# --------------------------------------------------------------------------- #
def test_old_format_netbinds_all_rows_kept(tmp_path):
    # Pre-pid CSVs: no state column, all rows kept, no pid/lifecycle keys.
    (tmp_path / "netbinds.csv").write_text(NETBINDS_CSV)
    summary = build_run_summary(str(tmp_path), SCORES)
    assert summary["binds"] == [
        {"proc": "docker", "proto": "tcp", "ipvn": 6, "ip": "[::1]", "port": 0, "time": 113.273},
        {"proc": "portmap", "proto": "udp", "ipvn": 4, "ip": "0.0.0.0", "port": 111, "time": 114.317},
        {"proc": "httpd", "proto": "tcp", "ipvn": 4, "ip": "0.0.0.0", "port": 80, "time": 120.5},
    ]


def test_lifecycle_netbinds_filters_non_working(tmp_path):
    (tmp_path / "netbinds.csv").write_text(NETBINDS_LIFECYCLE_CSV)
    summary = build_run_summary(str(tmp_path), SCORES)

    # pending/transient must not read as working services (draft 05 contract).
    assert summary["binds"] == [
        {
            "proc": "httpd", "proto": "tcp", "ipvn": 4, "ip": "0.0.0.0",
            "port": 80, "pid": 412, "time": 120.5,
            "state": "listening", "closed_time": None,
        },
        {
            "proc": "dnsmasq", "proto": "udp", "ipvn": 4, "ip": "0.0.0.0",
            "port": 53, "pid": 300, "time": 90.1,
            "state": "closed", "closed_time": 400.2,
        },
    ]


def test_malformed_netbinds_row_skipped(tmp_path):
    (tmp_path / "netbinds.csv").write_text(
        "procname,ipvn,domain,guest_ip,guest_port,time\n"
        "httpd,4,tcp,0.0.0.0,80,120.5\n"
        "bad,notanint,tcp,0.0.0.0,x,y\n"
    )
    summary = build_run_summary(str(tmp_path), SCORES)
    assert len(summary["binds"]) == 1
    assert summary["binds"][0]["proc"] == "httpd"


# --------------------------------------------------------------------------- #
# Optional artifacts and null semantics
# --------------------------------------------------------------------------- #
def test_optional_artifacts_aggregated(tmp_path):
    (tmp_path / "pseudofiles_failures.yaml").write_text(PSEUDOFILES_FAILURES_YAML)
    (tmp_path / "crashes.yaml").write_text(CRASHES_YAML)
    (tmp_path / "waitgraph.yaml").write_text(WAITGRAPH_YAML)
    summary = build_run_summary(str(tmp_path), SCORES)

    assert summary["crashes"] == [
        {
            "proc": "httpd",
            "pid": 412,
            "signal": 11,
            "signame": "SIGSEGV",
            "pc": "0x004013a8",
            "time": 12.481,
            "count": 3,
        }
    ]
    assert summary["unmodeled_pseudofiles"] == 2
    assert summary["stalled_threads"] == 2


def test_missing_optional_artifacts(tmp_path):
    summary = build_run_summary(str(tmp_path), SCORES)

    assert summary["binds"] is None
    # Absent producer -> null, distinguishable from "ran and found nothing".
    assert summary["crashes"] is None
    assert summary["unmodeled_pseudofiles"] is None
    assert summary["stalled_threads"] is None
    assert summary["panic"] is None
    assert summary["wallclock_s"] is None


def test_default_answers_digest(tmp_path):
    assert build_run_summary(str(tmp_path), SCORES)["default_answers"] is None
    path = tmp_path / "pseudofiles_defaults.yaml"
    path.write_text("# header only\n{}\n")
    assert build_run_summary(str(tmp_path), SCORES)["default_answers"] == {
        "paths": 0, "hits": 0, "top": []}
    # Empty, then cut short: not YAML, or YAML with parts missing.
    for unusable in ("", "/dev/a: {read: {count", "/dev/a:", "/dev/a:\n  read:\n    count: 5\n"):
        path.write_text(unusable)
        assert build_run_summary(str(tmp_path), SCORES)["default_answers"] is None
    path.write_text(
        "/dev/a:\n"
        "  read: {provenance: default, count: 500, first: 10.0, last: 12.0, callers: ['x:1']}\n"
        "  ioctl:\n"
        "    22277: {provenance: expert, count: 1, first: 3.0, last: 3.0, callers: []}\n"
        "/dev/b:\n"
        "  poll: {provenance: implicit, count: 7, first: 1.0, last: 2.0, callers: []}\n")
    got = build_run_summary(str(tmp_path), SCORES)["default_answers"]
    assert (got["paths"], got["hits"]) == (2, 508)
    assert got["top"][0] == {"path": "/dev/a", "op": "read", "cmd": None,
                             "provenance": "default", "hits": 500, "per_s": 250.0,
                             "callers": ["x:1"]}
    assert [r["op"] for r in got["top"]] == ["read", "poll", "ioctl"]
    assert got["top"][2]["cmd"] == 22277 and got["top"][2]["per_s"] is None


def test_empty_pseudofiles_failures_is_zero(tmp_path):
    (tmp_path / "pseudofiles_failures.yaml").write_text("{}\n")
    summary = build_run_summary(str(tmp_path), SCORES)
    assert summary["unmodeled_pseudofiles"] == 0


def test_ranked_pseudofiles_failures_counts_paths(tmp_path):
    (tmp_path / "pseudofiles_failures.yaml").write_text(PSEUDOFILES_FAILURES_RANKED_YAML)
    summary = build_run_summary(str(tmp_path), SCORES)
    assert summary["unmodeled_pseudofiles"] == 2


def test_empty_crashes_report_is_empty_list_not_null(tmp_path):
    # The reporter ran and found nothing: [] -- distinguishable from absent.
    (tmp_path / "crashes.yaml").write_text("crashes: []\n")
    summary = build_run_summary(str(tmp_path), SCORES)
    assert summary["crashes"] == []


@pytest.mark.parametrize("text", [
    "{not valid: yaml: [",
    "crashes:\n- proc: httpd\n  signal: SIGSEGV\n  pc: [0x40",  # truncated mid-rewrite
    "",  # killed right after the rewrite truncated it
    "crashes:\n",
    "something: else\n",
], ids=["unparseable", "truncated", "empty", "null-list", "not-a-report"])
def test_unusable_crashes_report_is_null(tmp_path, text):
    # Review found these reported [] ("ran, found nothing"). The reporter
    # rewrites crashes.yaml at the end of the run, so a run killed then leaves
    # an empty or partial file: the result is unknown, not a negative one.
    (tmp_path / "crashes.yaml").write_text(text)
    summary = build_run_summary(str(tmp_path), SCORES)
    assert summary["crashes"] is None


def test_panic_derived_from_nopanic(tmp_path):
    # nopanic=0 can only come from a positive match, so it is trusted even
    # though this dir has no console.log to re-check.
    scores = dict(SCORES, nopanic=0)
    summary = build_run_summary(str(tmp_path), scores)
    assert summary["panic"] is True


def test_panic_false_only_when_console_was_read(tmp_path):
    (tmp_path / "console.log").write_text("Starting kernel ...\nno panic here\n")
    summary = build_run_summary(str(tmp_path), SCORES)
    assert summary["panic"] is False


def test_panic_null_when_no_console_log(tmp_path):
    # Nothing to read -> the check did not happen -> null, not False.
    summary = build_run_summary(str(tmp_path), SCORES)
    assert summary["panic"] is None


def test_panic_null_when_scored_without_console(tmp_path):
    # core.graphics: true. A stale console.log must not make this look like a
    # check that ran -- the caller says it did not.
    (tmp_path / "console.log").write_text("Kernel panic - not syncing: stale\n")
    summary = build_run_summary(str(tmp_path), SCORES, have_console=False)
    assert summary["panic"] is None


def test_panic_null_when_console_unreadable(tmp_path, monkeypatch):
    # Review found: an unreadable console.log that contains a panic gave
    # panic: false, as only the file's presence was checked. Both the scorer
    # and the summary must say the check did not happen.
    import builtins

    from penguin.manager import calculate_score

    console = tmp_path / "console.log"
    console.write_text("Kernel panic - not syncing: VFS\n")
    (tmp_path / ".ran").touch()
    real_open = builtins.open

    def unreadable(path, *a, **kw):
        if str(path) == str(console):
            raise PermissionError(13, "Permission denied", str(path))
        return real_open(path, *a, **kw)

    monkeypatch.setattr(builtins, "open", unreadable)
    scores = calculate_score(str(tmp_path), have_console=True)
    assert scores["nopanic"] == 1
    summary = build_run_summary(str(tmp_path), scores, have_console=True)
    assert summary["panic"] is None


@pytest.mark.parametrize("code", ["0x00000000", "0x0000000b"])
def test_init_exit_is_not_a_panic(tmp_path, code):
    # The kernel's "Attempted to kill init" panic means PID 1 exited: report
    # it as init_exit with its code, not as a kernel panic.
    (tmp_path / "console.log").write_text(
        f"Kernel panic - not syncing: Attempted to kill init! exitcode={code}\n"
        f"---[ end Kernel panic - not syncing: Attempted to kill init! exitcode={code}\n")
    summary = build_run_summary(str(tmp_path), dict(SCORES, nopanic=0), have_console=True)
    assert summary["panic"] is False
    assert summary["init_exit"] == code


def test_init_exit_and_real_panic_both_reported(tmp_path):
    (tmp_path / "console.log").write_text(
        "Unable to handle kernel NULL pointer dereference\n"
        "Kernel panic - not syncing: Fatal exception\n"
        "Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000009\n")
    summary = build_run_summary(str(tmp_path), dict(SCORES, nopanic=0), have_console=True)
    assert summary["panic"] is True
    assert summary["init_exit"] == "0x00000009"


def test_init_exit_false_when_console_read_and_null_when_not(tmp_path):
    summary = build_run_summary(str(tmp_path), SCORES)
    assert summary["init_exit"] is None
    (tmp_path / "console.log").write_text("Starting kernel ...\n")
    summary = build_run_summary(str(tmp_path), SCORES)
    assert summary["init_exit"] is False
    summary = build_run_summary(str(tmp_path), SCORES, have_console=False)
    assert summary["init_exit"] is None


# igloo_driver's ratelimited warnings for portal calls it dropped (no region
# page). Each carries the running total; the last ones may be suppressed.
CONSOLE_WITH_DROPS = """\
[    1.000000] igloo: loaded
[   12.345678] igloo: portal call proc_exit (0x133c) dropped: no region page (per-CPU slots in use, GFP_ATOMIC failed); 1 dropped so far
[   12.345700] igloo: portal call kprobe_enter (0x6903) dropped: no region page (per-CPU slots in use, GFP_ATOMIC failed); 2 dropped so far
[   13.000000] portal_warn: 40 callbacks suppressed
[   19.100000] igloo: portal call syscall_enter (0x1338) dropped: no region page (GFP_KERNEL failed); 57 dropped so far
"""


def test_portal_drops_from_console(tmp_path):
    (tmp_path / "console.log").write_text(CONSOLE_WITH_DROPS)
    summary = build_run_summary(str(tmp_path), SCORES)
    assert summary["portal_dropped"] == 57


def test_portal_drops_warning_names_each_call_once(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(run_summary.logger, "warning", lambda msg, *a: seen.append(msg))
    (tmp_path / "console.log").write_text(CONSOLE_WITH_DROPS + CONSOLE_WITH_DROPS)
    build_run_summary(str(tmp_path), SCORES)
    assert len(seen) == 1
    assert "at least 57 portal calls (proc_exit, kprobe_enter, syscall_enter)" in seen[0]


def test_portal_drops_zero_when_console_has_none(tmp_path):
    (tmp_path / "console.log").write_text("[    1.000000] igloo: loaded\n")
    summary = build_run_summary(str(tmp_path), SCORES)
    assert summary["portal_dropped"] == 0


def test_portal_drops_null_without_console(tmp_path):
    summary = build_run_summary(str(tmp_path), SCORES)
    assert summary["portal_dropped"] is None


def test_portal_drops_null_when_scored_without_console(tmp_path):
    (tmp_path / "console.log").write_text(CONSOLE_WITH_DROPS)
    summary = build_run_summary(str(tmp_path), SCORES, have_console=False)
    assert summary["portal_dropped"] is None


def test_devfs_failures_absent_empty_and_counted(tmp_path):
    # penguin#847/#931: /dev nodes that were not created are counted.
    assert build_run_summary(str(tmp_path), SCORES)["devfs_failures"] is None
    (tmp_path / "devfs_failures.yaml").write_text("{}\n")
    assert build_run_summary(str(tmp_path), SCORES)["devfs_failures"] == 0
    (tmp_path / "devfs_failures.yaml").write_text(
        "/dev/a/b:\n  reason: conflict\n/dev/c:\n  reason: refused\n")
    assert build_run_summary(str(tmp_path), SCORES)["devfs_failures"] == 2


def test_binds_empty_only_when_netbinds_ran(tmp_path):
    (tmp_path / "netbinds.csv").write_text(NETBINDS_CSV.splitlines()[0] + "\n")
    assert build_run_summary(str(tmp_path), SCORES)["binds"] == []


# A run killed while a plugin rewrote its file leaves it empty or cut short:
# that is "unknown", not "no failures".
@pytest.mark.parametrize("text", ["", "/dev/a: {impact: [", "- a list\n"],
                         ids=["empty", "truncated", "wrong-shape"])
@pytest.mark.parametrize("name, keys", [
    ("pseudofiles_failures.yaml", ["unmodeled_pseudofiles", "suggest"]),
    ("devfs_failures.yaml", ["devfs_failures"]),
])
def test_unusable_failure_files_are_unknown(tmp_path, name, keys, text):
    (tmp_path / name).write_text(text)
    summary = build_run_summary(str(tmp_path), SCORES)
    assert {k: summary[k] for k in keys} == {k: None for k in keys}


def test_suggest_copies_the_trackers_models(tmp_path):
    (tmp_path / "pseudofiles_failures.yaml").write_text(PSEUDOFILES_FAILURES_RANKED_YAML)
    suggest = build_run_summary(str(tmp_path), SCORES)["suggest"]
    assert len(suggest) == 2
    assert suggest[1] == {
        "path": "/proc/simple_config/lan_ip",
        "impact": {"hits": 3, "distinct_callers": 1, "crashing_callers": 0},
        "suggest": {"read": {"model": "zero"}},
    }


def test_suggest_from_the_real_tracker_is_ranked_and_capped(tmp_path, igloo_ko_isf):
    # Producer contract: the tracker ranks by impact, the summary keeps its
    # order, skips paths without a suggestion, and stops at MAX_SUGGESTIONS.
    tracker = REPO_ROOT / "pyplugins" / "hyperfile" / "pseudofile_tracker.py"
    p = load_pyplugin(str(tracker), outdir=tmp_path, real_isf=igloo_ko_isf).plugin
    p.centralized_log("/dev/served", "default_read", caller=("httpd", 1))
    for i in range(MAX_SUGGESTIONS + 3):
        for _ in range(i + 1):
            p.centralized_log(f"/proc/x{i}", "open", intents={"read"})
    p.dump_results()

    summary = build_run_summary(str(tmp_path), SCORES)
    assert summary["unmodeled_pseudofiles"] == MAX_SUGGESTIONS + 4
    top = MAX_SUGGESTIONS + 2
    assert [s["path"] for s in summary["suggest"]] == [
        f"/proc/x{i}" for i in range(top, top - MAX_SUGGESTIONS, -1)]
    json.dumps(summary)


def test_suggest_empty_when_the_tracker_found_nothing(tmp_path):
    (tmp_path / "pseudofiles_failures.yaml").write_text("# header\n{}\n")
    summary = build_run_summary(str(tmp_path), SCORES)
    assert summary["unmodeled_pseudofiles"] == 0
    assert summary["suggest"] == []


@pytest.mark.parametrize("core, panic", [
    ({"show_output": True}, True),     # prints the console and still logs it
    ({"show_output": False}, True),
    ({"graphics": True}, None),        # no serial console: nothing to read
])
def test_run_checks_for_a_panic_whenever_there_is_a_console_log(tmp_path, monkeypatch, core, panic):
    import penguin.__main__ as penguin_main

    config = {"core": {"kernel": "k", **core}, "env": {"igloo_init": "/init"}}
    monkeypatch.setattr(penguin_main, "_validate_project", lambda *a: config)

    class Runner:
        def run(self, *a, **kw):
            (tmp_path / ".ran").touch()
            (tmp_path / "console.log").write_text("Kernel panic - not syncing: VFS\n")
            return "guest_exit"

    monkeypatch.setattr(penguin_main, "PandaRunner", Runner)
    penguin_main.run_from_config("proj", "config.yaml", str(tmp_path), timeout=1)
    summary = json.loads((tmp_path / "summary.json").read_text())
    assert summary["panic"] is panic
    assert summary["scores"]["nopanic"] == (0 if panic else 1)
