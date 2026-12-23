"""penguin.run_compare: what differs between runs, and the leads in one run."""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from click.testing import CliRunner

from penguin.__main__ import cli
from penguin.run_compare import RULES, compare_runs, next_steps, to_text

WRAPPER = Path(__file__).resolve().parents[2] / "penguin"

BINDS = "procname,ipvn,domain,guest_ip,guest_port,pid,time,state,closed_time\n"


def make_run(path, ports=(), programs=(), wallclock=60, **files):
    path.mkdir()
    (path / "netbinds.csv").write_text(BINDS + "".join(
        f"srv,4,tcp,0.0.0.0,{p},{100 + i},5.0,listening,\n" for i, p in enumerate(ports)))
    (path / "health_procs.txt").write_text("\n".join(programs) + "\n")
    (path / "summary.json").write_text(json.dumps({"wallclock_s": wallclock, "end_reason": "timeout"}))
    for name, text in files.items():
        (path / name.replace("__", ".")).write_text(text)
    return str(path)


def test_same_config_same_result(tmp_path):
    a = make_run(tmp_path / "a", [80, 40001], ["/bin/httpd"], console__log="[ 1.5] eth0: error 5 at 0xbeef\n")
    b = make_run(tmp_path / "b", [80, 51234], ["/bin/httpd"], console__log="[ 2.7] eth0: error 9 at 0xcafe\n")
    r = compare_runs(a, b)
    assert r["verdict"] == "same" and not r["gained"] and not r["lost"]


def test_gained_and_lost(tmp_path):
    a = make_run(tmp_path / "a", [23], ["/bin/sh", "/bin/old"], core_config__yaml="env: {a: '1'}\n")
    b = make_run(tmp_path / "b", [80], ["/bin/sh", "/bin/new"], core_config__yaml="env: {a: '2'}\n")
    r = compare_runs(a, b)
    assert r["verdict"] == "changed"
    assert r["gained"] == {"binds": ["srv tcp 80"], "programs": ["/bin/new"]}
    assert r["lost"] == {"binds": ["srv tcp 23"], "programs": ["/bin/old"]}
    assert r["config"] == {"env.a": {"before": "1", "after": "2"}}
    assert any("one run" in n for n in r["notes"])


def test_repeats_separate_chance_from_change(tmp_path):
    before = [make_run(tmp_path / f"b{i}", [], ["/x"] + ["/sometimes"] * (i == 0)) for i in range(3)]
    after = [make_run(tmp_path / f"a{i}", [80], ["/x"]) for i in range(2)]
    r = compare_runs(before, after)
    assert r["gained"] == {"binds": ["srv tcp 80"]} and not r["lost"]
    assert r["unstable"] == {"programs": [{"item": "/sometimes", "before": "1/3", "after": "0/2"}]}
    assert r["notes"] == []


def test_a_missing_file_is_not_nothing(tmp_path):
    a = make_run(tmp_path / "a", crashes__yaml="crashes: [{proc: x, signal: 11}]\n")
    b = make_run(tmp_path / "b")
    r = compare_runs(a, b)
    assert "crashes" in r["not_measured"] and "crashes" not in r["lost"]


def test_handled_signal_is_not_a_crash(tmp_path):
    a = make_run(tmp_path / "a", crashes__yaml="crashes: []\n")
    b = make_run(tmp_path / "b", crashes__yaml="""\
crashes:
- {proc: gc, signal: 11, outcomes: {handled: 4}}
- {proc: bad, signal: 11, outcomes: {terminated: 1}}
""")
    assert compare_runs(a, b)["gained"]["crashes"] == ["bad 11"]


def test_nothing_measured_and_bad_input(tmp_path):
    (tmp_path / "a").mkdir()
    a = str(tmp_path / "a")
    assert compare_runs(a, a)["verdict"] == "unmeasured"
    with pytest.raises(FileNotFoundError):
        compare_runs(a, str(tmp_path / "nope"))
    with pytest.raises(ValueError):
        compare_runs([], a)


def leads(run):
    return [s for s in next_steps(run) if s["kind"] != "not_measured"]


def test_next_steps_joins_crash_with_missing_file(tmp_path):
    run = make_run(
        tmp_path / "a",
        crashes__yaml="crashes:\n- proc: cfgd\n  signal: 11\n  signame: SIGSEGV\n  count: 3\n",
        pseudofiles_failures__yaml="/dev/chip:\n  impact: {hits: 3, distinct_callers: 1}\n  callers: ['cfgd:7']\n",
        pseudofiles_defaults__yaml="/dev/led:\n  read: {count: 400, first: 1.0, last: 41.0, provenance: default, callers: ['ledd:9']}\n",
        console__log="boot\nKernel panic - not syncing: Attempted to kill init! exitcode=0x00000100\n")
    steps = leads(run)
    assert [s["kind"] for s in steps] == ["init_exit", "crash", "made_up_answer", "no_service"]
    assert steps[0]["evidence"] == ["console.log:2"]
    assert steps[1]["evidence"][0] == "crashes.yaml:2"
    assert "SIGSEGV 3 time" in steps[1]["what"]
    assert "/dev/chip" in steps[1]["what"] and "pseudofiles_failures.yaml:1" in steps[1]["evidence"]
    assert to_text(steps).startswith("1. [init_exit]")


def healthy(path, **changed):
    files = {"console__log": "boot\n", "crashes__yaml": "crashes: []\n", "nvram__csv": "key,operation,value\n",
             "devfs_failures__yaml": "{}\n", "pseudofiles_defaults__yaml": "{}\n",
             "pseudofiles_failures__yaml":
             "/proc/device-tree/x: {impact: {hits: 600, distinct_callers: 9}, callers: ['sh:1']}\n"}
    return make_run(path, [80], **{**files, **changed})


def test_a_healthy_run_has_no_leads(tmp_path):
    run = healthy(tmp_path / "a")
    assert next_steps(run) == []
    assert to_text(next_steps(run)) == "no leads found"


def test_an_empty_folder_is_not_a_healthy_run(tmp_path):
    (tmp_path / "a").mkdir()
    (step,) = next_steps(str(tmp_path / "a"))
    assert step["kind"] == "not_measured" and all(name in step["what"] for name in RULES)
    with pytest.raises(FileNotFoundError):
        next_steps(str(tmp_path / "nope"))


@pytest.mark.parametrize("damage", [b"", b"- 1\n- [2\n", b"{a: {b: 1}}\n", b"/dev/x: 5\n", b"[1, 2]\n",
                                    b"\xff\xfe\x00\x01", b"x: 2024-99-99\n", b"crashes: [5, {outcomes: 3}]\n"])
@pytest.mark.parametrize("name", [n for n in RULES if n != "console.log"] + ["summary.json", "core_config.yaml"])
def test_a_damaged_file_costs_only_its_own_facts(tmp_path, name, damage):
    a = healthy(tmp_path / "a")
    b = healthy(tmp_path / "b", console__log="Kernel panic - not syncing: Attempted to kill init! exitcode=0x0100\n")
    (Path(b) / name).write_bytes(damage)
    assert next_steps(b)[0]["kind"] == "init_exit"
    result = compare_runs(a, b)
    assert result["gained"]["console_problems"]
    json.dumps([result, next_steps(b)])


def test_a_truncated_report_is_named(tmp_path):
    run = healthy(tmp_path / "a", crashes__yaml="", pseudofiles_failures__yaml="/dev/a: {impact: {hi")
    (step,) = next_steps(run)
    assert step["kind"] == "not_measured"
    assert "crashes.yaml" in step["what"] and "pseudofiles_failures.yaml" in step["what"]
    assert to_text([step]).startswith("no leads found\nmissing or damaged")


def test_leads_are_limited_but_the_gaps_still_shown(tmp_path):
    failures = "".join(f"/dev/d{i}: {{reason: no}}\n" for i in range(9))
    steps = next_steps(healthy(tmp_path / "a", crashes__yaml="", devfs_failures__yaml=failures), limit=3)
    assert [s["kind"] for s in steps] == ["device_not_created"] * 3 + ["not_measured"]


def penguin(*args):
    return CliRunner().invoke(cli, args)


def test_compare_command(tmp_path):
    runs = [healthy(tmp_path / str(i)) for i in range(3)] + [make_run(tmp_path / "3", [])]
    out = penguin("compare", runs[0], runs[3], "-b", runs[1], "--before", runs[2], "--json")
    assert out.exit_code == 0 and json.loads(out.output)["lost"]["binds"] == ["srv tcp 80"]
    out = penguin("compare", runs[0], runs[3])
    assert out.exit_code == 0 and "  - srv tcp 80" in out.output


def test_triage_command(tmp_path):
    run = healthy(tmp_path / "a", console__log="Kernel panic - not syncing: Attempted to kill init! exitcode=0x0\n")
    out = penguin("triage", run, "--json")
    assert out.exit_code == 0 and json.loads(out.output)[0]["kind"] == "init_exit"
    assert "1. [init_exit]" in penguin("triage", run).output


def test_commands_refuse_a_wrong_folder(tmp_path):
    run = healthy(tmp_path / "a")
    out = penguin("compare", run, str(tmp_path / "gone"))
    assert out.exit_code == 1 and f"no results folder at {tmp_path / 'gone'}" in out.output
    (tmp_path / "proj" / "results").mkdir(parents=True)
    out = penguin("triage", str(tmp_path / "proj"))
    assert out.exit_code == 1 and "results/latest" in out.output


@pytest.mark.skipif(not shutil.which("bash") or not WRAPPER.is_file(), reason="needs bash and the penguin wrapper")
def test_wrapper_keeps_same_named_folders_apart(tmp_path):
    # Folders are mounted at /host_<parent's name>: "results" for every project.
    for d in ("one/results/0", "one/results/1", "two/results/0", "cwd"):
        (tmp_path / d).mkdir(parents=True)
    engine = tmp_path / "engine"
    log = tmp_path / "log"
    engine.write_text(f'#!/bin/sh\n[ "$1" = run ] && for a; do echo "$a" >> "{log}"; done\nexit 0\n')
    engine.chmod(0o755)
    subprocess.run(["bash", str(WRAPPER), "--image", "fake:img", "compare", "../one/results/0",
                    str(tmp_path / "two/results/0"), "--before", "../one/results/1"],
                   cwd=tmp_path / "cwd", env=dict(os.environ, PENGUIN_CONTAINER_ENGINE=str(engine)),
                   stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=True)
    args = log.read_text().splitlines()
    mounts = [a.rsplit(":", 1) for a in args if re.fullmatch(r"/.*:/host_\w+", a)]
    where = {guest: host for host, guest in mounts}
    assert len(where) == len(mounts)    # the engine refuses the same mount point twice
    one, two, again = args[args.index("compare") + 1:][:2] + args[-1:]
    assert [where[os.path.dirname(p)] for p in (one, two, again)] == [
        str(tmp_path / d / "results") for d in ("one", "two", "one")]


def test_guest_text_is_made_printable(tmp_path):
    a, b = make_run(tmp_path / "a"), make_run(tmp_path / "b", programs=["/bin/\x1b[2Jx" + "y" * 500])
    (item,) = compare_runs(a, b)["gained"]["programs"]
    assert item.isprintable() and len(item) <= 160
