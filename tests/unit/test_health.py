"""In-place harness coverage for the Health analysis plugin
(pyplugins/analysis/health.py), driven host-side with no PANDA/guest.

Health tallies distinct binds/execs/device-opens seen during a run and writes
the counts (health_final.yaml) plus device/process lists on teardown.
"""
from pathlib import Path

from penguin import yaml
from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
HEALTH = REPO_ROOT / "pyplugins" / "analysis" / "health.py"


def _load_health(tmp_path):
    return load_pyplugin(str(HEALTH), outdir=tmp_path)


def test_health_counts_distinct_events(tmp_path):
    lp = _load_health(tmp_path)
    # Two distinct execs, one repeat (deduped), one bind, one /dev open.
    lp.dispatch("exec_event", {"procname": "/bin/sh", "argv": ["sh"]})
    lp.dispatch("exec_event", {"procname": "/bin/busybox", "argv": ["busybox"]})
    lp.dispatch("exec_event", {"procname": "/bin/sh", "argv": ["sh"]})  # repeat proc
    lp.dispatch("igloo_ipv4_bind", None, 80, True)
    lp.dispatch("igloo_open", None, "/dev/mtd0", 3)
    lp.finalize()

    counts = yaml.safe_load((tmp_path / "health_final.yaml").read_text())
    assert counts["nexecs"] == 2           # /bin/sh counted once
    assert counts["nexecs_args"] == 2      # two distinct argv combos
    assert counts["nbound_sockets"] == 1
    assert counts["nuniquedevs"] == 1


def test_health_writes_device_and_proc_lists(tmp_path):
    lp = _load_health(tmp_path)
    lp.dispatch("igloo_open", None, "/dev/mtd0", 3)
    lp.dispatch("igloo_open", None, "/etc/passwd", 4)   # non-/dev, ignored
    lp.dispatch("exec_event", {"procname": "/sbin/init", "argv": ["init"]})
    lp.finalize()

    devs = (tmp_path / "health_devices_accessed.txt").read_text().split()
    procs = (tmp_path / "health_procs.txt").read_text().split()
    assert devs == ["/dev/mtd0"]           # /etc/passwd not a device
    assert procs == ["/sbin/init"]


def test_health_counts_programs_that_started(tmp_path):
    """A shell's PATH search and a missing program are attempts, not programs."""
    lp = _load_health(tmp_path)

    def run(path, error=0):
        event = {"procname": path, "argv": [path.rsplit("/", 1)[-1], "-x"]}
        lp.dispatch("exec_event", event)
        if error:
            lp.dispatch("exec_failed", {**event, "retval": error})

    run("/sbin/ls", -2)
    run("/bin/ls")
    run("/usr/bin/gone", -2)
    run("/bin/late", -13)       # not executable yet
    run("/bin/late")
    run("/bin/ls", -12)         # started before, so it stays
    run("/bin/loop", -90)       # ELOOP on MIPS
    lp.finalize()

    counts = yaml.safe_load((tmp_path / "health_final.yaml").read_text())
    assert (counts["nexecs"], counts["nexecs_args"]) == (2, 2)
    assert (tmp_path / "health_procs.txt").read_text().split() == ["/bin/late", "/bin/ls"]
    assert (tmp_path / "health_procs_with_args.txt").read_text().splitlines() == ["/bin/late late -x", "/bin/ls ls -x"]
    assert (tmp_path / "health_procs_failed.txt").read_text().splitlines() == [
        "90 /bin/loop", "ENOENT /sbin/ls", "ENOENT /usr/bin/gone"]
