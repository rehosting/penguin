"""In-place harness coverage for the ExecLog logger plugin
(pyplugins/loggers/exec_logger.py), driven host-side with no PANDA/guest.

ExecLog subscribes to exec_event and records each exec into the results DB. We
give it a fake DB double (plugins.DB) and assert the row it would persist.
"""
from pathlib import Path

from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
EXECLOG = REPO_ROOT / "pyplugins" / "loggers" / "exec_logger.py"


class _FakeDB:
    def __init__(self):
        self.events = []

    def add_event(self, cls, data):
        self.events.append((cls, data))


class _Proc:
    def __init__(self, pid, euid, egid):
        self.pid, self.euid, self.egid = pid, euid, egid


def test_exec_logger_records_exec_row(tmp_path):
    db = _FakeDB()
    lp = load_pyplugin(str(EXECLOG), outdir=tmp_path, doubles={"DB": db})

    lp.dispatch("exec_event", {"procname": "/bin/sh", "argv": ["/bin/sh", "-c", "x"],
                               "envp": {"A": "1"}, "proc": _Proc(42, 1000, 100),
                               "parent": _Proc(1, 0, 0)})

    assert len(db.events) == 1
    cls, data = db.events[0]
    assert cls.__name__ == "Exec"
    assert data["argc"] == "3"
    assert data["argv"] == "['/bin/sh', '-c', 'x']"
    assert data["procname"] == "/bin/sh" and data["proc_id"] == 42
    # The process's own ids, not its parent's
    assert data["euid"] == 1000 and data["egid"] == 100


def test_exec_logger_without_process_info(tmp_path):
    db = _FakeDB()
    lp = load_pyplugin(str(EXECLOG), outdir=tmp_path, doubles={"DB": db})
    lp.dispatch("exec_event", {"procname": None, "argv": ["id"], "envp": {}, "proc": None, "parent": None})
    _cls, data = db.events[0]
    assert data["procname"] == "[???]" and data["proc_id"] == 0
    assert data["euid"] == -1 and data["egid"] == -1
