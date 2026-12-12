"""In-place harness coverage for the DB logger plugin
(pyplugins/loggers/db.py), driven host-side with no PANDA/guest.

The DB plugin is pure host infrastructure: it buffers events and flushes them
to a SQLite file via SQLAlchemy on a background thread. We load it through the
harness, add real event rows, and let ``finalize()`` (uninit) flush + join the
worker, then read the resulting ``plugins.db`` back with SQLAlchemy and assert
the rows survived the polymorphic split-insert path.
"""
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from pengutils.events import Base, Event, Exec, Read
from penguin.testing import load_pyplugin

REPO_ROOT = Path(__file__).resolve().parents[2]
DB = REPO_ROOT / "pyplugins" / "loggers" / "db.py"


def _read_back(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'plugins.db'}")
    Base.metadata.create_all(engine)  # no-op: plugin already created it
    return Session(engine)


def test_db_flushes_events_on_uninit(tmp_path):
    lp = load_pyplugin(str(DB), outdir=tmp_path)
    lp.plugin.add_event(Exec, {"calltree": "", "argc": "1", "argv": "/bin/sh",
                               "envp": "", "euid": 0, "egid": 0, "procname": "sh"})
    lp.plugin.add_event(Read, {"procname": "sh", "fd": 3, "fname": "/f",
                               "buffer": b"hi"})
    lp.finalize()  # uninit(): flush + join the worker + dispose

    sess = _read_back(tmp_path)
    events = sess.query(Event).order_by(Event.id).all()
    assert [type(e) for e in events] == [Exec, Read]
    assert events[0].argv == "/bin/sh" and events[0].procname == "sh"
    assert events[1].fname == "/f" and events[1].buffer == b"hi"


def test_db_sanitizes_unsigned_addresses(tmp_path):
    """Addresses > INT64_MAX are wrapped to signed so SQLite can store them."""
    lp = load_pyplugin(str(DB), outdir=tmp_path)
    lp.plugin.add_event(Read, {"procname": "p", "fd": 0xFFFFFFFFFFFFFFFF,
                               "fname": "/x", "buffer": None})
    lp.finalize()

    sess = _read_back(tmp_path)
    row = sess.query(Read).one()
    assert row.fd == -1  # 0xFFFF... & MASK64 - 2**64


def test_db_defaults_proc_id_when_missing(tmp_path):
    lp = load_pyplugin(str(DB), outdir=tmp_path)
    lp.plugin.add_event(Exec, {"calltree": "", "argc": "0", "argv": "",
                               "envp": "", "euid": 0, "egid": 0})
    lp.finalize()

    sess = _read_back(tmp_path)
    assert sess.query(Event).one().proc_id == 0


def test_db_flush_then_query_is_visible(tmp_path):
    """flush() drains buffered events synchronously so query() can read them
    back mid-run -- the path the processes plugin uses at teardown."""
    from pengutils.events import ProcStart, ProcExit
    lp = load_pyplugin(str(DB), outdir=tmp_path)

    lp.plugin.add_event(ProcStart, {"procname": "httpd", "proc_id": 400,
                                    "pid": 400, "ppid": 1, "create_time": 200,
                                    "comm": "httpd", "uid": 0, "gid": 0,
                                    "euid": 0, "egid": 0})
    lp.plugin.add_event(ProcExit, {"procname": "", "proc_id": 400, "pid": 400,
                                   "create_time": 200, "code": 0,
                                   "reason": "exit_group"})

    lp.plugin.flush()  # synchronous drain
    starts = lp.plugin.query(ProcStart)
    exits = lp.plugin.query(ProcExit)
    assert [s.pid for s in starts] == [400]
    assert starts[0].ppid == 1 and starts[0].comm == "httpd"
    assert [(e.pid, e.code, e.reason) for e in exits] == [(400, 0, "exit_group")]
    lp.finalize()


def test_db_query_empty_table_returns_list(tmp_path):
    """query() of a table that never received a row yields [] (schema is
    ensured), not an error."""
    from pengutils.events import ProcExit
    lp = load_pyplugin(str(DB), outdir=tmp_path)
    assert lp.plugin.query(ProcExit) == []
    lp.finalize()


def _dump(path):
    import sqlite3
    con = sqlite3.connect(path)
    out = {}
    for (name,) in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"):
        out[name] = list(con.execute(f'SELECT * FROM "{name}" ORDER BY id'))
    return out


def test_db_raw_flush_writes_the_same_rows(tmp_path):
    """raw_flush (sqlite3 executemany on tuples) leaves exactly the tables
    and values the SQLAlchemy path does, wrapped addresses included."""
    from pengutils.events import Syscall, Write
    dumps = []
    for raw in (False, True):
        out = tmp_path / str(raw)
        out.mkdir()
        lp = load_pyplugin(str(DB), outdir=out, args={"raw_flush": raw})
        for i in range(300):
            row = {"name": "sys_read", "procname": "p\xe9\x01" if i % 3 else "[none]",
                   "retno": [-2, 0, 5, 2**63 + 5][i % 4], "retno_repr": "r",
                   "proc_id": i % 2}
            for j in range(6):
                row[f"arg{j}"] = [0, 3, 0xFFFFFFFFFFFFFF9C, 2**64 - 1][(i + j) % 4]
                row[f"arg{j}_repr"] = f"a{j}=\x00\xff"
            lp.plugin.add_event(Syscall, row)
            if i == 150:
                lp.plugin.flush()
        lp.plugin.add_event(Write, {"procname": "w", "fd": 1, "fname": "/x", "buffer": b"ab"})
        lp.plugin.add_event(Exec, {"calltree": "", "argc": "1", "argv": "/bin/sh",
                                   "envp": "", "euid": 0, "egid": 0, "procname": "sh"})
        lp.finalize()
        dumps.append(_dump(out / "plugins.db"))
    assert dumps[0] == dumps[1]
    assert len(dumps[0]["syscall"]) == 300 and len(dumps[0]["event"]) == 302


def test_db_add_event_row_matches_add_event(tmp_path):
    """add_event_row() (raw_flush only) stores what add_event() of the same
    row does."""
    from pengutils.events import Syscall
    dumps = []
    for use_tuple in (False, True):
        out = tmp_path / str(use_tuple)
        out.mkdir()
        lp = load_pyplugin(str(DB), outdir=out, args={"raw_flush": True})
        cols = lp.plugin.row_columns(Syscall)
        for i in range(50):
            row = {"name": "sys_close", "retno": -9, "retno_repr": "EBADF(Bad file number)"}
            for j in range(6):
                row[f"arg{j}"] = 2**64 - 1 - j if j == i % 6 else j
                row[f"arg{j}_repr"] = f"fd=0x{j:x}([???])"
            if use_tuple:
                lp.plugin.add_event_row(Syscall, "p", 0, tuple(row[c] for c in cols))
            else:
                lp.plugin.add_event(Syscall, dict(row, procname="p"))
        lp.finalize()
        dumps.append(_dump(out / "plugins.db"))
    assert dumps[0] == dumps[1]
    assert load_pyplugin(str(DB), outdir=tmp_path).plugin.row_columns(Syscall) is None
