"""In-place harness coverage for the DB logger plugin
(pyplugins/loggers/db.py), driven host-side with no PANDA/guest.

The DB plugin is pure host infrastructure: it buffers events and flushes them
to a SQLite file via SQLAlchemy on a background thread. We load it through the
harness, add real event rows, and let ``finalize()`` (uninit) flush + join the
worker, then read the resulting ``plugins.db`` back with SQLAlchemy and assert
the rows survived the polymorphic split-insert path.
"""
import logging
import sqlite3
import sys
import time
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.event import listen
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


def _tables(tmp_path):
    from sqlalchemy import inspect
    return set(inspect(create_engine(f"sqlite:///{tmp_path / 'plugins.db'}")).get_table_names())


def test_db_creates_on_demand_tables_only_with_a_row(tmp_path):
    """An opt-in feature's table (LogDrop) is not in every plugins.db."""
    from pengutils.events import LogDrop
    lp = load_pyplugin(str(DB), outdir=tmp_path)
    lp.plugin.add_event(Read, {"procname": "p", "fd": 1, "fname": "/x", "buffer": None})
    assert lp.plugin.query(LogDrop) == []
    lp.plugin.flush()
    assert "read" in _tables(tmp_path) and "log_drop" not in _tables(tmp_path)
    lp.plugin.add_event(LogDrop, {"procname": "[log ring]", "source": "log_ring", "cpu": -1,
                                  "count": 2, "reason": "unclaimed"})
    lp.finalize()
    assert "log_drop" in _tables(tmp_path)
    (row,) = _read_back(tmp_path).query(LogDrop).all()
    assert (row.count, row.reason) == (2, "unclaimed")


# --- writes that fail ---------------------------------------------------------


def _read(fd, **kw):
    return {"procname": "p", "fd": fd, "fname": "/f", "buffer": b"", **kw}


def _fds(tmp_path):
    return [r.fd for r in _read_back(tmp_path).query(Read).order_by(Read.id)]


@pytest.fixture
def db(tmp_path, monkeypatch):
    """The plugin's module and a loaded plugin with messages in ``.messages``;
    a locked database is noticed after 0.1 s instead of 5."""
    lp = load_pyplugin(str(DB), outdir=tmp_path)
    module = sys.modules.get(type(lp.plugin).__module__)
    values = vars(module) if module else type(lp.plugin).uninit.__globals__
    monkeypatch.setitem(values, "RETRY_INTERVAL", 0.05)
    monkeypatch.setitem(values, "FINAL_RETRY_TIME", 0.5)
    lp.plugin.engine = create_engine(f"sqlite:///{tmp_path / 'plugins.db'}",
                                     connect_args={"check_same_thread": False, "timeout": 0.1})
    lp.messages = []
    handler = logging.Handler()
    handler.emit = lambda record: lp.messages.append((record.levelname, record.getMessage()))
    lp.plugin.logger.addHandler(handler)
    yield lp
    lp.plugin.logger.removeHandler(handler)


@pytest.fixture
def lock(tmp_path):
    """Another program that keeps the database locked."""
    conn = sqlite3.connect(tmp_path / "plugins.db", check_same_thread=False)
    yield lambda: conn.execute("BEGIN EXCLUSIVE"), conn.rollback
    conn.close()


def test_db_keeps_events_while_the_database_is_locked(db, lock, tmp_path):
    take, release = lock
    db.plugin.add_event(Read, _read(1))
    db.plugin.flush()
    take()
    db.plugin.add_event(Read, _read(2))
    db.plugin.flush()  # returns, and keeps the event
    db.plugin.add_event(Read, _read(3))
    db.plugin.flush_event.set()  # the worker survives it as well
    time.sleep(0.5)
    assert db.plugin._worker.is_alive()
    release()
    db.plugin.add_event(Read, _read(4))
    db.finalize()
    assert _fds(tmp_path) == [1, 2, 3, 4]
    warnings = [m for level, m in db.messages if level == "WARNING"]
    assert len(warnings) == 1 and "database is locked" in warnings[0]
    assert not [m for level, m in db.messages if level == "ERROR"]


def test_db_keeps_events_while_the_disk_is_full(db, tmp_path):
    """SQLite's limit on the size of the file gives the error of a full disk."""
    limit = [12]
    listen(db.plugin.engine, "connect", lambda conn, _: conn.execute(f"PRAGMA max_page_count = {limit[0]}"))
    for fd in range(400):
        db.plugin.add_event(Read, _read(fd, buffer=b"x" * 200))
        if fd % 50 == 49:
            db.plugin.flush()
    assert 0 < len(_fds(tmp_path)) < 400
    assert (tmp_path / "plugins.db").stat().st_size <= 12 * 4096
    limit[0] = 2 ** 30  # there is space again
    db.plugin.engine.dispose()
    db.finalize()
    assert _fds(tmp_path) == list(range(400))
    warnings = [m for level, m in db.messages if level == "WARNING"]
    assert len(warnings) == 1 and "database or disk is full" in warnings[0]


def test_db_guest_still_running_at_the_end(db, tmp_path):
    """Events that arrive after the last write are not reported as failed ones."""
    flush = db.plugin._swap_and_flush

    def flush_then_one_more():
        done = flush()
        db.plugin.add_event(Read, _read(2))
        return done
    db.plugin.add_event(Read, _read(1))
    db.plugin._swap_and_flush = flush_then_one_more
    db.finalize()
    assert not [m for level, m in db.messages if level == "ERROR"]
    assert _fds(tmp_path)[0] == 1


def test_db_reports_events_it_could_not_write(db, lock):
    take, _ = lock
    db.plugin.flush()
    take()
    db.plugin.add_event(Read, _read(1))
    db.plugin.add_event(Read, _read(2))
    db.finalize()
    errors = [m for level, m in db.messages if level == "ERROR"]
    assert len(errors) == 1 and errors[0].startswith("2 events could not be written")


@pytest.mark.parametrize("bad", [
    {"fname": ["not", "a", "string"]},
    {"proc_id": -2**70},
    {"fname": "\ud800"},
])
def test_db_drops_only_rows_it_cannot_store(db, tmp_path, bad):
    for fd in range(1, 21):
        db.plugin.add_event(Read, _read(fd, **(bad if fd in (1, 7, 20) else {})))
    db.plugin.add_event(Exec, {"calltree": "", "argc": "0", "argv": "x", "envp": "",
                               "euid": 0, "egid": 0})
    db.plugin.flush()
    db.plugin.add_event(Read, _read(21, **bad))
    db.plugin.add_event(Read, _read(22))
    db.finalize()
    good = [fd for fd in range(1, 23) if fd not in (1, 7, 20, 21)]
    assert _fds(tmp_path) == good
    session = _read_back(tmp_path)
    assert session.query(Exec).one().argv == "x"
    # No half-written event is left in the parent table.
    assert session.query(Event).count() == len(good) + 1
    assert db.plugin.dropped_rows == 4
    errors = [m for level, m in db.messages if level == "ERROR"]
    assert len(errors) == 2, errors
    assert errors[0].startswith("Dropped 3 Read row(s)")
    assert errors[1].startswith("4 row(s) could not be stored")


def test_db_other_tables_survive_one_from_an_older_version(db, tmp_path):
    """plugins.db with a read table that lacks a column: only those rows are lost."""
    conn = sqlite3.connect(tmp_path / "plugins.db")
    conn.execute("CREATE TABLE read (id INTEGER PRIMARY KEY)")
    conn.close()
    db.plugin.add_event(Read, _read(1))
    db.plugin.add_event(Exec, {"calltree": "", "argc": "0", "argv": "x", "envp": "",
                               "euid": 0, "egid": 0})
    db.finalize()
    assert _read_back(tmp_path).query(Exec).one().argv == "x"
    assert db.plugin.dropped_rows == 1


def test_db_uninit_does_not_wait_for_a_dead_worker(tmp_path, monkeypatch):
    lp = load_pyplugin(str(DB), outdir=tmp_path)
    lp.plugin.stop_event.set()
    lp.plugin.flush_event.set()
    lp.plugin._worker.join(5)
    lp.plugin.finished_worker.clear()  # as if it had died
    lp.plugin.add_event(Read, _read(1))
    start = time.monotonic()
    lp.finalize()
    assert time.monotonic() - start < 5
    assert _fds(tmp_path) == [1]
