"""Host-side smoke tests for the pengutils event ORM.

Pure library code — no guest, no emulator. Exercises the SQLAlchemy models
against an in-memory SQLite DB and the ``__str__`` renderers.
"""
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from pengutils.events import Base, Event, Read, Write, Syscall, Exec


def _session():
    engine = create_engine("sqlite://")  # in-memory
    Base.metadata.create_all(engine)
    return Session(engine)


def test_polymorphic_roundtrip():
    """Inserted subclasses come back as their concrete types via the base query."""
    sess = _session()
    sess.add_all([
        Read(procname="p", proc_id=1, fd=3, fname="/f", buffer=b"hi"),
        Write(procname="p", proc_id=1, fd=4, fname="/g", buffer=b"bye"),
        Syscall(procname="p", proc_id=1, name="open", retno=0),
        Exec(procname="p", proc_id=1, calltree="", argc="1",
             argv="/bin/sh", envp="", euid=0, egid=0),
    ])
    sess.commit()

    events = sess.query(Event).order_by(Event.id).all()
    assert [type(e) for e in events] == [Read, Write, Syscall, Exec]
    assert [e.type for e in events] == ["read", "write", "syscall", "exec"]
    # Subclass-specific columns survive the round-trip.
    assert events[0].fname == "/f" and events[0].buffer == b"hi"
    assert events[1].fd == 4


def test_query_by_subclass_and_filter():
    sess = _session()
    sess.add_all([
        Read(procname="a", proc_id=1, fd=3, fname="/x", buffer=None),
        Read(procname="b", proc_id=2, fd=3, fname="/y", buffer=None),
    ])
    sess.commit()
    only_a = sess.query(Read).filter(Read.procname == "a").all()
    assert len(only_a) == 1 and only_a[0].fname == "/x"


def test_read_write_str():
    assert str(Read(fd=3, fname="/f", buffer=None)) == 'read(3, /f, "")'
    assert str(Write(fd=4, fname="/g", buffer=None)) == 'write(4, /g, "")'


def test_syscall_str_formats_hex_args_and_return():
    sc = Syscall(
        name="open", retno=0, retno_repr="OK",
        arg0=0x10, arg0_repr="path", arg1=0x1, arg1_repr="flags",
    )
    # Only set args render; ints are shown in hex, with their repr label.
    assert str(sc) == "open(path(0x10), flags(0x1)) = 0(OK)"


def test_syscall_identity_columns_roundtrip():
    from sqlalchemy.orm import undefer, undefer_group
    sess = _session()
    sess.add(Syscall(procname="/bin/sh", proc_id=40, name="sys_read", retno=0,
                     tid=41, time_ns=123456789, seq=2**40, comm="sh"))
    sess.commit()
    sc = sess.query(Syscall).options(undefer_group("ident"), undefer(Syscall.seq)).one()
    assert (sc.proc_id, sc.tid, sc.time_ns, sc.seq, sc.comm) == (40, 41, 123456789, 2**40, "sh")


def test_syscall_query_works_on_a_db_without_identity_columns(tmp_path):
    """tid, time_ns, seq and comm are deferred, so a plugins.db written before
    they existed still reads (their values just load as None when asked)."""
    import sqlite3
    db = tmp_path / "old.db"
    engine = create_engine(f"sqlite:///{db}")
    Base.metadata.create_all(engine)
    with sqlite3.connect(db) as c:
        for col in ("tid", "time_ns", "seq", "comm"):
            c.execute(f"ALTER TABLE syscall DROP COLUMN {col}")
        c.execute("INSERT INTO event (id, type, procname, proc_id) VALUES (1, 'syscall', 'p', 0)")
        c.execute("INSERT INTO syscall (id, name, retno) VALUES (1, 'sys_read', 3)")
    with Session(create_engine(f"sqlite:///{db}")) as sess:
        (sc,) = sess.query(Syscall).filter(Syscall.retno >= 0).all()
        assert (sc.name, sc.retno, sc.procname) == ("sys_read", 3, "p")
        assert [type(e) for e in sess.query(Event).all()] == [Syscall]


def test_syscall_timestamp_without_seq():
    from sqlalchemy import text
    from sqlalchemy.orm import undefer_group
    sess = _session()
    sess.execute(text("ALTER TABLE syscall DROP COLUMN seq"))
    sess.execute(text("INSERT INTO event (id, type, procname, proc_id) VALUES (1, 'syscall', 'p', 0)"))
    sess.execute(text("INSERT INTO syscall (id, name, time_ns) VALUES (1, 'sys_read', 123)"))
    assert sess.query(Syscall).options(undefer_group("ident")).one().time_ns == 123


def test_exec_seq_and_time_roundtrip_and_old_db(tmp_path):
    """Captured exec snapshots store their record's seq and guest time
    (nullable, deferred like the syscall columns)."""
    import sqlite3
    from sqlalchemy.orm import undefer
    sess = _session()
    sess.add_all([Exec(procname="p", proc_id=1, calltree="", argc="1", argv="/bin/sh", envp="",
                       euid=0, egid=0, seq=7, time_ns=70),
                  Exec(procname="p", proc_id=1, calltree="", argc="1", argv="/bin/sh", envp="",
                       euid=0, egid=0)])
    sess.commit()
    rows = sess.query(Exec).options(undefer(Exec.seq), undefer(Exec.time_ns)).order_by(Exec.id).all()
    assert [(e.seq, e.time_ns) for e in rows] == [(7, 70), (None, None)]
    db = tmp_path / "old.db"
    Base.metadata.create_all(create_engine(f"sqlite:///{db}"))
    with sqlite3.connect(db) as c:
        for col in ("seq", "time_ns"):
            c.execute(f"ALTER TABLE exec DROP COLUMN {col}")
        c.execute("INSERT INTO event (id, type, procname, proc_id) VALUES (1, 'exec', 'p', 0)")
        c.execute("INSERT INTO exec (id, calltree, argc, argv, envp, euid, egid) "
                  "VALUES (1, '', '1', 'x', '', 0, 0)")
    with Session(create_engine(f"sqlite:///{db}")) as old:
        assert old.query(Exec).one().argv == "x"


def test_log_drop_reason():
    from pengutils.events import LogDrop
    sess = _session()
    sess.add(LogDrop(procname="[log ring]", proc_id=0, source="log_ring", cpu=-1, count=3,
                     reason="cancelled"))
    sess.commit()
    drop = sess.query(LogDrop).one()
    assert drop.reason == "cancelled" and str(drop) == "LogDrop: 3 log_ring cancelled on cpu -1"
