"""
DB Logger Plugin
================

This module implements a database-backed event logger plugin for the framework.
It uses SQLAlchemy to persist events to a SQLite database in a buffered, asynchronous manner.

Features
--------

- Buffers events in memory and flushes them to disk in batches for performance.
- Uses a background thread to periodically flush events or when the buffer is full.
- Thread-safe event queueing.
- Schema is auto-created on first flush.
- Configurable buffer size and output directory.

Usage
-----

.. code-block:: python

    from pyplugins.loggers.db import DB

    db_logger = DB()
    db_logger.add_event(Syscall, row_dict)
    db_logger.uninit()

Arguments
---------

- outdir: Output directory for the SQLite database file.
- bufsize: Buffer size before flushing to disk (default: 100000).
- verbose: Enable debug logging.

"""

from sqlalchemy import create_engine, insert, inspect
from sqlalchemy.orm import Session
from os.path import join
from pengutils.events import Base
# Import the Base Event class for inheritance checks (aliased to avoid conflict with threading.Event)
from pengutils.events import Event as BaseEvent
from threading import Lock, Thread, Event
from penguin import Plugin, PluginArgs
from pydantic import Field
import time


class DB(Plugin):
    """
    Optimized Database-backed event logger.
    Uses SQLAlchemy Core for bulk inserts and minimizes locking contention.
    """

    class Args(PluginArgs):
        bufsize: int = Field(
            default=100000, description="Number of events to buffer in memory before flushing to the SQLite database."
        )
        raw_flush: bool = Field(
            default=False,
            description="Write rows with sqlite3 executemany on tuples instead of SQLAlchemy Core inserts of "
                        "dicts. Same tables and values; less host time per row.",
        )

    def __init__(self) -> None:
        """
        Initialize the DB logger plugin.

        - Sets up the output directory and database path.
        - Initializes the SQLAlchemy engine.
        - Starts the background flush worker thread.
        - Configures buffer size and logging verbosity.

        **Returns:** None
        """
        self.outdir = self.get_arg("outdir")
        self.db_path = join(self.outdir, "plugins.db")
        # increasing pool size for concurrent access if needed
        self.engine = create_engine(f"sqlite:///{self.db_path}", connect_args={'check_same_thread': False})
        self.queued_events: list = []
        self.buffer_size: int = int(self.get_arg("bufsize") or 100000)
        self.queue_lock = Lock()
        # Serializes actual flushes so the background worker and a synchronous
        # flush() cannot run _perform_flush (and mutate id_counter) concurrently.
        self.flush_lock = Lock()
        self.flush_event = Event()
        self.stop_event = Event()
        self.finished_worker = Event()
        self.initialized_db = False

        # Cache for SQLAlchemy reflection results
        # Key: TableClass, Value: (poly_identity, poly_col_name, child_cols_set)
        self._reflection_cache = {}

        # Manual ID Counter for fresh DBs (Required for Dual Core Inserts)
        self.id_counter = 1
        self.raw_flush = self.get_arg_bool("raw_flush")
        # Cache for raw inserts: TableClass -> (event_sql, child_sql, child_cols)
        self._raw_sql = {}

        if self.get_arg_bool("verbose"):
            self.logger.setLevel("DEBUG")

        # Start the background flush thread
        Thread(target=self._flush_worker, daemon=True).start()

    def _flush_worker(self) -> None:
        """
        Background worker thread that periodically flushes events to the database.

        - Waits for either a flush signal or a timeout.
        - Flushes all queued events to the database.

        **Returns:** None
        """
        while not self.stop_event.is_set():
            # Wait for flush signal or periodic timeout (every 2 seconds)
            self.flush_event.wait(timeout=2)
            self.flush_event.clear()
            self._swap_and_flush()

        self._swap_and_flush()
        self.finished_worker.set()

    def _swap_and_flush(self):
        """Atomic swap of the queue to release the lock immediately."""
        to_flush = None
        with self.queue_lock:
            if self.queued_events:
                to_flush = self.queued_events
                self.queued_events = []  # allocate new list

        if to_flush:
            # Serialize with the background worker so id_counter / the write
            # transaction are never touched by two threads at once.
            with self.flush_lock:
                self._perform_flush(to_flush)

    def flush(self) -> None:
        """Synchronously drain the queued events to the database.

        Unlike setting ``flush_event`` (which only *signals* the worker), this
        returns once the currently-queued events are written. Consumers that
        read the DB back during teardown (e.g. the process-tree derived view)
        must call this first, because plugins unload in reverse load order --
        so a downstream plugin's ``uninit`` runs before this plugin's own final
        flush. Safe to call from any thread; serialized via ``flush_lock``.
        """
        self._swap_and_flush()

    def query(self, table_cls) -> list:
        """Return all rows of ``table_cls`` as ORM objects.

        Ensures the schema exists first (so querying a table that never
        received a row yields ``[]`` instead of raising). Call :meth:`flush`
        beforehand if you need events buffered during the run to be visible.
        """
        Base.metadata.create_all(self.engine)
        with Session(self.engine) as session:
            return list(session.query(table_cls).all())

    def _get_table_info(self, table_cls):
        """Cached introspection of table metadata"""
        if table_cls in self._reflection_cache:
            return self._reflection_cache[table_cls]

        mapper = inspect(table_cls)
        poly_identity = mapper.polymorphic_identity

        base_mapper = inspect(BaseEvent)
        poly_col_name = base_mapper.polymorphic_on.name

        child_table_cols = {c.key for c in mapper.local_table.c}

        info = (poly_identity, poly_col_name, child_table_cols)
        self._reflection_cache[table_cls] = info
        return info

    def _perform_flush(self, events: list) -> None:
        if not self.initialized_db:
            Base.metadata.create_all(self.engine)
            self.initialized_db = True

        # Group events by table to perform bulk inserts
        # Structure: { TableClass: [dict1, dict2, ...] }
        batched = {}
        for table_cls, data in events:
            if table_cls not in batched:
                batched[table_cls] = []
            batched[table_cls].append(data)

        start_t = time.time()
        # CONSTANTS for Integer Sanitization
        # Mask for 64-bit (0xFFFFFFFFFFFFFFFF)
        MASK_64 = 0xFFFFFFFFFFFFFFFF
        # Max positive signed 64-bit int (0x7FFFFFFFFFFFFFFF)
        MAX_INT64 = 0x7FFFFFFFFFFFFFFF
        # Offset for Two's Complement (2**64)
        OFFSET_64 = 0x10000000000000000

        if self.raw_flush:
            self._perform_flush_raw(batched)
            self.logger.debug(f"Flushed {len(events)} events in {time.time() - start_t:.4f}s")
            return

        # Open transaction
        with self.engine.begin() as conn:
            for table_cls, data_list in batched.items():
                # --- FIX: Sanitize Data for SQLite ---
                # Iterate through all rows and cast huge unsigned ints to signed ints.
                # This ensures addresses like 0xFF... fit in SQLite's INTEGER type.
                for row in data_list:
                    for k, v in row.items():
                        if isinstance(v, int) and v > MAX_INT64:
                            # 1. Mask to ensure we only have 64 bits (truncate 128-bit garbage)
                            # 2. Subtract 2^64 to get the negative representation
                            row[k] = (v & MASK_64) - OFFSET_64
                # -------------------------------------

                # GENERIC OPTIMIZATION:
                # If the table inherits from Event (but is not Event itself),
                # we must perform a Split Insert (Event + Subclass).
                # This works for Syscall, Read, Write, Exec, etc.
                if issubclass(table_cls, BaseEvent) and table_cls is not BaseEvent:
                    poly_identity, poly_col_name, child_table_cols = self._get_table_info(table_cls)

                    batch_len = len(data_list)
                    start_id = self.id_counter
                    self.id_counter += batch_len

                    event_rows = []
                    child_rows = []

                    # Single-pass loop to split data efficiently
                    # zip(range) allows us to assign IDs without a separate counter increment
                    for current_id, row in zip(range(start_id, start_id + batch_len), data_list):

                        event_rows.append({
                            "id": current_id,
                            "proc_id": row.get('proc_id', 0),
                            "procname": row.get('procname', '[?]'),
                            poly_col_name: poly_identity
                        })

                        # 2. Add 'id' to the child row
                        row["id"] = current_id
                        child_rows.append(row)

                    # Execute Dual Inserts
                    # Insert into parent FIRST (for Foreign Key correctness)
                    conn.execute(insert(BaseEvent), event_rows)
                    # Insert into child SECOND
                    conn.execute(insert(table_cls), child_rows)

                else:
                    # Standard insert for flat tables
                    conn.execute(insert(table_cls), data_list)

        dur = time.time() - start_t
        self.logger.debug(f"Flushed {len(events)} events in {dur:.4f}s")

    def _raw_statements(self, table_cls):
        info = self._raw_sql.get(table_cls)
        if info is None:
            poly_identity, poly_col_name, _ = self._get_table_info(table_cls)
            cols = [c.name for c in inspect(table_cls).local_table.c]
            child_sql = (f'INSERT INTO "{inspect(table_cls).local_table.name}" ('
                         + ", ".join(f'"{c}"' for c in cols) + ") VALUES (" + ", ".join("?" * len(cols)) + ")")
            ev_tab = inspect(BaseEvent).local_table.name
            ev_sql = (f'INSERT INTO "{ev_tab}" ("id", "proc_id", "procname", "{poly_col_name}") '
                      "VALUES (?, ?, ?, ?)")
            info = self._raw_sql[table_cls] = (ev_sql, child_sql, cols, poly_identity)
        return info

    def _perform_flush_raw(self, batched: dict) -> None:
        """_perform_flush for raw_flush: the same rows, as tuples through sqlite3."""
        MAX_INT64 = 0x7FFFFFFFFFFFFFFF
        MASK_64 = 0xFFFFFFFFFFFFFFFF
        OFFSET_64 = 0x10000000000000000

        def fix(v):
            if v.__class__ is int and v > MAX_INT64:
                return (v & MASK_64) - OFFSET_64
            return v

        with self.engine.begin() as conn:
            for table_cls, data_list in batched.items():
                if not (issubclass(table_cls, BaseEvent) and table_cls is not BaseEvent):
                    for row in data_list:
                        for k, v in row.items():
                            if v.__class__ is int and v > MAX_INT64:
                                row[k] = (v & MASK_64) - OFFSET_64
                    conn.execute(insert(table_cls), data_list)
                    continue
                ev_sql, child_sql, cols, poly_identity = self._raw_statements(table_cls)
                start_id = self.id_counter
                self.id_counter += len(data_list)
                ids = range(start_id, start_id + len(data_list))
                ev_rows = []
                child_rows = []
                for i, r in zip(ids, data_list):
                    if r.__class__ is tuple:
                        # add_event_row(): (procname, proc_id, values in row_columns() order)
                        procname, proc_id, values = r
                        ev_rows.append((i, fix(proc_id), procname, poly_identity))
                        child_rows.append((i, *[fix(v) for v in values]))
                        continue
                    ev_rows.append((i, fix(r.get("proc_id", 0)), r.get("procname", "[?]"), poly_identity))
                    r["id"] = i
                    child_rows.append(tuple([fix(r.get(c)) for c in cols]))
                conn.exec_driver_sql(ev_sql, ev_rows)
                conn.exec_driver_sql(child_sql, child_rows)

    def row_columns(self, table_cls):
        """With raw_flush, the column order add_event_row() takes for an Event
        subclass (its own columns, without id); otherwise None."""
        if not self.raw_flush:
            return None
        cols = self._raw_statements(table_cls)[2]
        return [c for c in cols if c != "id"] if cols and cols[0] == "id" else None

    def add_event_row(self, table_cls, procname: str, proc_id: int, values: tuple) -> None:
        """add_event() without the dict: values in row_columns() order. Only
        with raw_flush (check row_columns() first)."""
        with self.queue_lock:
            self.queued_events.append((table_cls, (procname, proc_id or 0, values)))
            should_flush = len(self.queued_events) >= self.buffer_size
        if should_flush:
            self.flush_event.set()

    def add_event(self, table_cls, data: dict) -> None:
        """
        Add an event to the buffer.
        Arguments:
            table_cls: The SQLAlchemy class (e.g., Syscall)
            data: A dictionary representing the row
        """
        if "proc_id" not in data or not data["proc_id"]:
            data["proc_id"] = 0

        with self.queue_lock:
            self.queued_events.append((table_cls, data))
            should_flush = len(self.queued_events) >= self.buffer_size

        if should_flush:
            self.flush_event.set()

    def uninit(self) -> None:
        """
        Clean up the plugin and flush any remaining events.

        - Triggers a final flush.
        - Stops the background worker thread.
        - Disposes of the SQLAlchemy engine.

        **Returns:** None
        """
        self.stop_event.set()
        self.flush_event.set()
        self.finished_worker.wait(timeout=10)
        self.engine.dispose()
