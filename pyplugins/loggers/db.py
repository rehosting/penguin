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
- Keeps events that can't be written yet (for example because another program
  has locked the database) and tries again.
- Drops only the rows SQLite can't store. They are counted and logged.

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
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from os.path import join
from pengutils.events import Base
# Import the Base Event class for inheritance checks (aliased to avoid conflict with threading.Event)
from pengutils.events import Event as BaseEvent
from threading import Lock, Thread, Event
from penguin import Plugin, PluginArgs
from pydantic import Field
import sqlite3
import time

# How often to try again when the database can't be written
RETRY_INTERVAL = 1.0
# How long to keep trying at the end of a run
FINAL_RETRY_TIME = 10.0
# How long uninit() waits for the worker. Below UNINIT_WAIT in plugin_manager.
FINAL_WAIT = 25.0


def _database_unavailable(error: Exception) -> bool:
    """
    Whether a write failed because of the database (locked, disk full, ...), so
    the same rows can be written later. Otherwise a row or its table is at fault.
    """
    if isinstance(error, DBAPIError):
        error = error.orig
    if type(error) not in (sqlite3.OperationalError, sqlite3.DatabaseError):
        return False
    # SQL errors are OperationalError too, e.g. for a table made by an older version.
    message = str(error)
    return not (message.startswith("no such ") or " has no column " in message)


class DB(Plugin):
    """
    Optimized Database-backed event logger.
    Uses SQLAlchemy Core for bulk inserts and minimizes locking contention.
    """

    class Args(PluginArgs):
        bufsize: int = Field(
            default=100000, description="Number of events to buffer in memory before flushing to the SQLite database."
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
        # The default rollback journal is used on purpose: WAL needs memory shared
        # between all readers, which network and VM-shared folders don't give.
        self.queued_events: list = []
        #: Rows that could not be stored
        self.dropped_rows = 0
        self._tables_with_drops = set()
        self._write_failing = False
        self.buffer_size: int = int(self.get_arg("bufsize") or 100000)
        self.queue_lock = Lock()
        # Serializes actual flushes so the background worker and a synchronous
        # flush() cannot run _perform_flush (and mutate id_counter) concurrently.
        self.flush_lock = Lock()
        self.flush_event = Event()
        self.stop_event = Event()
        self.finished_worker = Event()
        self.initialized_db = False
        self._on_demand_made = set()

        # Cache for SQLAlchemy reflection results
        # Key: TableClass, Value: (poly_identity, poly_col_name, child_cols_set)
        self._reflection_cache = {}

        # Manual ID Counter for fresh DBs (Required for Dual Core Inserts)
        self.id_counter = 1

        if self.get_arg_bool("verbose"):
            self.logger.setLevel("DEBUG")

        # Start the background flush thread
        self._worker = Thread(target=self._flush_worker, daemon=True)
        self._worker.start()

    def _flush_worker(self) -> None:
        """
        Background worker thread that periodically flushes events to the database.

        - Waits for either a flush signal or a timeout.
        - Flushes all queued events to the database.
        - After the stop signal, keeps trying for FINAL_RETRY_TIME.

        **Returns:** None
        """
        while not self.stop_event.is_set():
            # Wait for flush signal or periodic timeout (every 2 seconds)
            self.flush_event.wait(timeout=2)
            self.flush_event.clear()
            if not self._swap_and_flush():
                self.stop_event.wait(RETRY_INTERVAL)

        deadline = time.monotonic() + FINAL_RETRY_TIME
        while not self._swap_and_flush() and time.monotonic() < deadline:
            time.sleep(RETRY_INTERVAL)
        self.finished_worker.set()

    def _swap_and_flush(self) -> bool:
        """
        Write the queued events. Never raises: events that can't be written now
        go back to the front of the queue.

        **Returns:** False if events are left for another try.
        """
        # Serialize the background worker and flush() so id_counter / the write
        # transaction are never touched by two threads at once.
        with self.flush_lock:
            # Swap the queue, so add_event() doesn't wait for the write.
            with self.queue_lock:
                to_flush, self.queued_events = self.queued_events, []
            if not to_flush:
                return True
            try:
                try:
                    self._perform_flush(to_flush)
                except Exception as e:
                    if _database_unavailable(e):
                        raise
                    self._flush_without_bad_rows(to_flush)
            except Exception as e:
                with self.queue_lock:
                    self.queued_events = to_flush + self.queued_events
                if not self._write_failing:
                    self._write_failing = True
                    self.logger.warning(
                        f"Can't write events to {self.db_path}: {self._reason(e)}. "
                        "Keeping them in memory and trying again.")
                return False
            if self._write_failing:
                self._write_failing = False
                self.logger.info(f"Writing events to {self.db_path} works again.")
            return True

    @staticmethod
    def _reason(error: Exception) -> str:
        """First line of an error, without the statement SQLAlchemy adds."""
        cause = getattr(error, "orig", None) or error
        return (str(cause).splitlines() or [type(cause).__name__])[0].rstrip(".")

    def flush(self) -> None:
        """Synchronously drain the queued events to the database.

        Unlike setting ``flush_event`` (which only *signals* the worker), this
        returns once the currently-queued events are written. Consumers that
        read the DB back during teardown (e.g. the process-tree derived view)
        must call this first, because plugins unload in reverse load order --
        so a downstream plugin's ``uninit`` runs before this plugin's own final
        flush. Safe to call from any thread; serialized via ``flush_lock``.

        If the database can't be written now, a warning is logged and the
        events stay queued.
        """
        self._swap_and_flush()

    def query(self, table_cls) -> list:
        """Return all rows of ``table_cls`` as ORM objects.

        Ensures the schema exists first (so querying a table that never
        received a row yields ``[]`` instead of raising). Call :meth:`flush`
        beforehand if you need events buffered during the run to be visible.
        """
        self._create_schema()
        table = table_cls.__table__
        if table.info.get("on_demand") and not inspect(self.engine).has_table(table.name):
            return []
        with Session(self.engine) as session:
            return list(session.query(table_cls).all())

    def _create_schema(self) -> None:
        """Create every table except on-demand ones (``info["on_demand"]``),
        which _perform_flush creates with their first row: an opt-in
        feature's table appears only in a database that has its rows."""
        tables = [t for t in Base.metadata.sorted_tables if not t.info.get("on_demand")]
        Base.metadata.create_all(self.engine, tables=tables)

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
            self._create_schema()
            self.initialized_db = True

        # Group events by table to perform bulk inserts
        # Structure: { TableClass: [dict1, dict2, ...] }
        batched = {}
        for table_cls, data in events:
            if table_cls not in batched:
                batched[table_cls] = []
            batched[table_cls].append(data)
        for table_cls in batched:
            table = getattr(table_cls, "__table__", None)
            if table is not None and table.info.get("on_demand") and table not in self._on_demand_made:
                table.create(self.engine, checkfirst=True)
                self._on_demand_made.add(table)

        start_t = time.time()
        # Open transaction
        first_id = self.id_counter
        try:
            with self.engine.begin() as conn:
                for table_cls, data_list in batched.items():
                    self._insert_rows(conn, table_cls, data_list)
        except Exception:
            self.id_counter = first_id
            raise

        dur = time.time() - start_t
        self.logger.debug(f"Flushed {len(events)} events in {dur:.4f}s")

    def _insert_rows(self, conn, table_cls, data_list: list) -> None:
        """Insert rows of one table in the transaction of ``conn``."""
        # CONSTANTS for Integer Sanitization
        # Mask for 64-bit (0xFFFFFFFFFFFFFFFF)
        MASK_64 = 0xFFFFFFFFFFFFFFFF
        # Max positive signed 64-bit int (0x7FFFFFFFFFFFFFFF)
        MAX_INT64 = 0x7FFFFFFFFFFFFFFF
        # Offset for Two's Complement (2**64)
        OFFSET_64 = 0x10000000000000000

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

    def _flush_without_bad_rows(self, events: list) -> None:
        """
        Write events one table at a time, leaving out rows that can't be stored.

        All in one transaction: if the database becomes unavailable, nothing is
        written and the caller can try again with the same events.
        """
        by_table = {}
        for table_cls, data in events:
            by_table.setdefault(table_cls, []).append(data)
        first_id = self.id_counter
        dropped = {}  # table class -> [number of rows, first error]
        try:
            with self.engine.begin() as conn:
                # Before the first savepoint, which would otherwise be the
                # transaction, and its release would commit.
                conn.exec_driver_sql("BEGIN IMMEDIATE")
                for table_cls, rows in by_table.items():
                    self._insert_good_rows(conn, table_cls, rows, dropped)
        except Exception:
            self.id_counter = first_id
            raise
        for table_cls, (count, error) in dropped.items():
            log = self.logger.debug if table_cls in self._tables_with_drops else self.logger.error
            self._tables_with_drops.add(table_cls)
            self.dropped_rows += count
            log(f"Dropped {count} {getattr(table_cls, '__name__', table_cls)} row(s) that can't be "
                f"stored: {self._reason(error)}. Later ones are only counted.")

    def _insert_good_rows(self, conn, table_cls, rows: list, dropped: dict) -> None:
        """Insert ``rows``, halving the list to find the ones that fail."""
        first_id = self.id_counter
        conn.exec_driver_sql("SAVEPOINT part")
        try:
            self._insert_rows(conn, table_cls, rows)
        except Exception as e:
            if _database_unavailable(e):
                raise
            self.id_counter = first_id
            conn.exec_driver_sql("ROLLBACK TO part")
            conn.exec_driver_sql("RELEASE part")
            if len(rows) == 1:
                dropped.setdefault(table_cls, [0, e])[0] += 1
                return
            middle = len(rows) // 2
            self._insert_good_rows(conn, table_cls, rows[:middle], dropped)
            self._insert_good_rows(conn, table_cls, rows[middle:], dropped)
        else:
            conn.exec_driver_sql("RELEASE part")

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
        # Returns at once if the worker is gone, unlike waiting for finished_worker
        self._worker.join(timeout=FINAL_WAIT)
        if self._worker.is_alive():
            self.logger.error("Still writing events; the last ones may be missing from the database.")
        else:
            if not self.finished_worker.is_set():
                self._swap_and_flush()
            # Not every event left is one: the guest can still be running, and
            # what it did after the last write is queued too.
            if self.queued_events and self._write_failing:
                self.logger.error(
                    f"{len(self.queued_events)} events could not be written to {self.db_path}.")
        if self.dropped_rows:
            self.logger.error(f"{self.dropped_rows} row(s) could not be stored in {self.db_path}.")
        self.engine.dispose()
