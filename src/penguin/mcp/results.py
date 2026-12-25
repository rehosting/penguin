"""
Read a run's result files, and query its ``plugins.db``, in bounded pages.

Nearly all of it was produced by the firmware or names things it chose, so it
is untrusted. This module only bounds and cleans it; the server labels it.
"""
import collections
import contextlib
import csv
import io
import itertools
import json
import os
import re
import sqlite3
import threading
import time
import urllib.parse

from penguin.common import yaml

from .project import MAX_CHARS, Project, ToolError, clean, page, tidy

# The largest YAML, JSON or CSV file that is parsed; a bigger one is read as text.
MAX_PARSE = 8 << 20
MAX_LINE = 4096
SQL_TIMEOUT = 10.0
# Rows of a query are read until they are this big; far more than fits in an answer.
MAX_ROWS_SIZE = 4 << 20


def listing(proj: Project, folder: str, offset: int = 0, limit: int = 100) -> dict:
    """The files of a run, with their sizes. Links are left out."""
    root = proj.path(folder)
    files = []
    for base, dirs, names in os.walk(root):
        dirs.sort()
        for name in sorted(names):
            path = os.path.join(base, name)
            if os.path.isfile(path) and not os.path.islink(path):
                files.append({"file": os.path.relpath(path, root), "bytes": os.path.getsize(path)})
        if len(files) > 5000:
            break
    return page(files, offset, limit)


def _parse(name: str, data: bytes):
    """The records of a structured file, or None for text."""
    text = data.decode(errors="replace")
    if name.endswith(".csv"):
        return list(csv.DictReader(io.StringIO(text)))
    if name.endswith(".json"):
        value = json.loads(text)
    elif name.endswith((".yaml", ".yml")):
        value = yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    else:
        return None
    if isinstance(value, dict):
        return [{"key": k, "value": v} for k, v in value.items()]
    return value if isinstance(value, list) else [value]


def _matches(text: str, words) -> bool:
    text = text.lower()
    return not words or any(w in text for w in words)


def read(proj: Project, folder: str, name: str, contains=None, offset: int = 0,
         limit: int = 100, tail: bool = False) -> dict:
    """
    One page of a result file. CSV, YAML and JSON files give parsed records,
    others give lines. ``contains`` keeps the entries with any of those plain,
    case-insensitive strings; ``tail`` gives the last entries.
    """
    words = [w.lower() for w in ([contains] if isinstance(contains, str) else contains or [])]
    limit, offset = max(1, min(limit, 1000)), max(0, offset)
    note = None
    with proj.open(folder, name, within=folder) as f:
        size = os.fstat(f.fileno()).st_size
        records = None
        if name.endswith((".csv", ".json", ".yaml", ".yml")):
            if size > MAX_PARSE:
                note = f"too big to parse ({size} bytes), so these are plain lines"
            else:
                try:
                    records = _parse(name, f.read())
                except (ValueError, csv.Error, yaml.YAMLError, RecursionError) as e:
                    note = clean(f"could not be parsed ({type(e).__name__}: {e}), so these are plain lines", 300)
                    f.seek(0)
        if records is not None:
            if words:
                # tidy() first: a YAML file can hold more once expanded than it is long.
                records = [r for r in records if _matches(json.dumps(tidy(r), ensure_ascii=False), words)]
            if tail:
                offset = max(0, len(records) - limit)
            out = page(records, offset, limit)
        else:
            out = _read_lines(f, words, offset, limit, tail)
    return {"file": name, "bytes": size, **({"note": note} if note else {}), **out}


def _read_lines(f, words, offset, limit, tail) -> dict:
    def lines():
        number = 0
        while line := f.readline(MAX_LINE):
            number += 1
            text = clean(line.decode(errors="replace").rstrip("\r\n"))
            while line and not line.endswith(b"\n"):   # drop the rest of a long line
                line = f.readline(1 << 16)
            if _matches(text, words):
                yield {"line": number, "text": text}

    found = lines()
    total = 0
    if tail:
        kept = collections.deque(maxlen=limit)
        for item in found:
            total += 1
            kept.append(item)
        offset = total - len(kept)
        # Keep the end if they don't all fit.
        while len(kept) > 1 and sum(len(i["text"]) + 30 for i in kept) > MAX_CHARS:
            kept.popleft()
            offset += 1
        kept = list(kept)
    else:
        total = sum(1 for _ in itertools.islice(found, offset))
        kept = list(itertools.islice(found, limit))
        total += len(kept) + sum(1 for _ in found)
    out = page(kept, 0, limit)
    out.update(total=total, offset=offset)
    end = offset + len(out["items"])
    out["next_offset"] = end if end < total else None
    return out


_ALLOWED_SQL = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_RECURSIVE}


def query(proj: Project, folder: str, sql: str = "", limit: int = 100, timeout: float = SQL_TIMEOUT) -> dict:
    """
    Run one SELECT on a run's ``plugins.db``, or list its tables without one.

    SQLite enforces the limits: the file is opened read-only, the statement
    may only select, and it is interrupted when its time is up.
    """
    name = "plugins.db"
    if not os.path.lexists(os.path.join(proj.path(folder), name)):
        raise ToolError("this run recorded no events. Turn on the exec_logger (programs), syscalls_logger or "
                        "rw_logger plugin and run again")
    with proj.open(folder, name, within=folder) as f:   # checks where it really is
        path = os.readlink(f"/proc/self/fd/{f.fileno()}")
    limit = max(1, min(limit, 1000))
    try:
        db = sqlite3.connect(f"file:{urllib.parse.quote(path)}?mode=ro", uri=True, timeout=2,
                             check_same_thread=False)
    except sqlite3.Error as e:
        raise ToolError(f"cannot open {name}: {e}") from None
    deadline = time.monotonic() + timeout
    # The handler below runs between SQLite's steps; this also ends a single long one.

    def interrupt():
        with contextlib.suppress(sqlite3.Error):   # already closed
            db.interrupt()

    timer = threading.Timer(timeout, interrupt)
    timer.daemon = True
    timer.start()
    try:
        db.text_factory = lambda b: b.decode(errors="replace")
        if hasattr(db, "setlimit"):   # Python 3.11
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 1 << 20)
            db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
        if not sql:
            tables = db.execute("SELECT name, sql FROM sqlite_master WHERE type IN ('table', 'view') ORDER BY name")
            return {"tables": tidy([{"table": n, "sql": re.sub(r"\s+", " ", s or "")} for n, s in tables])}
        db.execute("PRAGMA temp_store = MEMORY")
        db.execute("PRAGMA hard_heap_limit = 268435456")
        db.set_progress_handler(lambda: time.monotonic() > deadline, 10000)
        db.set_authorizer(lambda action, a, b, c, d: sqlite3.SQLITE_OK if action in _ALLOWED_SQL
                          or (action == sqlite3.SQLITE_FUNCTION and b != "load_extension") else sqlite3.SQLITE_DENY)
        rows = db.execute(sql)
        if rows.description is None:
            raise ToolError("the statement returns no rows; only SELECT is allowed")
        columns = [d[0] for d in rows.description]
        found, size, more = [], 0, False
        for row in rows:
            if len(found) == limit or size > MAX_ROWS_SIZE:
                more = True
                break
            found.append(list(row))
            size += sum(len(v) for v in row if isinstance(v, (str, bytes)))
    except sqlite3.Error as e:
        if "interrupted" in str(e):
            raise ToolError(f"the query took more than {timeout:g} s and was stopped") from None
        raise ToolError(f"SQL error: {clean(str(e))}") from None
    except (sqlite3.Warning, MemoryError, ValueError) as e:
        raise ToolError(f"SQL error: {clean(str(e)) or type(e).__name__}") from None
    finally:
        timer.cancel()
        db.close()
    out = page(found, 0, limit)
    shown = out["items"]
    return {"columns": tidy(columns), "rows": shown, "more": more or len(found) > len(shown)}
