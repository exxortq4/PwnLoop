import os
import sqlite3
import threading
from contextlib import contextmanager


SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exploits (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    key         TEXT UNIQUE,                 -- ключ встроенного эксплойта (NULL для кастомных)
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL DEFAULT 'builtin',   -- builtin | custom
    tool        TEXT NOT NULL DEFAULT '',          -- внешний бинарник ('' для внутренних)
    scope       TEXT NOT NULL DEFAULT 'host',      -- host | page | params
    enabled     INTEGER NOT NULL DEFAULT 1,
    shell       INTEGER NOT NULL DEFAULT 0,        -- кастомный: запускать через sh -c
    command     TEXT NOT NULL DEFAULT '',          -- кастомный: шаблон команды
    timeout     INTEGER NOT NULL DEFAULT 300,
    max_targets INTEGER NOT NULL DEFAULT 0,        -- 0 = без лимита
    created_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target_url  TEXT NOT NULL,
    host        TEXT NOT NULL,
    status      TEXT NOT NULL,              -- running | completed | stopped | failed
    options     TEXT NOT NULL DEFAULT '{}',
    pages_found INTEGER NOT NULL DEFAULT 0,
    flags_found INTEGER NOT NULL DEFAULT 0,
    error       TEXT NOT NULL DEFAULT '',
    started_at  REAL NOT NULL,
    finished_at REAL
);

CREATE TABLE IF NOT EXISTS pages (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id       INTEGER NOT NULL,
    url          TEXT NOT NULL,
    status       INTEGER,
    title        TEXT NOT NULL DEFAULT '',
    content_type TEXT NOT NULL DEFAULT '',
    size         INTEGER NOT NULL DEFAULT 0,
    depth        INTEGER NOT NULL DEFAULT 0,
    kind         TEXT NOT NULL DEFAULT 'page',   -- page | js
    params       TEXT NOT NULL DEFAULT '[]',
    forms        TEXT NOT NULL DEFAULT '[]',
    found_at     REAL NOT NULL,
    UNIQUE(run_id, url)
);

CREATE TABLE IF NOT EXISTS jobs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id       INTEGER NOT NULL,
    exploit_id   INTEGER,
    exploit_name TEXT NOT NULL,
    tool         TEXT NOT NULL DEFAULT '',
    target       TEXT NOT NULL,
    kind         TEXT NOT NULL DEFAULT 'command',  -- command | internal
    internal     TEXT NOT NULL DEFAULT '',
    argv         TEXT NOT NULL DEFAULT '[]',
    timeout      INTEGER NOT NULL DEFAULT 300,
    status       TEXT NOT NULL DEFAULT 'queued',   -- queued|running|done|failed|timeout|stopped
    exit_code    INTEGER,
    duration     REAL,
    output_tail  TEXT NOT NULL DEFAULT '',
    flags_found  INTEGER NOT NULL DEFAULT 0,
    error        TEXT NOT NULL DEFAULT '',
    created_at   REAL NOT NULL,
    started_at   REAL,
    finished_at  REAL
);

CREATE TABLE IF NOT EXISTS flags (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    value           TEXT NOT NULL,
    hash            TEXT NOT NULL UNIQUE,
    status          TEXT NOT NULL DEFAULT 'new',
    first_seen      REAL NOT NULL,
    last_seen       REAL NOT NULL,
    hits            INTEGER NOT NULL DEFAULT 1,
    run_id          INTEGER,
    job_id          INTEGER,
    exploit_name    TEXT NOT NULL DEFAULT '',
    source_url      TEXT NOT NULL DEFAULT '',
    submit_attempts INTEGER NOT NULL DEFAULT 0,
    last_submit_at  REAL,
    submit_response TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS flag_history (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    flag_id    INTEGER,
    flag_value TEXT NOT NULL,
    action     TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS logs (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      REAL NOT NULL,
    level   TEXT NOT NULL DEFAULT 'info',
    source  TEXT NOT NULL DEFAULT '',
    run_id  INTEGER,
    job_id  INTEGER,
    message TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pages_run   ON pages(run_id);
CREATE INDEX IF NOT EXISTS idx_jobs_run    ON jobs(run_id, status);
CREATE INDEX IF NOT EXISTS idx_flags_status ON flags(status);
CREATE INDEX IF NOT EXISTS idx_logs_ts     ON logs(id);
CREATE INDEX IF NOT EXISTS idx_history_flag ON flag_history(flag_id);
"""


class Database:

    def __init__(self, path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.path = path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False, timeout=30)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def execute(self, sql, params=()):
        with self._lock:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return cur.lastrowid

    def executemany(self, sql, seq):
        with self._lock:
            self._conn.executemany(sql, seq)
            self._conn.commit()

    def query(self, sql, params=()):
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, params).fetchall()]

    def query_one(self, sql, params=()):
        with self._lock:
            row = self._conn.execute(sql, params).fetchone()
            return dict(row) if row else None

    def scalar(self, sql, params=()):
        with self._lock:
            row = self._conn.execute(sql, params).fetchone()
            return row[0] if row else None

    @contextmanager
    def transaction(self):
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def close(self):
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass
