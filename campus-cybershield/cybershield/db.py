"""SQLite access layer.

All SQL in the application is parameterised and kept to portable constructs
(ON CONFLICT, RETURNING, CASE WHEN, partial indexes, ISO-8601 text timestamps) so a
PostgreSQL adapter only needs to replace this module. That adapter is NOT written
or tested; see README "Database and PostgreSQL".

Path handling (the cause of "unable to open database file"):
  * `Database` stores ONE absolute, normalised path, fixed at construction. Migrations, WAL set-up and
    every request connection use exactly that string, so a change of working directory can no longer
    redirect them somewhere else.
  * `preflight()` runs at startup: creates the parent directory, checks it is writable, and performs a real
    write transaction (which also proves SQLite can create its -wal/-shm side files).
  * Request connections open the file with mode=rw: if the file has vanished they fail loudly instead of
    silently creating a new, empty database.

Connections run in autocommit mode (isolation_level=None); writers open an explicit
`BEGIN IMMEDIATE` transaction via `transaction()`.
"""
from __future__ import annotations

import logging
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from flask import g

from .config import ConfigError

log = logging.getLogger("cybershield.db")


class DatabaseUnavailable(Exception):
    """The database could not be opened. The message is for logs only; clients get a generic 503."""


class Database:
    def __init__(self, path: str):
        # Absolute and normalised exactly once; nothing downstream ever re-resolves it.
        self.path = os.path.normpath(os.path.abspath(os.path.expanduser(path)))

    # ---------------------------------------------------------------- startup
    def preflight(self) -> None:
        """Create the directory if needed and prove we can read and write the database. Raises ConfigError."""
        folder = os.path.dirname(self.path)
        try:
            os.makedirs(folder, exist_ok=True)
        except OSError as exc:
            raise ConfigError(f"Cannot create the database folder {folder!r}: {exc.strerror or exc.__class__.__name__}. "
                              "Choose a folder you can write to with DATABASE_PATH.") from None
        if not os.path.isdir(folder) or not os.access(folder, os.W_OK | os.X_OK):
            raise ConfigError(f"The database folder {folder!r} is not writable by this user. Fix its permissions or "
                              "point DATABASE_PATH somewhere writable.")
        if os.path.isdir(self.path):
            raise ConfigError(f"DATABASE_PATH {self.path!r} is a folder; it must be a file path such as .../cybershield.db")
        if os.path.exists(self.path) and not os.access(self.path, os.R_OK | os.W_OK):
            raise ConfigError(f"The database file {self.path!r} exists but this user cannot read and write it "
                              "(was it created by another user, e.g. with sudo?).")
        try:
            conn = self.connect(create=True)
            try:
                conn.execute("BEGIN IMMEDIATE")  # a real write lock: needs the -wal/-shm files to be creatable too
                conn.execute("ROLLBACK")
            finally:
                conn.close()
        except sqlite3.Error as exc:
            raise ConfigError(f"SQLite cannot open {self.path!r} for writing: {exc}. Check ownership and permissions of the "
                              "database file and of any cybershield.db-wal / cybershield.db-shm files next to it.") from None

    # ------------------------------------------------------------ connections
    def connect(self, create: bool = False) -> sqlite3.Connection:
        """Open the database. `create=True` is for startup only; request connections never create the file."""
        if create:
            conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        else:
            uri = Path(self.path).as_uri() + "?mode=rw"
            conn = sqlite3.connect(uri, uri=True, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def enable_wal(self) -> None:
        conn = self.connect(create=True)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
        finally:
            conn.close()


@contextmanager
def transaction(conn: sqlite3.Connection):
    """Write transaction: BEGIN IMMEDIATE ... COMMIT, ROLLBACK on any error."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    else:
        conn.execute("COMMIT")


def get_conn() -> sqlite3.Connection:
    """Request-scoped connection (closed by the app teardown)."""
    if "cs_db" not in g:
        from flask import current_app
        database = current_app.extensions["cybershield"].db
        try:
            g.cs_db = database.connect()
        except sqlite3.Error as exc:
            # The real path and reason go to the server log only; the API response stays generic.
            log.error("Cannot open database %r: %s. Exists=%s, folder writable=%s", database.path, exc,
                      os.path.exists(database.path), os.access(os.path.dirname(database.path), os.W_OK))
            raise DatabaseUnavailable("database unavailable") from None
    return g.cs_db


def close_conn(_exc=None) -> None:
    conn = g.pop("cs_db", None)
    if conn is not None:
        try:
            conn.close()
        except sqlite3.Error:
            log.warning("Error while closing a database connection")
