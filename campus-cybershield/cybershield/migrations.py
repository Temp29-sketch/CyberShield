"""Versioned, transactional schema migrations. Never drops user data.

v1  baseline  - the original MVP schema (reports, votes). A pre-existing database
                created by the old app.py is recognised and stamped as v1.
v2  community - normalised URLs + dedupe, evidence table, verified users, OTP codes,
                RDAP cache, indexes. Legacy rows are kept; duplicate URLs are MERGED
                (the extra reports become evidence on the oldest report, votes move too).

Each migration runs inside BEGIN IMMEDIATE ... COMMIT, and re-checks the version
inside the lock, so several workers starting at once cannot apply it twice.
A file backup is taken before the first upgrade of a non-empty SQLite database.
"""
from __future__ import annotations

import logging
import os
import shutil
import sqlite3
from datetime import datetime, timezone
from typing import Callable

from .config import LEGACY_STATUS, STATUS_PENDING, STATUS_UNVERIFIED
from .db import Database
from .domains import parse_url

log = logging.getLogger("cybershield.migrations")
Classifier = Callable[[str], bool]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _table_exists(conn, name: str) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def _columns(conn, table: str) -> set[str]:
    return {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}


def _m1_baseline(conn, classify=None):
    conn.execute("""CREATE TABLE IF NOT EXISTS reports(
        id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL, description TEXT NOT NULL,
        category TEXT NOT NULL, created_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Community reported')""")
    conn.execute("""CREATE TABLE IF NOT EXISTS votes(
        report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE, voter_id TEXT NOT NULL,
        value INTEGER NOT NULL CHECK(value IN(-1,1)), created_at TEXT NOT NULL, PRIMARY KEY(report_id,voter_id))""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_reports_created ON reports(created_at DESC)")


def _m2_community(conn, classify: Classifier | None = None):
    rcols = _columns(conn, "reports")
    for col, ddl in (("normalized_url", "TEXT"), ("host", "TEXT"), ("registrable_domain", "TEXT"),
                     ("heuristic_suspicious", "INTEGER NOT NULL DEFAULT 0"), ("confirmed_at", "TEXT"),
                     ("updated_at", "TEXT")):
        if col not in rcols:
            conn.execute(f"ALTER TABLE reports ADD COLUMN {col} {ddl}")
    if "verified" not in _columns(conn, "votes"):
        conn.execute("ALTER TABLE votes ADD COLUMN verified INTEGER NOT NULL DEFAULT 0")
    # Legacy voter ids were raw session ids (anonymous). Prefix them so they share the new namespace.
    conn.execute("UPDATE votes SET voter_id='a:'||voter_id WHERE voter_id NOT LIKE 'a:%' AND voter_id NOT LIKE 'u:%'")

    conn.execute("""CREATE TABLE IF NOT EXISTS report_evidence(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
        user_id TEXT, anon_id TEXT, verified INTEGER NOT NULL DEFAULT 0 CHECK(verified IN (0,1)),
        description TEXT NOT NULL, category TEXT NOT NULL, created_at TEXT NOT NULL,
        CHECK((verified=1 AND user_id IS NOT NULL) OR (verified=0 AND anon_id IS NOT NULL)))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS users(
        id TEXT PRIMARY KEY, email_domain TEXT NOT NULL, created_at TEXT NOT NULL, last_login_at TEXT NOT NULL)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS auth_codes(
        email_hash TEXT PRIMARY KEY, code_hash TEXT NOT NULL, expires_at TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS rdap_cache(
        domain TEXT PRIMARY KEY, status TEXT NOT NULL, created_date TEXT,
        fetched_at TEXT NOT NULL, expires_at TEXT NOT NULL)""")

    # ---- backfill + merge duplicates ------------------------------------------------
    rows = conn.execute("SELECT id, url, description, category, created_at FROM reports ORDER BY id").fetchall()
    canonical: dict[str, int] = {}
    for r in rows:
        parsed, _err = parse_url(r["url"])
        norm = parsed.normalized if parsed else (r["url"] or "").strip().lower()
        host = parsed.host if parsed else None
        reg = (parsed.parts.registrable or None) if parsed else None
        conn.execute("INSERT INTO report_evidence(report_id,user_id,anon_id,verified,description,category,created_at) "
                     "VALUES(?,?,?,?,?,?,?)", (r["id"], None, f"legacy:{r['id']}", 0, r["description"], r["category"], r["created_at"]))
        if norm in canonical:
            keep = canonical[norm]
            conn.execute("UPDATE report_evidence SET report_id=? WHERE report_id=?", (keep, r["id"]))
            conn.execute("INSERT INTO votes(report_id,voter_id,value,created_at,verified) "
                         "SELECT ?,voter_id,value,created_at,0 FROM votes WHERE report_id=? "
                         "ON CONFLICT(report_id,voter_id) DO NOTHING", (keep, r["id"]))
            conn.execute("DELETE FROM reports WHERE id=?", (r["id"],))  # votes of the duplicate cascade away
            continue
        canonical[norm] = r["id"]
        suspicious = 1 if (classify and parsed and classify(parsed.normalized)) else 0
        status = STATUS_PENDING if suspicious else STATUS_UNVERIFIED
        conn.execute("UPDATE reports SET normalized_url=?, host=?, registrable_domain=?, heuristic_suspicious=?, "
                     "status=?, updated_at=? WHERE id=?", (norm, host, reg, suspicious, status, r["created_at"], r["id"]))
    conn.execute("UPDATE reports SET status=? WHERE status=?", (STATUS_UNVERIFIED, LEGACY_STATUS))

    # ---- indexes / constraints (after backfill so the unique index cannot fail) -------
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_reports_normalized ON reports(normalized_url)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_reports_host ON reports(host)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_reports_status ON reports(status)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_evidence_report ON report_evidence(report_id)")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_evidence_user ON report_evidence(report_id, user_id) WHERE user_id IS NOT NULL")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_evidence_anon ON report_evidence(report_id, anon_id) WHERE anon_id IS NOT NULL")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_votes_report ON votes(report_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_rdap_expires ON rdap_cache(expires_at)")


MIGRATIONS = [(1, "baseline", _m1_baseline), (2, "community_v2", _m2_community)]
LATEST = MIGRATIONS[-1][0]


def current_version(conn) -> int:
    if not _table_exists(conn, "schema_migrations"):
        return 0
    row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
    return row["v"] or 0


def migrate(db: Database, classify: Classifier | None = None, backup: bool = True) -> list[int]:
    """Apply pending migrations. Returns the versions applied."""
    conn = db.connect(create=True)  # startup only: the one place a new file may be created
    applied_now: list[int] = []
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY, "
                     "name TEXT NOT NULL, applied_at TEXT NOT NULL)")
        done = {r["version"] for r in conn.execute("SELECT version FROM schema_migrations")}
        if not done and _table_exists(conn, "reports"):
            # Database from the original MVP: stamp the baseline without touching its data.
            conn.execute("INSERT OR IGNORE INTO schema_migrations VALUES(1,'baseline (existing MVP database)',?)", (_now(),))
            done.add(1)
        pending = [m for m in MIGRATIONS if m[0] not in done]
        if not pending:
            return []
        has_data = _table_exists(conn, "reports") and conn.execute("SELECT 1 FROM reports LIMIT 1").fetchone()
        if backup and has_data and os.path.isfile(db.path):
            dest = f"{db.path}.bak-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}"
            try:
                bconn = sqlite3.connect(dest)
                conn.backup(bconn)  # consistent online backup (safe with WAL)
                bconn.close()
                log.info("Database backup written before migration")
            except sqlite3.Error:
                raise RuntimeError("Could not back up the database before migrating; aborting.") from None
        for version, name, fn in pending:
            conn.execute("BEGIN IMMEDIATE")
            try:
                if conn.execute("SELECT 1 FROM schema_migrations WHERE version=?", (version,)).fetchone():
                    conn.execute("ROLLBACK")  # another worker got there first
                    continue
                fn(conn, classify)
                conn.execute("INSERT INTO schema_migrations(version,name,applied_at) VALUES(?,?,?)", (version, name, _now()))
                conn.execute("COMMIT")
                applied_now.append(version)
                log.info("Applied migration v%s (%s)", version, name)
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        return applied_now
    finally:
        conn.close()
    # WAL is enabled by the caller after migration (separate connection)
