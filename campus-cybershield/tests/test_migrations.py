"""Upgrading a database created by the ORIGINAL app.py must keep every report and vote."""
import glob
import os
import shutil
import sqlite3
import tempfile
import unittest

from cybershield import create_app, load_settings
from cybershield.auth import MemoryMailer
from cybershield.db import Database
from cybershield.migrations import LATEST, current_version, migrate

# exact schema from the original MVP's init_db()
LEGACY_SCHEMA = """
CREATE TABLE reports(id INTEGER PRIMARY KEY AUTOINCREMENT,url TEXT NOT NULL,description TEXT NOT NULL,category TEXT NOT NULL,created_at TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'Community reported');
CREATE TABLE votes(report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,voter_id TEXT NOT NULL,value INTEGER NOT NULL CHECK(value IN(-1,1)),created_at TEXT NOT NULL,PRIMARY KEY(report_id,voter_id));
CREATE INDEX idx_reports_created ON reports(created_at DESC);
"""

LEGACY_REPORTS = [
    (1, "https://billnova.online/fg50k", "Got an SMS about a grant", "Fake giveaway", "2026-10-01T10:00:00+00:00"),
    (2, "https://example.org/page", "Looks odd to me, asked for password", "Phishing", "2026-10-02T10:00:00+00:00"),
    (3, "https://BillNova.online/fg50k/?utm_source=sms", "Same grant scam again", "Fake giveaway", "2026-10-03T10:00:00+00:00"),  # duplicate of #1
    (4, "http://203.0.113.5/login", "Raw IP login page", "Phishing", "2026-10-04T10:00:00+00:00"),
]
LEGACY_VOTES = [(1, "voterA", 1), (1, "voterB", -1), (2, "voterA", 1), (3, "voterA", 1), (3, "voterC", 1)]


def make_legacy(path):
    conn = sqlite3.connect(path)
    conn.executescript(LEGACY_SCHEMA)
    for r in LEGACY_REPORTS:
        conn.execute("INSERT INTO reports(id,url,description,category,created_at) VALUES(?,?,?,?,?)", r)
    for rid, voter, value in LEGACY_VOTES:
        conn.execute("INSERT INTO votes VALUES(?,?,?,?)", (rid, voter, value, "2026-10-05T00:00:00+00:00"))
    conn.commit()
    conn.close()


class LegacyUpgrade(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.path = os.path.join(self.tmp, "legacy.db")
        make_legacy(self.path)
        self.db = Database(self.path)

    def rows(self, sql, *args):
        conn = self.db.connect()
        try:
            return [dict(r) for r in conn.execute(sql, args)]
        finally:
            conn.close()

    def test_nothing_is_lost_and_duplicates_are_merged_as_evidence(self):
        applied = migrate(self.db, classify=lambda url: "billnova" in url or "203.0.113" in url)
        self.assertEqual(applied, [2])  # v1 was stamped, not re-run
        reports = self.rows("SELECT * FROM reports ORDER BY id")
        self.assertEqual([r["id"] for r in reports], [1, 2, 4])  # #3 merged into #1
        # every original description survives, as evidence
        texts = {r["description"] for r in self.rows("SELECT description FROM report_evidence")}
        self.assertEqual(texts, {r[2] for r in LEGACY_REPORTS})
        ev = self.rows("SELECT report_id, COUNT(*) n FROM report_evidence GROUP BY report_id ORDER BY report_id")
        self.assertEqual({e["report_id"]: e["n"] for e in ev}, {1: 2, 2: 1, 4: 1})
        # original columns untouched
        r1 = reports[0]
        self.assertEqual((r1["url"], r1["description"], r1["category"], r1["created_at"]),
                         (LEGACY_REPORTS[0][1], LEGACY_REPORTS[0][2], LEGACY_REPORTS[0][3], LEGACY_REPORTS[0][4]))

    def test_votes_preserved_unique_voters_and_moved_from_merged_report(self):
        migrate(self.db)
        votes = self.rows("SELECT report_id, voter_id, value, verified FROM votes ORDER BY report_id, voter_id")
        got = {(v["report_id"], v["voter_id"]): v["value"] for v in votes}
        # voterA voted on #1 and on its duplicate #3 -> still one vote; voterC's vote moved over
        self.assertEqual(got, {(1, "a:voterA"): 1, (1, "a:voterB"): -1, (1, "a:voterC"): 1, (2, "a:voterA"): 1})
        self.assertTrue(all(v["verified"] == 0 for v in votes))  # legacy votes are anonymous => low confidence

    def test_statuses_and_classification(self):
        migrate(self.db, classify=lambda url: "billnova" in url)
        st = {r["id"]: r["status"] for r in self.rows("SELECT id, status FROM reports")}
        self.assertEqual(st[1], "Suspicious (Pending Verification)")
        self.assertEqual(st[2], "Community Reported - Unverified")
        self.assertNotIn("Community reported", st.values())
        # never auto-confirmed by migration
        self.assertNotIn("Confirmed Phishing", st.values())

    def test_normalised_columns_and_unique_index(self):
        migrate(self.db)
        r = self.rows("SELECT normalized_url, host, registrable_domain FROM reports WHERE id=1")[0]
        self.assertEqual(r, {"normalized_url": "https://billnova.online/fg50k", "host": "billnova.online", "registrable_domain": "billnova.online"})
        conn = self.db.connect()
        with self.assertRaises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO reports(url,description,category,created_at,normalized_url) VALUES('x','d','c','t','https://billnova.online/fg50k')")
        conn.close()

    def test_legacy_evidence_cannot_count_as_verified(self):
        migrate(self.db)
        self.assertEqual(self.rows("SELECT COUNT(*) n FROM report_evidence WHERE verified=1")[0]["n"], 0)
        self.assertEqual(self.rows("SELECT COUNT(DISTINCT user_id) n FROM report_evidence")[0]["n"], 0)

    def test_idempotent_and_versioned(self):
        migrate(self.db)
        before = self.rows("SELECT * FROM reports ORDER BY id")
        self.assertEqual(migrate(self.db), [])
        self.assertEqual(self.rows("SELECT * FROM reports ORDER BY id"), before)
        conn = self.db.connect()
        self.assertEqual(current_version(conn), LATEST)
        conn.close()
        self.assertEqual([r["version"] for r in self.rows("SELECT version FROM schema_migrations ORDER BY version")], [1, 2])

    def test_backup_is_written_before_upgrading_existing_data(self):
        migrate(self.db)
        backups = glob.glob(self.path + ".bak-*")
        self.assertEqual(len(backups), 1)
        b = sqlite3.connect(backups[0])
        self.assertEqual(b.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 4)  # the ORIGINAL, pre-merge data
        self.assertNotIn("normalized_url", [r[1] for r in b.execute("PRAGMA table_info(reports)")])
        b.close()

    def test_backup_can_be_disabled_and_fresh_database_needs_none(self):
        migrate(self.db, backup=False)
        self.assertEqual(glob.glob(self.path + ".bak-*"), [])
        fresh = Database(os.path.join(self.tmp, "fresh.db"))
        self.assertEqual(migrate(fresh), [1, 2])
        self.assertEqual(glob.glob(os.path.join(self.tmp, "fresh.db.bak-*")), [])

    def test_failed_migration_rolls_back_completely(self):
        from cybershield import migrations
        original = migrations.MIGRATIONS
        def broken(conn, classify=None):
            migrations._m2_community(conn, classify)
            raise RuntimeError("simulated crash after the work was done")
        migrations.MIGRATIONS = [original[0], (2, "community_v2", broken)]
        try:
            with self.assertRaises(RuntimeError):
                migrate(self.db, backup=False)
        finally:
            migrations.MIGRATIONS = original
        conn = self.db.connect()
        cols = {r[1] for r in conn.execute("PRAGMA table_info(reports)")}
        n = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
        conn.close()
        self.assertNotIn("normalized_url", cols)  # schema change undone
        self.assertEqual(n, 4)                    # data untouched
        self.assertEqual(migrate(self.db, backup=False), [2])  # and a retry succeeds

    def test_concurrent_startups_do_not_double_apply(self):
        import threading
        results = []
        errors = []
        def run():
            try:
                results.append(migrate(Database(self.path), backup=False))
            except Exception as exc:  # pragma: no cover
                errors.append(exc)
        threads = [threading.Thread(target=run) for _ in range(4)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(errors, [])
        self.assertEqual(sum(1 for r in results if r == [2]), 1)
        self.assertEqual(len(self.rows("SELECT * FROM reports")), 3)

    def test_app_boots_on_legacy_database_and_serves_old_fields(self):
        settings = load_settings({"APP_ENV": "testing", "SECRET_KEY": "k" * 40, "DATABASE_PATH": self.path},
                                 mail_backend="console")
        app = create_app(settings, mailer=MemoryMailer())
        c = app.test_client()
        data = c.get("/api/reports").json
        self.assertEqual(data["total_reports"], 3)
        first = next(r for r in data["reports"] if r["id"] == 1)
        for key in ("id", "url", "description", "category", "created_at", "status", "upvotes", "downvotes"):
            self.assertIn(key, first)
        self.assertEqual((first["upvotes"], first["downvotes"]), (2, 1))
        self.assertEqual(first["report_count"], 2)
        # the legacy report is visible to scans of the same URL (and its tracking-param variants)
        scan = c.post("/api/analyze", json={"url": "billnova.online/fg50k?utm_medium=x"}).json
        self.assertEqual(scan["community"]["report_count"], 2)
        # the legacy anonymous voter cannot vote twice on a report after the upgrade
        # (voter ids were namespaced, not duplicated); a fresh session is a new, anonymous voter
        tok = c.get("/api/session").json["csrf_token"]
        r = c.post("/api/reports/1/vote", json={"value": 1}, headers={"X-CSRF-Token": tok})
        self.assertEqual(r.status_code, 200)


if __name__ == "__main__":
    unittest.main()
