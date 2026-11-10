"""Database path resolution, startup checks, error handling, and persistence across application restarts."""
import os
import shutil
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from unittest import mock

from cybershield import create_app, load_settings
from cybershield.auth import MemoryMailer
from cybershield.config import ConfigError, resolve_database_path
from cybershield.db import Database

from .base import HIGH_LIMITS

IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
CAMPUS = "binghamuni.edu.ng"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="cs-db-"))
        self.cwd = os.getcwd()
        self.addCleanup(os.chdir, self.cwd)
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.mailer = MemoryMailer()

    def settings(self, path, **kw):
        s = load_settings({"APP_ENV": "testing", "SECRET_KEY": "k" * 48, "DATABASE_PATH": path})
        return replace(s, rate_limits=dict(HIGH_LIMITS), mail_backend="smtp", **kw)

    def app(self, path, **kw):
        return create_app(self.settings(path, **kw), mailer=self.mailer)


class PathResolution(Base):
    def test_absolute_path_is_kept(self):
        p = os.path.join(self.tmp, "a", "x.db")
        self.assertEqual(resolve_database_path(p, root="/elsewhere"), p)

    def test_relative_path_is_anchored_to_the_project_not_the_working_directory(self):
        root, cwd = os.path.join(self.tmp, "proj"), os.path.join(self.tmp, "somewhere-else")
        os.makedirs(root), os.makedirs(cwd)
        got = resolve_database_path("./data/x.db", root=root, cwd=cwd)
        self.assertEqual(got, os.path.join(root, "data", "x.db"))
        self.assertTrue(os.path.isabs(got))

    def test_same_answer_regardless_of_cwd(self):
        root = os.path.join(self.tmp, "proj")
        os.makedirs(root)
        a, b = os.path.join(self.tmp, "a"), os.path.join(self.tmp, "b")
        os.makedirs(a), os.makedirs(b)
        self.assertEqual(resolve_database_path("db/x.db", root=root, cwd=a), resolve_database_path("db/x.db", root=root, cwd=b))

    def test_an_existing_database_from_the_old_cwd_relative_setup_is_never_abandoned(self):
        root, cwd = os.path.join(self.tmp, "proj"), os.path.join(self.tmp, "launch-dir")
        os.makedirs(root), os.makedirs(cwd)
        old = os.path.join(cwd, "cybershield.db")
        open(old, "w").close()
        self.assertEqual(resolve_database_path("./cybershield.db", root=root, cwd=cwd), old)
        open(os.path.join(root, "cybershield.db"), "w").close()  # once the project-relative file exists it wins
        self.assertEqual(resolve_database_path("./cybershield.db", root=root, cwd=cwd), os.path.join(root, "cybershield.db"))

    def test_default_location_is_a_stable_data_directory_and_keeps_an_existing_legacy_file(self):
        root = os.path.join(self.tmp, "proj")
        os.makedirs(root)
        self.assertEqual(resolve_database_path("", root=root), os.path.join(root, "data", "cybershield.db"))
        legacy = os.path.join(root, "cybershield.db")
        open(legacy, "w").close()
        self.assertEqual(resolve_database_path("", root=root), legacy)  # not a new database

    def test_home_expansion_quotes_and_unsupported_values(self):
        with mock.patch.dict(os.environ, {"HOME": self.tmp, "USERPROFILE": self.tmp}):
            self.assertEqual(resolve_database_path("~/cs.db", root="/x"), os.path.join(self.tmp, "cs.db"))
        self.assertEqual(resolve_database_path('"%s"' % os.path.join(self.tmp, "q.db"), root="/x"), os.path.join(self.tmp, "q.db"))
        with self.assertRaises(ConfigError):
            resolve_database_path(":memory:")

    def test_settings_always_hold_an_absolute_normalised_path(self):
        for raw in ("", "x.db", "./sub/../x.db", os.path.join(self.tmp, "..", os.path.basename(self.tmp), "y.db")):
            p = load_settings({"DATABASE_PATH": raw}).database_path
            self.assertTrue(os.path.isabs(p), raw)
            self.assertEqual(p, os.path.normpath(p))
        self.assertTrue(load_settings({"DATABASE_URL": "sqlite:///rel/z.db"}).database_path.endswith(os.path.join("rel", "z.db")))


class StartupAndDirectory(Base):
    def test_missing_nested_directories_are_created(self):
        path = os.path.join(self.tmp, "does", "not", "exist", "cybershield.db")
        self.assertFalse(os.path.exists(os.path.dirname(path)))
        app = self.app(path)
        self.assertTrue(os.path.isfile(path))
        self.assertEqual(app.test_client().get("/api/reports").status_code, 200)

    def test_database_connects_and_accepts_writes(self):
        path = os.path.join(self.tmp, "w.db")
        app = self.app(path)
        c = app.test_client()
        tok = c.get("/api/session").json["csrf_token"]
        r = c.post("/api/reports", json={"url": "https://x.example.org/a", "description": "connectivity check text", "category": "Other"}, headers={"X-CSRF-Token": tok})
        self.assertEqual(r.status_code, 201)
        self.assertEqual(c.get("/api/reports").json["total_reports"], 1)

    def test_the_path_the_app_reports_is_the_path_everything_uses(self):
        path = os.path.join(self.tmp, "same.db")
        app = self.app(path)
        svc = app.extensions["cybershield"]
        self.assertEqual(svc.db.path, path)
        seen = []
        real = sqlite3.connect

        def spy(target, *a, **kw):
            seen.append(target)
            return real(target, *a, **kw)
        with mock.patch("cybershield.db.sqlite3.connect", spy):
            c = app.test_client()
            c.get("/api/reports")
            c.get("/api/session")
            app2 = self.app(path)  # a restart runs preflight + migrations + wal against the same file
            app2.test_client().get("/api/reports")
        self.assertTrue(seen)
        resolved = set()
        for t in seen:
            resolved.add(os.path.realpath(t[len("file://"):].split("?")[0]) if str(t).startswith("file:") else os.path.realpath(t))
        self.assertEqual(resolved, {os.path.realpath(path)})  # one file, from startup to request
        self.assertEqual([f for f in os.listdir(self.tmp) if f.endswith(".db")], ["same.db"])  # no stray second database

    def test_regression_working_directory_change_after_startup(self):
        """The reported failure: relative path + different cwd at request time => 'unable to open database file'."""
        a, b = os.path.join(self.tmp, "A"), os.path.join(self.tmp, "B")
        os.makedirs(a), os.makedirs(b)
        os.chdir(a)
        s = replace(self.settings("unused"), database_path="data/cybershield.db")  # an unresolved relative path, as before
        app = create_app(s, mailer=self.mailer)
        c = app.test_client()
        self.assertEqual(c.get("/api/reports").status_code, 200)
        os.chdir(b)  # anything that moves the process elsewhere
        for path in ("/api/reports", "/api/session"):
            self.assertEqual(c.get(path).status_code, 200, path)
        self.assertEqual(os.listdir(b), [])  # nothing was created in the new directory
        self.assertTrue(os.path.isfile(os.path.join(a, "data", "cybershield.db")))

    def test_database_object_pins_its_path_at_construction(self):
        a, b = os.path.join(self.tmp, "A"), os.path.join(self.tmp, "B")
        os.makedirs(a), os.makedirs(b)
        os.chdir(a)
        db = Database("rel/x.db")
        os.chdir(b)
        self.assertEqual(db.path, os.path.join(a, "rel", "x.db"))

    def test_no_new_database_is_created_on_restart(self):
        path = os.path.join(self.tmp, "keep.db")
        self.app(path)
        before = os.stat(path)
        self.app(path)
        after = os.stat(path)
        self.assertEqual(before.st_ino, after.st_ino)  # the same file, not replaced
        self.assertEqual([f for f in os.listdir(self.tmp) if ".bak-" in f], [])  # nothing to back up on a current schema

    def test_connections_are_closed_after_each_request(self):
        path = os.path.join(self.tmp, "close.db")
        app = self.app(path)
        opened = []
        real = Database.connect

        def tracking(self_, create=False):
            conn = real(self_, create)
            opened.append(conn)
            return conn
        with mock.patch.object(Database, "connect", tracking):
            c = app.test_client()
            for _ in range(15):
                c.get("/api/reports")
                c.get("/api/session")
        self.assertGreaterEqual(len(opened), 15)
        for conn in opened:
            with self.assertRaises(sqlite3.ProgrammingError):
                conn.execute("SELECT 1")  # closed


class PreflightFailures(Base):
    def test_parent_is_a_file(self):
        blocker = os.path.join(self.tmp, "blocker")
        open(blocker, "w").close()
        with self.assertRaises(ConfigError) as cm:
            self.app(os.path.join(blocker, "x.db"))
        self.assertIn("database folder", str(cm.exception))

    def test_path_is_a_directory(self):
        d = os.path.join(self.tmp, "adir.db")
        os.makedirs(d)
        with self.assertRaises(ConfigError) as cm:
            self.app(d)
        self.assertIn("is a folder", str(cm.exception))

    @unittest.skipIf(IS_ROOT or os.name == "nt", "permission bits are not enforced for root / on Windows")
    def test_unwritable_directory_is_reported_before_serving(self):
        d = os.path.join(self.tmp, "ro")
        os.makedirs(d)
        os.chmod(d, 0o555)
        self.addCleanup(os.chmod, d, 0o755)
        with self.assertRaises(ConfigError) as cm:
            self.app(os.path.join(d, "x.db"))
        self.assertIn("not writable", str(cm.exception))

    @unittest.skipIf(IS_ROOT or os.name == "nt", "permission bits are not enforced for root / on Windows")
    def test_unreadable_or_readonly_database_file_is_reported(self):
        path = os.path.join(self.tmp, "locked.db")
        self.app(path)
        os.chmod(path, 0o444)
        self.addCleanup(os.chmod, path, 0o644)
        with self.assertRaises(ConfigError) as cm:
            self.app(path)
        self.assertIn("cannot read and write", str(cm.exception))


class RequestTimeErrors(Base):
    def test_database_file_disappearing_never_creates_a_new_empty_database(self):
        path = os.path.join(self.tmp, "gone.db")
        app = self.app(path)
        c = app.test_client()
        for suffix in ("", "-wal", "-shm"):
            if os.path.exists(path + suffix):
                os.remove(path + suffix)
        with self.assertLogs("cybershield.db", "ERROR") as logs:
            r = c.get("/api/reports")
        self.assertEqual((r.status_code, r.json["code"]), (503, "database_unavailable"))
        self.assertFalse(os.path.exists(path))  # mode=rw: no silent empty replacement database
        body = r.get_data(as_text=True)
        self.assertNotIn(self.tmp, body)  # no filesystem paths in the public response
        self.assertNotIn("unable to open", body)
        self.assertIn(path, " ".join(logs.output))  # but the operator's log names the real file
        self.assertEqual(r.headers["Retry-After"], "5")

    def test_operational_error_on_connect_is_generic_for_clients_detailed_in_logs(self):
        app = self.app(os.path.join(self.tmp, "e.db"))
        c = app.test_client()
        with mock.patch.object(Database, "connect", side_effect=sqlite3.OperationalError("unable to open database file")):
            with self.assertLogs("cybershield.db", "ERROR") as logs:
                r = c.get("/api/reports")
        self.assertEqual((r.status_code, r.json["code"]), (503, "database_unavailable"))
        self.assertNotIn("unable to open", r.get_data(as_text=True))
        self.assertIn("unable to open database file", " ".join(logs.output))

    def test_sqlite_error_during_a_query_is_logged_not_exposed(self):
        app = self.app(os.path.join(self.tmp, "q.db"))
        conn = app.extensions["cybershield"].db.connect()
        conn.execute("DROP TABLE votes")  # simulate a damaged database
        conn.close()
        c = app.test_client()
        with self.assertLogs("cybershield", "ERROR") as logs:
            r = c.get("/api/reports")
        self.assertEqual((r.status_code, r.json["code"]), (503, "database_unavailable"))
        self.assertNotIn("votes", r.get_data(as_text=True))
        self.assertIn("no such table", " ".join(logs.output))
        self.assertEqual(c.get("/api/health").status_code, 200)  # the app itself keeps running


class PersistenceAcrossRestarts(Base):
    def login(self, app, name):
        c = app.test_client()
        email = f"{name}@{CAMPUS}"
        tok = c.get("/api/session").json["csrf_token"]
        self.assertEqual(c.post("/api/auth/request-code", json={"email": email}, headers={"X-CSRF-Token": tok}).status_code, 202)
        code = self.mailer.outbox[-1][1]
        r = c.post("/api/auth/verify", json={"email": email, "code": code}, headers={"X-CSRF-Token": tok})
        self.assertEqual(r.status_code, 200, r.json)
        return c, r.json["csrf_token"]

    def test_reports_votes_students_and_codes_survive_restarts(self):
        path = os.path.join(self.tmp, "persist.db")
        app1 = self.app(path)
        c1, tok1 = self.login(app1, "alice")
        url = {"url": "https://billnova.online/fg50k", "description": "scam text from sms", "category": "Fake giveaway"}
        rep = c1.post("/api/reports", json=url, headers={"X-CSRF-Token": tok1}).json["report"]
        c1.post(f"/api/reports/{rep['id']}/vote", json={"value": 1}, headers={"X-CSRF-Token": tok1})
        anon = app1.test_client()
        atok = anon.get("/api/session").json["csrf_token"]
        anon.post(f"/api/reports/{rep['id']}/vote", json={"value": -1}, headers={"X-CSRF-Token": atok})
        # a code requested just before the restart
        pending = app1.test_client()
        ptok = pending.get("/api/session").json["csrf_token"]
        pending.post("/api/auth/request-code", json={"email": f"bob@{CAMPUS}"}, headers={"X-CSRF-Token": ptok})
        bob_code = self.mailer.outbox[-1][1]
        inode = os.stat(path).st_ino

        for restart in (1, 2):
            app2 = self.app(path)  # "restart": a brand new application on the same file
            self.assertEqual(os.stat(path).st_ino, inode)
            c2 = app2.test_client()
            data = c2.get("/api/reports").json
            self.assertEqual(data["total_reports"], 1, restart)
            r = data["reports"][0]
            self.assertEqual((r["id"], r["url"], r["description"], r["category"]), (rep["id"], "https://billnova.online/fg50k", "scam text from sms", "Fake giveaway"))
            self.assertEqual((r["upvotes"], r["downvotes"], r["verified_reporters"], r["report_count"]), (1, 1, 1, 1), restart)
            self.assertEqual(c2.get("/api/session").status_code, 200)
            conn = app2.extensions["cybershield"].db.connect()
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM schema_migrations").fetchone()[0], 2)
            conn.close()

        # the code requested before the restart still verifies afterwards (hashes + pepper persisted)
        tok = pending.get("/api/session").json["csrf_token"]
        r = pending.post("/api/auth/verify", json={"email": f"bob@{CAMPUS}", "code": bob_code}, headers={"X-CSRF-Token": tok})
        self.assertEqual(r.status_code, 200)  # the cookie session also survives because SECRET_KEY is unchanged
        # alice signs in again on the new process: same student identity, no duplicate account
        app3 = self.app(path)
        c3, tok3 = self.login(app3, "alice")
        rr = c3.post("/api/reports", json=url, headers={"X-CSRF-Token": tok3})
        self.assertEqual(rr.status_code, 409)  # recognised as the same verified student: cannot double-report
        conn = app3.extensions["cybershield"].db.connect()
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0], 2)  # alice + bob only
        conn.close()

    def test_email_verification_routes_work_after_a_restart(self):
        path = os.path.join(self.tmp, "verify.db")
        self.app(path)
        app = self.app(path)
        c, tok = self.login(app, "carol")
        self.assertTrue(c.get("/api/session").json["verified"])
        self.assertEqual(app.test_client().get("/api/reports").status_code, 200)

    def test_restart_with_a_different_working_directory_finds_the_same_data(self):
        a, b = os.path.join(self.tmp, "A"), os.path.join(self.tmp, "B")
        os.makedirs(a), os.makedirs(b)
        path = os.path.join(self.tmp, "stable", "cs.db")
        app1 = self.app(path)
        c = app1.test_client()
        tok = c.get("/api/session").json["csrf_token"]
        c.post("/api/reports", json={"url": "https://x.example.org/p", "description": "persisting report", "category": "Other"}, headers={"X-CSRF-Token": tok})
        os.chdir(a)
        self.assertEqual(self.app(path).test_client().get("/api/reports").json["total_reports"], 1)
        os.chdir(b)
        self.assertEqual(self.app(path).test_client().get("/api/reports").json["total_reports"], 1)


class DoctorDatabase(Base):
    def test_doctor_reports_the_resolved_path_and_counts(self):
        import io
        from cybershield import doctor
        path = os.path.join(self.tmp, "doc", "cs.db")
        self.app(path)
        buf = io.StringIO()
        doctor.run([], env={"APP_ENV": "testing", "DATABASE_PATH": path}, out=buf)
        out = buf.getvalue()
        self.assertIn(path, out)
        self.assertIn("open + write:    OK", out)
        self.assertIn("reports=0", out)


if __name__ == "__main__":
    unittest.main()
