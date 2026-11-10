"""Verified student identity via email one-time codes."""
import unittest

from cybershield.auth import AuthError, canonical_email

from .base import AppTestCase

ALLOWED = ("binghamuni.edu.ng",)


class CanonicalEmail(unittest.TestCase):
    def test_accepts_campus_addresses_and_subdomains(self):
        self.assertEqual(canonical_email("Student@BinghamUni.edu.ng", ALLOWED), ("student@binghamuni.edu.ng", "binghamuni.edu.ng"))
        self.assertEqual(canonical_email("a@students.binghamuni.edu.ng", ALLOWED)[1], "students.binghamuni.edu.ng")

    def test_plus_aliases_collapse(self):
        self.assertEqual(canonical_email("sam+one@binghamuni.edu.ng", ALLOWED)[0], canonical_email("sam+two@binghamuni.edu.ng", ALLOWED)[0])

    def test_rejects_other_domains_and_lookalikes(self):
        for bad in ("a@gmail.com", "a@binghamuni.edu.ng.evil.com", "a@evilbinghamuni.edu.ng", "a@binghamuni.com",
                    "no-at-sign", "", "a@@binghamuni.edu.ng", "+x@binghamuni.edu.ng", "a b@binghamuni.edu.ng", None, 5):
            with self.assertRaises(AuthError, msg=bad):
                canonical_email(bad, ALLOWED)


class AuthFlow(AppTestCase):
    def request_code(self, c, email, tok=None):
        return c.post("/api/auth/request-code", json={"email": email}, headers={"X-CSRF-Token": tok or self.csrf(c)})

    def test_full_flow_sets_verified_session(self):
        c, tok = self.login("carol")
        s = c.get("/api/session").json
        self.assertTrue(s["verified"])
        self.assertNotEqual(tok, "")
        self.assertEqual(self.client.get("/api/session").json["verified"], False)  # other browsers unaffected

    def test_csrf_token_rotates_on_login(self):
        c = self.app.test_client()
        before = self.csrf(c)
        self.request_code(c, "dave@binghamuni.edu.ng", before)
        code = self.mailer.outbox[-1][1]
        r = c.post("/api/auth/verify", json={"email": "dave@binghamuni.edu.ng", "code": code}, headers={"X-CSRF-Token": before})
        self.assertNotEqual(r.json["csrf_token"], before)
        # the old token no longer works (session fixation defence)
        r2 = c.post("/api/reports", json={"url": "https://x.example.org", "description": "some long text", "category": "Other"}, headers={"X-CSRF-Token": before})
        self.assertEqual(r2.status_code, 403)

    def test_non_campus_email_rejected(self):
        c = self.app.test_client()
        r = self.request_code(c, "someone@gmail.com")
        self.assertEqual((r.status_code, r.json["code"]), (400, "email_domain_not_allowed"))
        self.assertEqual(self.mailer.outbox, [])

    def test_wrong_code_expires_after_max_attempts(self):
        c = self.app.test_client()
        tok = self.csrf(c)
        self.request_code(c, "erin@binghamuni.edu.ng", tok)
        real = self.mailer.outbox[-1][1]
        wrong = "000000" if real != "000000" else "111111"
        for _ in range(5):
            r = c.post("/api/auth/verify", json={"email": "erin@binghamuni.edu.ng", "code": wrong}, headers={"X-CSRF-Token": tok})
            self.assertEqual((r.status_code, r.json["code"]), (400, "invalid_code"))
        r = c.post("/api/auth/verify", json={"email": "erin@binghamuni.edu.ng", "code": real}, headers={"X-CSRF-Token": tok})
        self.assertEqual(r.status_code, 400)  # locked out even with the right code; must request a new one

    def test_code_is_single_use_and_format_checked(self):
        c = self.app.test_client()
        tok = self.csrf(c)
        self.request_code(c, "fay@binghamuni.edu.ng", tok)
        code = self.mailer.outbox[-1][1]
        for junk in ("abc", "12345", "1234567", "", None, "12 456"):
            r = c.post("/api/auth/verify", json={"email": "fay@binghamuni.edu.ng", "code": junk}, headers={"X-CSRF-Token": tok})
            self.assertEqual(r.status_code, 400)
        ok = c.post("/api/auth/verify", json={"email": "fay@binghamuni.edu.ng", "code": code}, headers={"X-CSRF-Token": tok})
        self.assertEqual(ok.status_code, 200)
        again = self.app.test_client()
        r = again.post("/api/auth/verify", json={"email": "fay@binghamuni.edu.ng", "code": code}, headers={"X-CSRF-Token": self.csrf(again)})
        self.assertEqual(r.status_code, 400)

    def test_expired_code(self):
        c = self.app.test_client()
        tok = self.csrf(c)
        self.request_code(c, "gus@binghamuni.edu.ng", tok)
        code = self.mailer.outbox[-1][1]
        conn = self.svc.db.connect()
        conn.execute("UPDATE auth_codes SET expires_at='2000-01-01T00:00:00+00:00'")
        conn.close()
        r = c.post("/api/auth/verify", json={"email": "gus@binghamuni.edu.ng", "code": code}, headers={"X-CSRF-Token": tok})
        self.assertEqual(r.status_code, 400)

    def test_resend_cooldown(self):
        c = self.app.test_client()
        tok = self.csrf(c)
        self.assertEqual(self.request_code(c, "hal@binghamuni.edu.ng", tok).status_code, 202)
        r = self.request_code(c, "hal@binghamuni.edu.ng", tok)
        self.assertEqual((r.status_code, r.json["code"]), (429, "code_recently_sent"))

    def test_codes_and_addresses_are_not_stored_in_clear(self):
        self.login("ivy")
        conn = self.svc.db.connect()
        dump = " ".join(str(tuple(r)) for t in ("users", "auth_codes") for r in conn.execute(f"SELECT * FROM {t}"))
        conn.close()
        self.assertNotIn("ivy", dump)
        self.assertNotIn(self.mailer.outbox[-1][1], dump)

    def test_logout(self):
        c, tok = self.login("jo")
        r = c.post("/api/auth/logout", headers={"X-CSRF-Token": tok})
        self.assertEqual(r.status_code, 200)
        self.assertFalse(c.get("/api/session").json["verified"])

    def test_requires_csrf_and_json(self):
        c = self.app.test_client()
        self.assertEqual(c.post("/api/auth/request-code", json={"email": "a@binghamuni.edu.ng"}).status_code, 403)
        tok = self.csrf(c)
        r = c.post("/api/auth/request-code", data="email=a@binghamuni.edu.ng", headers={"X-CSRF-Token": tok})
        self.assertEqual(r.status_code, 415)

    def test_deleted_user_session_falls_back_to_anonymous(self):
        c, tok = self.login("kim")
        conn = self.svc.db.connect()
        conn.execute("DELETE FROM users")
        conn.close()
        self.assertFalse(c.get("/api/session").json["verified"])


if __name__ == "__main__":
    unittest.main()
