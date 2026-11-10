"""Real SMTP delivery: configuration, STARTTLS/SSL, every failure mode, and route behaviour.

Nothing here opens a real network connection: the SMTP transport is replaced with in-memory fakes. These tests prove
our code uses smtplib correctly and fails safely; they cannot prove that Gmail will accept your credentials.
"""
import contextlib
import io
import smtplib
import socket
import ssl
import unittest
from dataclasses import replace

from cybershield import create_app, load_settings
from cybershield.auth import AuthError, DisabledMailer, MemoryMailer, SmtpMailer, build_mailer
from cybershield.config import ConfigError

from .base import AppTestCase, HIGH_LIMITS

GMAIL = {"SMTP_HOST": "smtp.gmail.com", "SMTP_PORT": "587", "SMTP_USE_TLS": "true", "SMTP_USE_SSL": "false",
         "SMTP_USERNAME": "sender@gmail.com", "SMTP_PASSWORD": "abcd efgh ijkl mnop", "SMTP_FROM_EMAIL": "sender@gmail.com"}
PASSWORD = "abcdefghijklmnop"
TO = "student@binghamuni.edu.ng"


def env(**kw):
    return {"APP_ENV": "testing", **GMAIL, **kw}


class FakeSMTP:
    """Behaves like smtplib.SMTP / SMTP_SSL. Class attributes steer failures; `instances` records what happened."""

    instances: list = []
    on_init = on_starttls = on_login = on_send = None
    refused: dict = {}

    def __init__(self, host, port, timeout=None, context=None):
        if FakeSMTP.on_init:
            raise FakeSMTP.on_init
        self.host, self.port, self.timeout, self.context = host, port, timeout, context
        self.calls, self.sent, self.logged_in = [], [], None
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.calls.append("quit")
        return False

    def ehlo(self):
        self.calls.append("ehlo")

    def starttls(self, context=None):
        if FakeSMTP.on_starttls:
            raise FakeSMTP.on_starttls
        self.calls.append("starttls")
        self.tls_context = context

    def login(self, user, password):
        if FakeSMTP.on_login:
            raise FakeSMTP.on_login
        self.calls.append("login")
        self.logged_in = (user, password)

    def send_message(self, msg):
        if FakeSMTP.on_send:
            raise FakeSMTP.on_send
        self.calls.append("send")
        self.sent.append(msg)
        return dict(FakeSMTP.refused)


class FakeSSL(FakeSMTP):
    """Separate class so tests can tell which factory was used."""
    instances: list = []

    def __init__(self, host, port, timeout=None, context=None):
        super().__init__(host, port, timeout, context)
        FakeSSL.instances.append(self)


def reset():
    FakeSMTP.instances, FakeSSL.instances = [], []
    FakeSMTP.on_init = FakeSMTP.on_starttls = FakeSMTP.on_login = FakeSMTP.on_send = None
    FakeSMTP.refused = {}


def mailer(**kw):
    reset()
    return SmtpMailer(load_settings(env(**kw)), smtp_factory=FakeSMTP, smtp_ssl_factory=FakeSSL)


class SmtpConfiguration(unittest.TestCase):
    def test_gmail_settings_from_the_documented_example(self):
        s = load_settings(env())
        self.assertEqual((s.mail_backend, s.smtp_host, s.smtp_port, s.smtp_use_tls, s.smtp_use_ssl),
                         ("smtp", "smtp.gmail.com", 587, True, False))
        self.assertTrue(s.smtp_configured)
        self.assertEqual(s.smtp_password, PASSWORD)  # Google's display spaces are removed for Gmail only
        self.assertEqual(load_settings(env(SMTP_HOST="mail.example.org")).smtp_password, "abcd efgh ijkl mnop")

    def test_tls_and_ssl_cannot_both_be_enabled(self):
        with self.assertRaises(ConfigError) as cm:
            load_settings(env(SMTP_USE_TLS="true", SMTP_USE_SSL="true"))
        self.assertIn("cannot both be true", str(cm.exception))
        with self.assertRaises(ConfigError):
            load_settings(env(SMTP_USE_TLS="1", SMTP_USE_SSL="yes", SMTP_PORT="465"))

    def test_choosing_ssl_alone_turns_tls_off_and_defaults_to_port_465(self):
        e = {k: v for k, v in env(SMTP_USE_SSL="true").items() if k not in ("SMTP_USE_TLS", "SMTP_PORT")}
        s = load_settings(e)
        self.assertEqual((s.smtp_use_tls, s.smtp_use_ssl, s.smtp_port), (False, True, 465))
        s = load_settings(env(SMTP_USE_TLS="false", SMTP_USE_SSL="true", SMTP_PORT="465"))
        self.assertEqual((s.smtp_use_tls, s.smtp_use_ssl, s.smtp_port), (False, True, 465))

    def test_credentials_are_never_sent_unencrypted(self):
        with self.assertRaises(ConfigError):
            load_settings(env(SMTP_USE_TLS="false", SMTP_USE_SSL="false"))
        e = {k: v for k, v in env(SMTP_USE_TLS="false", SMTP_USE_SSL="false").items() if k not in ("SMTP_USERNAME", "SMTP_PASSWORD")}
        self.assertEqual(load_settings(e).smtp_use_tls, False)  # an unauthenticated local relay is allowed

    def test_backend_is_explicit_never_a_silent_fallback(self):
        self.assertEqual(load_settings({"APP_ENV": "testing"}).mail_backend, "disabled")
        self.assertEqual(load_settings(env()).mail_backend, "smtp")
        self.assertEqual(load_settings(env(MAIL_BACKEND="disabled")).mail_backend, "disabled")
        with self.assertRaises(ConfigError) as cm:
            load_settings({"APP_ENV": "testing", "MAIL_BACKEND": "console"})
        self.assertIn("never printed", str(cm.exception))
        with self.assertRaises(ConfigError):
            load_settings({"APP_ENV": "testing", "MAIL_BACKEND": "pigeon"})
        with self.assertRaises(ConfigError):
            load_settings({"APP_ENV": "production", "SECRET_KEY": "p" * 40, "MAIL_BACKEND": "console"})

    def test_missing_pieces_are_reported_by_name_not_value(self):
        s = load_settings(env(SMTP_FROM_EMAIL=""))
        self.assertFalse(s.smtp_configured)
        self.assertEqual(s.smtp_problems(), ["SMTP_FROM_EMAIL"])
        s = load_settings(env(SMTP_PASSWORD=""))
        self.assertTrue(any("SMTP_USERNAME and SMTP_PASSWORD" in p for p in s.smtp_problems()))
        blank = load_settings({"APP_ENV": "testing", "SMTP_HOST": "smtp.gmail.com", "SMTP_FROM_EMAIL": "a@gmail.com"})
        self.assertFalse(blank.smtp_configured)  # Gmail without credentials can never work, so it is reported as missing
        self.assertTrue(any("Gmail" in p for p in blank.smtp_problems()))
        self.assertNotIn(PASSWORD, repr(load_settings(env())))

    def test_previous_variable_names_still_work(self):
        legacy = {"APP_ENV": "testing", "SMTP_HOST": "smtp.example.org", "SMTP_USER": "u", "SMTP_PASSWORD": "p",
                  "SMTP_FROM": "noreply@example.org", "SMTP_STARTTLS": "true"}
        s = load_settings(legacy)
        self.assertEqual((s.smtp_username, s.smtp_from_email, s.smtp_use_tls), ("u", "noreply@example.org", True))

    def test_env_example_has_the_documented_smtp_block(self):
        import os
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env.example")
        with open(path) as fh:
            lines = fh.read().splitlines()
        for want in ("SMTP_HOST=smtp.gmail.com", "SMTP_PORT=587", "SMTP_USE_TLS=true", "SMTP_USE_SSL=false",
                     "SMTP_USERNAME=", "SMTP_PASSWORD=", "SMTP_FROM_EMAIL="):
            self.assertIn(want, lines)


class SmtpDelivery(unittest.TestCase):
    def test_starttls_on_587_logs_in_and_sends(self):
        m = mailer()
        m.send_code(TO, "482913", 10)
        self.assertEqual((len(FakeSMTP.instances), len(FakeSSL.instances)), (1, 0))
        srv = FakeSMTP.instances[0]
        self.assertEqual((srv.host, srv.port, srv.timeout), ("smtp.gmail.com", 587, 15.0))
        self.assertEqual(srv.calls, ["ehlo", "starttls", "ehlo", "login", "send", "quit"])  # TLS before login
        self.assertEqual(srv.logged_in, ("sender@gmail.com", PASSWORD))
        self.assertIsInstance(srv.tls_context, ssl.SSLContext)
        self.assertEqual(srv.tls_context.verify_mode, ssl.CERT_REQUIRED)  # certificates are verified
        msg = srv.sent[0]
        self.assertEqual(msg["To"], TO)
        self.assertIn("sender@gmail.com", msg["From"])
        self.assertTrue(msg["Subject"] and msg["Date"] and msg["Message-ID"].endswith("@gmail.com>"))
        self.assertIn("482913", msg.get_content())

    def test_implicit_ssl_on_465(self):
        m = mailer(SMTP_PORT="465", SMTP_USE_TLS="false", SMTP_USE_SSL="true")
        m.send_code(TO, "111222", 10)
        self.assertEqual((len(FakeSMTP.instances) - len(FakeSSL.instances), len(FakeSSL.instances)), (0, 1))
        srv = FakeSSL.instances[0]
        self.assertEqual(srv.port, 465)
        self.assertIsInstance(srv.context, ssl.SSLContext)
        self.assertNotIn("starttls", srv.calls)  # never both
        self.assertEqual(srv.calls, ["ehlo", "login", "send", "quit"])

    def test_unauthenticated_relay_skips_login(self):
        m = mailer(SMTP_USERNAME="", SMTP_PASSWORD="", SMTP_HOST="relay.example.org", SMTP_USE_TLS="false")
        m.send_code(TO, "123456", 10)
        self.assertNotIn("login", FakeSMTP.instances[0].calls)

    def assertFails(self, m, code, status):
        with self.assertRaises(AuthError) as cm:
            m.send_code(TO, "482913", 10)
        self.assertEqual((cm.exception.code, cm.exception.status), (code, status))
        self.assertNotIn("482913", cm.exception.message)
        self.assertNotIn(TO, cm.exception.message)
        return cm.exception

    def test_not_configured(self):
        for kw in ({"SMTP_FROM_EMAIL": ""}, {"SMTP_PASSWORD": ""}, {"SMTP_HOST": ""}):
            m = mailer(**kw)
            with self.assertLogs("cybershield.auth", "ERROR") as logs:
                self.assertFails(m, "email_delivery_unavailable", 503)
            self.assertEqual(FakeSMTP.instances, [])  # no connection attempted
            self.assertIn("not configured", logs.output[0])

    def test_authentication_failure_is_logged_usefully_without_secrets(self):
        m = mailer()
        FakeSMTP.on_login = smtplib.SMTPAuthenticationError(535, b"5.7.8 Username and Password not accepted " + PASSWORD.encode())
        with self.assertLogs("cybershield.auth", "ERROR") as logs:
            self.assertFails(m, "email_delivery_failed", 503)
        text = " ".join(logs.output)
        self.assertIn("authentication failed", text)
        self.assertIn("535", text)
        self.assertIn("App Password", text)
        for secret in (PASSWORD, "482913", TO, "Username and Password not accepted"):
            self.assertNotIn(secret, text)

    def test_timeouts(self):
        for where in ("on_init", "on_starttls", "on_login", "on_send"):
            for exc in (socket.timeout("timed out"), TimeoutError("timed out")):
                m = mailer()
                setattr(FakeSMTP, where, exc)
                with self.assertLogs("cybershield.auth", "ERROR") as logs:
                    self.assertFails(m, "email_delivery_failed", 503)
                self.assertIn("timed out", logs.output[0], where)

    def test_smtplib_reports_a_reply_timeout_as_server_disconnected(self):
        m = mailer()
        FakeSMTP.on_init = smtplib.SMTPServerDisconnected("Connection unexpectedly closed: timed out")
        with self.assertLogs("cybershield.auth", "ERROR") as logs:
            self.assertFails(m, "email_delivery_failed", 503)
        self.assertIn("timed out", logs.output[0])

    def test_connection_failures(self):
        failures = [ConnectionRefusedError(111, "refused"), socket.gaierror(-2, "unknown host"),
                    smtplib.SMTPConnectError(421, b"busy"), smtplib.SMTPServerDisconnected("gone"),
                    ssl.SSLError("handshake failure"), OSError("network unreachable")]
        for exc in failures:
            m = mailer()
            FakeSMTP.on_init = exc
            with self.assertLogs("cybershield.auth", "ERROR"):
                self.assertFails(m, "email_delivery_failed", 503)
        m = mailer()
        FakeSMTP.on_starttls = smtplib.SMTPNotSupportedError("STARTTLS extension not supported by server.")
        with self.assertLogs("cybershield.auth", "ERROR"):
            self.assertFails(m, "email_delivery_failed", 503)

    def test_rejected_messages(self):
        rejections = [smtplib.SMTPRecipientsRefused({TO: (550, b"no such user")}),
                      smtplib.SMTPSenderRefused(553, b"sender not allowed", "sender@gmail.com"),
                      smtplib.SMTPDataError(554, b"message refused as spam")]
        for exc in rejections:
            m = mailer()
            FakeSMTP.on_send = exc
            with self.assertLogs("cybershield.auth", "ERROR") as logs:
                self.assertFails(m, "email_rejected", 502)
            self.assertNotIn(TO, " ".join(logs.output))
        m = mailer()
        FakeSMTP.refused = {TO: (550, b"mailbox unavailable")}  # refused silently via the return value
        with self.assertLogs("cybershield.auth", "ERROR"):
            self.assertFails(m, "email_rejected", 502)

    def test_other_smtp_errors_are_still_failures(self):
        m = mailer()
        FakeSMTP.on_send = smtplib.SMTPResponseException(452, b"insufficient storage")
        with self.assertLogs("cybershield.auth", "ERROR"):
            self.assertFails(m, "email_delivery_failed", 503)

    def test_build_mailer_is_explicit(self):
        self.assertIsInstance(build_mailer(load_settings(env())), SmtpMailer)
        self.assertIsInstance(build_mailer(load_settings({"APP_ENV": "testing"})), DisabledMailer)
        self.assertFalse(DisabledMailer().available)
        self.assertTrue(build_mailer(load_settings(env())).available)
        self.assertFalse(build_mailer(load_settings(env(SMTP_FROM_EMAIL=""))).available)


class EmailRoutes(AppTestCase):
    """The HTTP layer: 202 only when the provider accepted the message; codes never leave the server."""

    def app_with(self, mail):
        import tempfile
        db = tempfile.mkdtemp(dir=self.tmp) + "/e.db"  # a fresh database per app: no leftover codes or cooldowns
        s = load_settings({"APP_ENV": "testing", "SECRET_KEY": "t" * 48, "DATABASE_PATH": db, **GMAIL})
        app = create_app(replace(s, rate_limits=dict(HIGH_LIMITS)), mailer=mail)
        return app, app.test_client()

    def request_code(self, c, email=TO):
        tok = c.get("/api/session").json["csrf_token"]
        return c.post("/api/auth/request-code", json={"email": email}, headers={"X-CSRF-Token": tok}), tok

    def rows(self, app):
        conn = app.extensions["cybershield"].db.connect()
        try:
            return conn.execute("SELECT COUNT(*) FROM auth_codes").fetchone()[0]
        finally:
            conn.close()

    def test_success_returns_202_only_after_the_provider_accepts(self):
        reset()
        s = load_settings({"APP_ENV": "testing", **GMAIL})
        app, c = self.app_with(SmtpMailer(s, FakeSMTP, FakeSSL))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            r, tok = self.request_code(c)
        self.assertEqual(r.status_code, 202)
        code = FakeSMTP.instances[0].sent[0].get_content().split("code is ")[1][:6]
        self.assertTrue(code.isdigit())
        for blob in (r.get_data(as_text=True), out.getvalue(), err.getvalue()):
            self.assertNotIn(code, blob)  # not in the API response, not printed to the terminal
        self.assertEqual(self.rows(app), 1)
        ok = c.post("/api/auth/verify", json={"email": TO, "code": code}, headers={"X-CSRF-Token": tok})
        self.assertEqual(ok.status_code, 200)  # the emailed code really verifies
        self.assertTrue(c.get("/api/session").json["verified"])

    def test_failures_never_return_2xx_and_leave_nothing_behind(self):
        cases = [("auth", lambda: setattr(FakeSMTP, "on_login", smtplib.SMTPAuthenticationError(535, b"x")), 503, "email_delivery_failed"),
                 ("timeout", lambda: setattr(FakeSMTP, "on_init", socket.timeout()), 503, "email_delivery_failed"),
                 ("rejected", lambda: setattr(FakeSMTP, "on_send", smtplib.SMTPRecipientsRefused({TO: (550, b"x")})), 502, "email_rejected")]
        for name, arm, status, code in cases:
            reset()
            s = load_settings({"APP_ENV": "testing", **GMAIL})
            app, c = self.app_with(SmtpMailer(s, FakeSMTP, FakeSSL))
            arm()
            with self.assertLogs("cybershield.auth", "ERROR"):
                r, tok = self.request_code(c)
            self.assertEqual((r.status_code, r.json["code"]), (status, code), name)
            self.assertNotIn("message", r.json, name)  # no success message
            self.assertEqual(self.rows(app), 0, name)  # no unusable code stored, no cooldown started
            reset()
            retry = c.post("/api/auth/request-code", json={"email": TO}, headers={"X-CSRF-Token": tok})
            self.assertEqual(retry.status_code, 202, name)  # the user can try again immediately

    def test_unconfigured_returns_clear_error_not_success(self):
        for mail, label in ((DisabledMailer(), "disabled"), (SmtpMailer(load_settings({"APP_ENV": "testing", **GMAIL, "SMTP_FROM_EMAIL": ""}), FakeSMTP, FakeSSL), "incomplete")):
            reset()
            app, c = self.app_with(mail)
            r, _ = self.request_code(c)
            self.assertEqual((r.status_code, r.json["code"]), (503, "email_delivery_unavailable"), label)
            self.assertIn("not configured", r.json["error"])
            self.assertEqual(self.rows(app), 0)
            self.assertEqual(FakeSMTP.instances, [])
            self.assertFalse(c.get("/api/session").json["verification_available"], label)

    def test_session_reports_availability_for_working_config(self):
        s = load_settings({"APP_ENV": "testing", **GMAIL})
        _, c = self.app_with(SmtpMailer(s, FakeSMTP, FakeSSL))
        self.assertTrue(c.get("/api/session").json["verification_available"])

    def test_code_rules_unchanged_through_the_smtp_path(self):
        reset()
        s = load_settings({"APP_ENV": "testing", **GMAIL})
        app, c = self.app_with(SmtpMailer(s, FakeSMTP, FakeSSL))
        r, tok = self.request_code(c)
        code = FakeSMTP.instances[0].sent[0].get_content().split("code is ")[1][:6]
        conn = app.extensions["cybershield"].db.connect()
        stored = conn.execute("SELECT code_hash FROM auth_codes").fetchone()[0]
        conn.close()
        self.assertNotIn(code, stored)  # stored as a keyed hash
        self.assertEqual(len(stored), 64)
        wrong = "000000" if code != "000000" else "111111"
        for _ in range(5):
            self.assertEqual(c.post("/api/auth/verify", json={"email": TO, "code": wrong}, headers={"X-CSRF-Token": tok}).status_code, 400)
        self.assertEqual(c.post("/api/auth/verify", json={"email": TO, "code": code}, headers={"X-CSRF-Token": tok}).status_code, 400)  # attempts exhausted
        r2 = c.post("/api/auth/request-code", json={"email": TO}, headers={"X-CSRF-Token": tok})
        self.assertEqual(r2.status_code, 429)  # 60-second resend cooldown still applies

    def test_startup_warns_clearly_when_email_is_not_configured(self):
        s = load_settings({"APP_ENV": "testing", "SECRET_KEY": "t" * 48, "DATABASE_PATH": self.tmp + "/w.db", **GMAIL, "SMTP_PASSWORD": "", "SMTP_USERNAME": ""})
        s = replace(s, smtp_from_email="")
        with self.assertLogs("cybershield", "WARNING") as logs:
            create_app(replace(s, rate_limits=dict(HIGH_LIMITS)))
        text = " ".join(logs.output)
        self.assertIn("Email delivery is NOT configured", text)
        self.assertIn("SMTP_FROM_EMAIL", text)
        s2 = load_settings({"APP_ENV": "testing", "SECRET_KEY": "t" * 48, "DATABASE_PATH": self.tmp + "/w2.db"})
        with self.assertLogs("cybershield", "WARNING") as logs:
            create_app(replace(s2, rate_limits=dict(HIGH_LIMITS)))
        self.assertIn("disabled", " ".join(logs.output))

    def test_no_code_is_ever_printed_by_the_application(self):
        import pathlib, re
        root = pathlib.Path(__file__).resolve().parent.parent
        for path in list((root / "cybershield").glob("*.py")) + [root / "app.py"]:
            if path.name == "doctor.py":
                continue  # prints a status report; checked separately below
            self.assertIsNone(re.search(r"(?<![\w.])print\(", path.read_text()), f"print() found in {path.name}")


class LocalSmtpIntegration(AppTestCase):
    """Real smtplib over a real localhost socket (no fakes in the transport). Proves our code speaks SMTP correctly,
    returns 202 only after the server accepts the message, and maps real smtplib exceptions to safe errors."""

    def setUp(self):
        super().setUp()
        self.servers = []

    def tearDown(self):
        for srv in self.servers:
            srv.stop()

    def server(self, mode="accept"):
        from .smtp_server import MiniSMTP
        srv = MiniSMTP(mode).start()
        self.servers.append(srv)
        return srv

    def client_for(self, port):
        import tempfile
        e = {"APP_ENV": "testing", "SECRET_KEY": "t" * 48, "DATABASE_PATH": tempfile.mkdtemp(dir=self.tmp) + "/i.db",
             "SMTP_HOST": "127.0.0.1", "SMTP_PORT": str(port), "SMTP_USE_TLS": "false", "SMTP_USE_SSL": "false",
             "SMTP_FROM_EMAIL": "noreply@example.org", "SMTP_TIMEOUT": "1"}
        app = create_app(replace(load_settings(e), rate_limits=dict(HIGH_LIMITS)))  # the real mailer built from settings
        return app, app.test_client()

    def request_code(self, c):
        tok = c.get("/api/session").json["csrf_token"]
        return c.post("/api/auth/request-code", json={"email": TO}, headers={"X-CSRF-Token": tok}), tok

    def test_message_is_really_delivered_and_the_emailed_code_verifies(self):
        srv = self.server("accept")
        app, c = self.client_for(srv.port)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            r, tok = self.request_code(c)
        self.assertEqual(r.status_code, 202)
        self.assertEqual(len(srv.messages), 1)
        mail = srv.messages[0]
        self.assertIn("noreply@example.org", mail["from"])
        self.assertIn(TO, mail["to"][0])
        self.assertIn("Subject: Your Campus CyberShield verification code", mail["data"])
        code = [w for w in mail["data"].split() if w.strip(".").isdigit() and len(w.strip(".")) == 6][0].strip(".")
        self.assertNotIn(code, r.get_data(as_text=True))
        self.assertNotIn(code, out.getvalue())
        ok = c.post("/api/auth/verify", json={"email": TO, "code": code}, headers={"X-CSRF-Token": tok})
        self.assertEqual(ok.status_code, 200)

    def test_server_rejects_the_recipient(self):
        srv = self.server("reject_rcpt")
        app, c = self.client_for(srv.port)
        with self.assertLogs("cybershield.auth", "ERROR") as logs:
            r, _ = self.request_code(c)
        self.assertEqual((r.status_code, r.json["code"]), (502, "email_rejected"))
        self.assertEqual(srv.messages, [])
        self.assertNotIn(TO, " ".join(logs.output))

    def test_connection_refused(self):
        import socket as _s
        sock = _s.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()  # nothing listens on this port any more
        app, c = self.client_for(port)
        with self.assertLogs("cybershield.auth", "ERROR"):
            r, _ = self.request_code(c)
        self.assertEqual((r.status_code, r.json["code"]), (503, "email_delivery_failed"))
        self.assertNotIn("message", r.json)

    def test_server_that_never_answers_times_out_cleanly(self):
        import time
        srv = self.server("silent")
        app, c = self.client_for(srv.port)
        start = time.time()
        with self.assertLogs("cybershield.auth", "ERROR") as logs:
            r, _ = self.request_code(c)
        self.assertLess(time.time() - start, 6)  # SMTP_TIMEOUT=1 is honoured; the request does not hang
        self.assertEqual((r.status_code, r.json["code"]), (503, "email_delivery_failed"))
        self.assertIn("timed out", " ".join(logs.output))


class Doctor(unittest.TestCase):
    def run_doctor(self, environ, *args):
        from cybershield import doctor
        buf = io.StringIO()
        code = doctor.run(list(args), env=environ, out=buf)
        return code, buf.getvalue()

    def test_reports_without_leaking_secrets(self):
        import tempfile, os
        d = tempfile.mkdtemp()
        code, out = self.run_doctor({"APP_ENV": "testing", "DATABASE_PATH": os.path.join(d, "x.db"), **GMAIL})
        self.assertEqual(code, 0)
        self.assertIn("smtp.gmail.com:587", out)
        self.assertIn("configured:      yes", out)
        self.assertNotIn(PASSWORD, out)
        self.assertNotIn("abcd efgh", out)

    def test_flags_missing_configuration(self):
        import tempfile, os
        d = tempfile.mkdtemp()
        code, out = self.run_doctor({"APP_ENV": "testing", "DATABASE_PATH": os.path.join(d, "x.db"), **GMAIL, "SMTP_FROM_EMAIL": ""})
        self.assertEqual(code, 1)
        self.assertIn("SMTP_FROM_EMAIL", out)

    def test_send_test(self):
        import tempfile, os
        from cybershield import auth
        d = tempfile.mkdtemp()
        environ = {"APP_ENV": "testing", "DATABASE_PATH": os.path.join(d, "x.db"), **GMAIL}
        original = auth.smtplib.SMTP
        try:
            reset()
            auth.smtplib.SMTP = FakeSMTP
            code, out = self.run_doctor(environ, "--send-test", TO)
            self.assertEqual(code, 0)
            self.assertIn("ACCEPTED", out)
            self.assertEqual(len(FakeSMTP.instances[0].sent), 1)
            reset()
            FakeSMTP.on_login = smtplib.SMTPAuthenticationError(535, b"bad")
            with self.assertLogs("cybershield.auth", "ERROR"):
                code, out = self.run_doctor(environ, "--send-test", TO)
            self.assertEqual(code, 1)
            self.assertIn("FAILED", out)
            self.assertNotIn(PASSWORD, out)
        finally:
            auth.smtplib.SMTP = original
            reset()

    def test_invalid_config_is_reported(self):
        code, out = self.run_doctor({"APP_ENV": "testing", **GMAIL, "SMTP_USE_TLS": "true", "SMTP_USE_SSL": "true"})
        self.assertEqual(code, 2)
        self.assertIn("CONFIG ERROR", out)


if __name__ == "__main__":
    unittest.main()
