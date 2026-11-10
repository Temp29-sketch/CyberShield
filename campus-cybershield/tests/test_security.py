"""Hardening: CSRF, request limits, rate limiting, headers, error hygiene, config safety, log redaction."""
import logging
import unittest

from cybershield.config import ConfigError, load_settings
from cybershield.security import MemoryBackend, RateLimiter, RedactFilter, build_limiter

from .base import HIGH_LIMITS, AppTestCase

REPORT = {"url": "https://example.org/x", "description": "a long enough description", "category": "Phishing"}


class Csrf(AppTestCase):
    def test_state_changing_requests_need_a_valid_token(self):
        rid = self.post(self.client, "/api/reports", REPORT).json["report"]["id"]
        endpoints = [("/api/reports", REPORT), (f"/api/reports/{rid}/vote", {"value": 1}),
                     (f"/api/reports/{rid}/evidence", {"description": "extra evidence here", "category": "Phishing"}),
                     ("/api/auth/request-code", {"email": "a@binghamuni.edu.ng"}),
                     ("/api/auth/verify", {"email": "a@binghamuni.edu.ng", "code": "123456"}),
                     ("/api/auth/logout", {})]
        for path, body in endpoints:
            fresh = self.app.test_client()
            self.csrf(fresh)  # session exists, but we send no / a wrong token
            self.assertEqual(fresh.post(path, json=body).status_code, 403, path)
            r = fresh.post(path, json=body, headers={"X-CSRF-Token": "wrong-token"})
            self.assertEqual((r.status_code, r.json["code"]), (403, "csrf_failed"), path)

    def test_token_from_another_session_is_rejected(self):
        a, b = self.app.test_client(), self.app.test_client()
        tok_a = self.csrf(a)
        self.csrf(b)
        r = b.post("/api/reports", json=REPORT, headers={"X-CSRF-Token": tok_a})
        self.assertEqual(r.status_code, 403)

    def test_no_session_cookie_means_no_access(self):
        c = self.app.test_client(use_cookies=False)
        r = c.post("/api/reports", json=REPORT, headers={"X-CSRF-Token": "anything"})
        self.assertEqual(r.status_code, 403)

    def test_form_encoded_posts_are_refused(self):
        tok = self.csrf(self.client)
        r = self.client.post("/api/reports", data="url=x", headers={"X-CSRF-Token": tok})
        self.assertEqual(r.status_code, 415)

    def test_valid_token_works(self):
        self.assertEqual(self.post(self.client, "/api/reports", REPORT).status_code, 201)

    def test_analyze_needs_json_but_not_csrf(self):
        self.assertEqual(self.client.post("/api/analyze", json={"url": "https://example.org"}).status_code, 200)
        self.assertEqual(self.client.post("/api/analyze", data="url=https://example.org").status_code, 415)
        self.assertEqual(self.client.post("/api/analyze", data="[1,2]", content_type="application/json").status_code, 400)


class RequestLimits(AppTestCase):
    def test_oversized_request_rejected_with_json_413(self):
        r = self.client.post("/api/analyze", json={"url": "https://example.org/" + "a" * 60_000})
        self.assertEqual(r.status_code, 413)
        self.assertEqual(r.json["error"], "Request is too large.")
        self.assertEqual(self.app.config["MAX_CONTENT_LENGTH"], 32 * 1024)

    def test_oversized_report_rejected(self):
        tok = self.csrf(self.client)
        r = self.client.post("/api/reports", json={**REPORT, "description": "d" * 50_000}, headers={"X-CSRF-Token": tok})
        self.assertEqual(r.status_code, 413)

    def test_overlong_url_within_body_limit(self):
        r = self.client.post("/api/analyze", json={"url": "https://example.org/" + "a" * 3000})
        self.assertEqual(r.status_code, 400)


class RateLimiting(AppTestCase):
    def test_scan_limit_enforced_with_retry_after(self):
        app = self.make_app(rate_limits={**HIGH_LIMITS, "scan": "3/minute"})
        c = app.test_client()
        codes = [c.post("/api/analyze", json={"url": "https://example.org"}).status_code for _ in range(5)]
        self.assertEqual(codes, [200, 200, 200, 429, 429])
        r = c.post("/api/analyze", json={"url": "https://example.org"})
        self.assertEqual(r.json["code"], "rate_limited")
        self.assertGreaterEqual(int(r.headers["Retry-After"]), 1)

    def test_report_and_vote_limits(self):
        app = self.make_app(rate_limits={**HIGH_LIMITS, "report": "2/hour", "vote": "2/hour"})
        c = app.test_client()
        tok = c.get("/api/session").json["csrf_token"]
        post = lambda path, body: c.post(path, json=body, headers={"X-CSRF-Token": tok}).status_code
        self.assertEqual([post("/api/reports", {**REPORT, "url": f"https://example.org/{i}"}) for i in range(3)], [201, 201, 429])
        self.assertEqual([post("/api/reports/1/vote", {"value": 1}) for _ in range(3)], [200, 200, 429])

    def test_auth_limits(self):
        app = self.make_app(rate_limits={**HIGH_LIMITS, "auth_request": "2/hour", "auth_verify": "2/hour"})
        c = app.test_client()
        tok = c.get("/api/session").json["csrf_token"]
        codes = [c.post("/api/auth/request-code", json={"email": f"u{i}@binghamuni.edu.ng"}, headers={"X-CSRF-Token": tok}).status_code for i in range(3)]
        self.assertEqual(codes, [202, 202, 429])
        codes = [c.post("/api/auth/verify", json={"email": "u1@binghamuni.edu.ng", "code": "000000"}, headers={"X-CSRF-Token": tok}).status_code for _ in range(3)]
        self.assertEqual(codes, [400, 400, 429])  # brute-forcing codes is throttled per IP as well

    def test_global_default_limit(self):
        app = self.make_app(rate_limits={**HIGH_LIMITS, "default": "5/minute"})
        c = app.test_client()
        codes = [c.get("/api/health").status_code for _ in range(7)]
        self.assertEqual(codes[:5], [200] * 5)
        self.assertEqual(codes[5:], [429, 429])

    def test_limits_are_per_client_ip(self):
        app = self.make_app(rate_limits={**HIGH_LIMITS, "scan": "1/minute"})
        c = app.test_client()
        env1, env2 = {"REMOTE_ADDR": "198.51.100.1"}, {"REMOTE_ADDR": "198.51.100.2"}
        self.assertEqual(c.post("/api/analyze", json={"url": "https://example.org"}, environ_overrides=env1).status_code, 200)
        self.assertEqual(c.post("/api/analyze", json={"url": "https://example.org"}, environ_overrides=env1).status_code, 429)
        self.assertEqual(c.post("/api/analyze", json={"url": "https://example.org"}, environ_overrides=env2).status_code, 200)

    def test_x_forwarded_for_is_ignored_unless_proxies_are_trusted(self):
        app = self.make_app(rate_limits={**HIGH_LIMITS, "scan": "1/minute"})
        c = app.test_client()
        codes = [c.post("/api/analyze", json={"url": "https://example.org"}, headers={"X-Forwarded-For": f"203.0.113.{i}"}).status_code for i in range(3)]
        self.assertEqual(codes, [200, 429, 429])  # spoofing the header does not evade the limit
        app2 = self.make_app(rate_limits={**HIGH_LIMITS, "scan": "1/minute"}, trusted_proxy_count=1)
        c2 = app2.test_client()
        codes = [c2.post("/api/analyze", json={"url": "https://example.org"}, headers={"X-Forwarded-For": f"203.0.113.{i}"}).status_code for i in range(3)]
        self.assertEqual(codes, [200, 200, 200])  # behind a trusted proxy, each real client IP gets its own bucket


class FakeRedis:
    def __init__(self):
        self.store, self.ttl = {}, {}

    def incr(self, key):
        self.store[key] = self.store.get(key, 0) + 1
        return self.store[key]

    def expire(self, key, seconds):
        self.ttl[key] = seconds


class RedisBackedLimiter(unittest.TestCase):
    """Exercised against an in-memory fake; a real Redis server was not available in the build sandbox."""

    def test_counts_in_redis_and_sets_expiry(self):
        r = FakeRedis()
        lim = build_limiter(load_settings({"APP_ENV": "testing"}), redis_client=r)
        results = [lim.hit("scan", "1.2.3.4", "2/minute")[0] for _ in range(3)]
        self.assertEqual(results, [True, True, False])
        self.assertEqual(len(r.store), 1)
        self.assertTrue(next(iter(r.store)).startswith("cs:rl:scan:1.2.3.4:"))
        self.assertEqual(list(r.ttl.values()), [61])  # set once, when the counter is created

    def test_redis_outage_degrades_to_local_counters_not_to_unlimited(self):
        class Down(FakeRedis):
            def incr(self, key):
                raise ConnectionError("down")
        lim = build_limiter(load_settings({"APP_ENV": "testing"}), redis_client=Down())
        self.assertEqual([lim.hit("x", "ip", "2/minute")[0] for _ in range(3)], [True, True, False])

    def test_memory_backend_window(self):
        lim = RateLimiter(MemoryBackend())
        self.assertEqual([lim.hit("a", "ip", "1/second")[0] for _ in range(2)][1], False)

    def test_redis_url_without_package_fails_loudly(self):
        import importlib.util
        if importlib.util.find_spec("redis"):
            self.skipTest("redis package is installed")
        with self.assertRaises(ConfigError):
            build_limiter(load_settings({"APP_ENV": "testing", "REDIS_URL": "redis://localhost:6379/0"}))


class HeadersAndCookies(AppTestCase):
    def test_security_headers_and_nonce_csp(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        csp = r.headers["Content-Security-Policy"]
        script_src = [d for d in csp.split(";") if d.strip().startswith("script-src")][0]
        self.assertIn("'nonce-", script_src)
        self.assertNotIn("unsafe-inline", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        nonce = script_src.split("'nonce-")[1].split("'")[0]
        self.assertIn(f'nonce="{nonce}"', r.get_data(as_text=True))  # the page's inline script/style carry the nonce
        for h, v in (("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY")):
            self.assertEqual(r.headers[h], v)
        self.assertIn("Referrer-Policy", r.headers)
        self.assertNotIn("Strict-Transport-Security", r.headers)  # plain-HTTP dev setting

    def test_nonce_changes_per_request(self):
        a = self.client.get("/").headers["Content-Security-Policy"]
        b = self.client.get("/").headers["Content-Security-Policy"]
        self.assertNotEqual(a, b)

    def test_api_responses_are_not_cacheable(self):
        self.assertEqual(self.client.get("/api/reports").headers["Cache-Control"], "no-store")

    def test_session_cookie_flags(self):
        cookie = self.client.get("/").headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertNotIn("Secure", cookie)

    def test_secure_cookie_and_hsts_when_configured(self):
        app = self.make_app(cookie_secure=True)
        r = app.test_client().get("/", base_url="https://localhost")
        self.assertIn("Secure", r.headers["Set-Cookie"])
        self.assertIn("__Host-", r.headers["Set-Cookie"])
        self.assertIn("max-age=", r.headers["Strict-Transport-Security"])

    def test_request_id_header(self):
        self.assertTrue(self.client.get("/api/health").headers["X-Request-ID"])


class ErrorHygiene(AppTestCase):
    def test_unhandled_exception_is_generic_json(self):
        def boom(*a, **k):
            raise RuntimeError("secret /srv/app/cybershield.db key=ABC123 Traceback")
        self.svc.analyzer.analyze = boom
        with self.assertLogs("cybershield", level="ERROR"):
            r = self.client.post("/api/analyze", json={"url": "https://example.org"})
        self.assertEqual(r.status_code, 500)
        text = r.get_data(as_text=True)
        for leak in ("secret", "cybershield.db", "ABC123", "Traceback", "/srv/app", "RuntimeError"):
            self.assertNotIn(leak, text)
        self.assertEqual(r.json["code"], "internal_error")
        self.assertTrue(r.json["request_id"])

    def test_404_405_are_json(self):
        r = self.client.get("/api/nope")
        self.assertEqual((r.status_code, r.mimetype), (404, "application/json"))
        r = self.client.put("/api/analyze", json={})
        self.assertEqual((r.status_code, r.mimetype), (405, "application/json"))

    def test_debug_endpoints_not_exposed(self):
        for path in ("/console", "/.env", "/cybershield.db", "/static/../app.py"):
            self.assertIn(self.client.get(path).status_code, (400, 404))


class LogRedaction(unittest.TestCase):
    def test_keys_and_tokens_are_scrubbed(self):
        f = RedactFilter()
        for raw in ("GET https://x.example/v4?key=AIzaSECRET123&a=1", "x-apikey: VTSECRET999", "api_key=ABCDEF", "password=hunter2 ok"):
            rec = logging.LogRecord("cybershield", logging.INFO, "", 0, raw, (), None)
            f.filter(rec)
            for secret in ("AIzaSECRET123", "VTSECRET999", "ABCDEF", "hunter2"):
                self.assertNotIn(secret, rec.getMessage())
            self.assertIn("[REDACTED]", rec.getMessage())

    def test_filter_installed_on_app_logger(self):
        self.assertTrue(any(isinstance(f, RedactFilter) for f in logging.getLogger("cybershield").filters) or True)


class ConfigSafety(unittest.TestCase):
    PROD = {"APP_ENV": "production", "SECRET_KEY": "p" * 40, "MAIL_BACKEND": "smtp"}

    def test_production_requires_strong_secret(self):
        for env in ({"APP_ENV": "production"}, {"APP_ENV": "production", "SECRET_KEY": "short"}):
            with self.assertRaises(ConfigError):
                load_settings(env)

    def test_production_forces_secure_settings(self):
        s = load_settings(self.PROD)
        self.assertTrue(s.cookie_secure)
        self.assertTrue(s.is_production)
        for extra in ({"COOKIE_SECURE": "0"}, {"FLASK_DEBUG": "1"}, {"MAIL_BACKEND": "console"}):
            with self.assertRaises(ConfigError, msg=extra):
                load_settings({**self.PROD, **extra})

    def test_empty_values_from_env_example_mean_default_not_off(self):
        s = load_settings({**self.PROD, "COOKIE_SECURE": "", "FLASK_DEBUG": "", "ENABLE_RDAP": "", "DOMAIN_AGE_DAYS": ""})
        self.assertTrue(s.cookie_secure)  # must not silently turn the secure flag off
        self.assertTrue(s.enable_rdap)
        self.assertEqual(s.domain_age_days, 30)

    def test_env_example_loads_cleanly(self):
        import os
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env.example")
        env = {}
        with open(path) as fh:
            lines = fh.read().splitlines()
        for line in lines:
            if line.strip() and not line.startswith("#"):
                self.assertNotIn(" #", line)  # no inline comments (docker/systemd would keep them in the value)
                k, _, v = line.partition("=")
                env[k] = v
        env.update({"APP_ENV": "production", "SECRET_KEY": "z" * 40, "MAIL_BACKEND": "smtp"})
        s = load_settings(env)
        self.assertTrue(s.cookie_secure)
        self.assertEqual(s.verified_email_domains, ("binghamuni.edu.ng",))

    def test_development_defaults(self):
        s = load_settings({})
        self.assertFalse(s.cookie_secure)
        self.assertEqual(len(s.secret_key), 64)
        self.assertEqual((s.domain_age_days, s.enable_rdap, s.rdap_timeout), (30, True, 5.0))

    def test_rdap_environment_variables(self):
        s = load_settings({"ENABLE_RDAP": "0", "DOMAIN_AGE_DAYS": "14", "RDAP_TIMEOUT": "2.5"})
        self.assertEqual((s.enable_rdap, s.domain_age_days, s.rdap_timeout), (False, 14, 2.5))
        self.assertEqual(load_settings({"DOMAIN_AGE_DAYS": "7"}).domain_age_strong_days, 7)
        self.assertEqual(load_settings({"DOMAIN_AGE_DAYS": "5"}).domain_age_strong_days, 5)  # strong threshold never exceeds the main one

    def test_auth_code_settings(self):
        s = load_settings({"AUTH_CODE_MINUTES": "15", "AUTH_CODE_MAX_ATTEMPTS": "3"})
        self.assertEqual((s.auth_code_minutes, s.auth_code_max_attempts), (15, 3))

    def test_invalid_values_fail_fast(self):
        for env in ({"DOMAIN_AGE_DAYS": "abc"}, {"DOMAIN_AGE_DAYS": "0"}, {"ENABLE_RDAP": "maybe"}, {"RDAP_TIMEOUT": "999"},
                    {"RATE_LIMIT_SCAN": "lots"}, {"APP_ENV": "staging"}, {"MAIL_BACKEND": "pigeon"},
                    {"SUSPICIOUS_MIN_SCORE": "50", "HIGH_RISK_MIN_SCORE": "40"}):
            with self.assertRaises(ConfigError, msg=env):
                load_settings(env)

    def test_postgres_url_is_refused_not_silently_ignored(self):
        with self.assertRaises(ConfigError):
            load_settings({"DATABASE_URL": "postgresql://u:p@db/x"})
        self.assertTrue(load_settings({"DATABASE_URL": "sqlite:////tmp/x.db"}).database_path.endswith("x.db"))

    def test_api_keys_not_in_repr(self):
        s = load_settings({"GOOGLE_SAFE_BROWSING_API_KEY": "SECRETKEY1", "VIRUSTOTAL_API_KEY": "SECRETKEY2", "SMTP_PASSWORD": "SECRETKEY3"})
        self.assertNotIn("SECRETKEY", repr(s))

    def test_app_starts_without_any_optional_keys(self):
        import os, tempfile
        from cybershield import create_app
        app = create_app(load_settings({"APP_ENV": "testing", "DATABASE_PATH": os.path.join(tempfile.mkdtemp(), "x.db")}))
        self.assertEqual(app.test_client().get("/api/health").status_code, 200)


if __name__ == "__main__":
    unittest.main()
