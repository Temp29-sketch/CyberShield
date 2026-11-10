"""Shared test helpers. Tests use unittest.TestCase so they run under both
`python -m pytest` and `python -m unittest`. No test makes a real network call."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from cybershield import create_app, load_settings
from cybershield.auth import MemoryMailer
from cybershield.intel import ExternalResult
from cybershield.netsafe import HttpResponse
from cybershield.rdap import RDAPResult

HIGH_LIMITS = {"scan": "10000/minute", "report": "10000/hour", "vote": "10000/hour",
               "auth_request": "10000/hour", "auth_verify": "10000/hour", "default": "100000/minute"}

CAMPUS = "binghamuni.edu.ng"


class FakeRDAP:
    """Stands in for RDAPClient.fetch (network side)."""

    def __init__(self, result=None, days=None, status="ok"):
        self.calls = []
        self._result, self._days, self._status = result, days, status

    def fetch(self, registrable, suffix):
        self.calls.append(registrable)
        if self._result is not None:
            return self._result
        if self._days is None:
            return RDAPResult(registrable, "error", detail="timeout")
        created = datetime.now(timezone.utc) - timedelta(days=self._days)
        return RDAPResult(registrable, self._status, created=created, age_days=self._days)


class FakeIntel:
    """Stands in for SafeBrowsingClient / VirusTotalClient."""

    def __init__(self, source, status="not_configured", **kw):
        self.result = ExternalResult(source, status, **kw)
        self.calls = []

    def check(self, url):
        self.calls.append(url)
        return self.result


class FakeHttp:
    """Transport double: `routes(method, url, kw)` returns HttpResponse or raises."""

    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def request(self, method, url, **kw):
        self.calls.append((method, url, kw))
        out = self.routes(method, url, kw)
        if isinstance(out, Exception):
            raise out
        return out


def resp(status=200, body=None, headers=None):
    raw = body if isinstance(body, bytes) else json.dumps(body if body is not None else {}).encode()
    return HttpResponse(status, headers or {}, raw)


class AppTestCase(unittest.TestCase):
    settings_overrides: dict = {}

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cs-test-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.mailer = MemoryMailer()
        self.app = self.make_app()
        self.svc = self.app.extensions["cybershield"]
        # default: no network. Tests opt in to specific results.
        self.svc.analyzer.rdap = FakeRDAP(days=None)
        self.svc.analyzer.gsb = FakeIntel("google_safe_browsing")
        self.svc.analyzer.vt = FakeIntel("virustotal")
        self.client = self.app.test_client()

    def make_app(self, **overrides):
        env = {"APP_ENV": "testing", "SECRET_KEY": "t" * 48, "DATABASE_PATH": os.path.join(self.tmp, "t.db")}
        merged = {"rate_limits": dict(HIGH_LIMITS), "mail_backend": "smtp", **self.settings_overrides, **overrides}
        return create_app(load_settings(env, **merged), mailer=self.mailer)

    # ------------------------------------------------------------ http helpers
    @staticmethod
    def csrf(client) -> str:
        return client.get("/api/session").json["csrf_token"]

    def post(self, client, path, payload, token=None, csrf=True):
        headers = {}
        if csrf:
            headers["X-CSRF-Token"] = token or self.csrf(client)
        return client.post(path, json=payload, headers=headers)

    def scan(self, url, client=None):
        r = (client or self.client).post("/api/analyze", json={"url": url})
        return r.json

    def login(self, name, domain=CAMPUS):
        """Return (client, csrf_token) for a freshly verified student."""
        c = self.app.test_client()
        email = f"{name}@{domain}"
        tok = self.csrf(c)
        r = c.post("/api/auth/request-code", json={"email": email}, headers={"X-CSRF-Token": tok})
        assert r.status_code == 202, r.json
        code = self.mailer.outbox[-1][1]  # sent to the canonical address (plus-aliases collapsed)
        r = c.post("/api/auth/verify", json={"email": email, "code": code}, headers={"X-CSRF-Token": tok})
        assert r.status_code == 200, r.json
        return c, r.json["csrf_token"]
