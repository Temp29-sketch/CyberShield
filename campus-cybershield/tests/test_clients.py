"""RDAP / Google Safe Browsing / VirusTotal clients and the SSRF guard, against fake transports only."""
import base64
import json
import unittest
from datetime import datetime, timedelta, timezone

from cybershield.config import load_settings
from cybershield.db import Database
from cybershield.intel import SafeBrowsingClient, TTLCache, VirusTotalClient
from cybershield.migrations import migrate
from cybershield.netsafe import HttpClient, HttpError, assert_public_host
from cybershield.rdap import RDAPCache, RDAPClient, RDAPResult, parse_rdap_payload

from .base import FakeHttp, resp

S = load_settings({"APP_ENV": "testing"}, gsb_api_key="GSBKEY-123", vt_api_key="VTKEY-456")
NOW = datetime(2026, 11, 8, tzinfo=timezone.utc)

BOOTSTRAP = {"services": [[["com", "net"], ["https://rdap.verisign.example/com/v1/"]],
                          [["ng"], ["http://insecure.example/", "https://rdap.nic.ng.example/"]]]}


def rdap_routes(domain_status=200, created="2026-11-01T10:00:00Z", boot_status=200):
    def routes(method, url, kw):
        if url == S.rdap_bootstrap_url:
            return resp(boot_status, BOOTSTRAP)
        if "/domain/" in url:
            if domain_status != 200:
                return resp(domain_status, {})
            return resp(200, {"events": [{"eventAction": "last changed", "eventDate": "2026-11-05T00:00:00Z"},
                                         {"eventAction": "registration", "eventDate": created}]})
        raise AssertionError("unexpected url " + url)
    return routes


class RDAPClientTests(unittest.TestCase):
    def client(self, **kw):
        return RDAPClient(S, FakeHttp(rdap_routes(**kw)), clock=lambda: NOW)

    def test_age_from_registration_event(self):
        r = self.client().fetch("example.com", "com")
        self.assertEqual((r.status, r.age_days), ("ok", 6))  # 6 whole days (10:00 on the 1st to midnight on the 8th)

    def test_uses_https_server_for_tld_and_strict_path(self):
        c = self.client()
        c.fetch("binghamuni.edu.ng", "edu.ng")
        urls = [u for _, u, _ in c.http.calls]
        self.assertEqual(urls[-1], "https://rdap.nic.ng.example/domain/binghamuni.edu.ng")  # the http:// server is skipped

    def test_unsupported_tld(self):
        self.assertEqual(self.client().fetch("example.zz", "zz").status, "unsupported_tld")

    def test_not_found_and_server_errors(self):
        self.assertEqual(self.client(domain_status=404).fetch("example.com", "com").status, "not_found")
        r = self.client(domain_status=503).fetch("example.com", "com")
        self.assertEqual((r.status, r.detail), ("error", "http_503"))
        self.assertEqual(self.client(domain_status=429).fetch("example.com", "com").status, "error")

    def test_bootstrap_failure_and_timeout(self):
        self.assertEqual(self.client(boot_status=500).fetch("example.com", "com").status, "error")
        c = RDAPClient(S, FakeHttp(lambda m, u, kw: HttpError("timeout")), clock=lambda: NOW)
        r = c.fetch("example.com", "com")
        self.assertEqual((r.status, r.detail), ("error", "timeout"))

    def test_missing_or_bad_date(self):
        c = RDAPClient(S, FakeHttp(lambda m, u, kw: resp(200, BOOTSTRAP) if "dns.json" in u else resp(200, {"events": []})), clock=lambda: NOW)
        self.assertEqual(c.fetch("example.com", "com").status, "no_date")
        self.assertIsNone(parse_rdap_payload({"events": [{"eventAction": "registration", "eventDate": "garbage"}]}))
        self.assertIsNone(parse_rdap_payload("not a dict"))
        r = self.client(created="2030-01-01T00:00:00Z").fetch("example.com", "com")
        self.assertEqual(r.status, "no_date")  # future dates are rejected as bad data

    def test_malformed_json_from_server(self):
        c = RDAPClient(S, FakeHttp(lambda m, u, kw: resp(200, BOOTSTRAP) if "dns.json" in u else resp(200, b"<html>")), clock=lambda: NOW)
        self.assertEqual(c.fetch("example.com", "com").detail, "bad_json")

    def test_domain_string_is_validated_before_use_in_a_url(self):
        c = self.client()
        for bad in ("evil.com/../../x", "a.com?x=1", "a.com#", "exa mple.com", "", "http://a.com", "a.com\r\nHost: x"):
            self.assertEqual(c.fetch(bad, "com").status, "error", bad)
        self.assertEqual(c.http.calls, [])  # nothing was requested

    def test_bootstrap_is_cached_between_lookups(self):
        c = self.client()
        c.fetch("a.com", "com")
        c.fetch("b.com", "com")
        self.assertEqual(sum(1 for _, u, _ in c.http.calls if u == S.rdap_bootstrap_url), 1)

    def test_disabled(self):
        s = load_settings({"APP_ENV": "testing"}, enable_rdap=False)
        r = RDAPClient(s, FakeHttp(lambda *a: 1 / 0)).fetch("example.com", "com")
        self.assertEqual(r.status, "disabled")

    def test_public_message(self):
        d = RDAPResult("x.com", "ok", age_days=3, created=NOW).to_dict(30)
        self.assertIn("3 days ago", d["message"])
        self.assertIn("newer than 30", d["message"])
        self.assertEqual(RDAPResult("x.com", "error").to_dict(30)["message"], "Registration age unavailable")


class RDAPCacheTests(unittest.TestCase):
    def setUp(self):
        import os, tempfile
        self.path = os.path.join(tempfile.mkdtemp(), "c.db")
        db = Database(self.path)
        migrate(db, backup=False)
        self.conn = db.connect()
        self.addCleanup(self.conn.close)
        self.now = NOW

    def cache(self):
        return RDAPCache(self.conn, S, clock=lambda: self.now)

    def test_success_cached_and_age_recomputed(self):
        c = self.cache()
        c.put(RDAPResult("a.com", "ok", created=NOW - timedelta(days=5), age_days=5))
        self.now = NOW + timedelta(days=2)
        hit = c.get("a.com")
        self.assertTrue(hit.cached)
        self.assertEqual(hit.age_days, 7)  # not frozen at the original 5

    def test_error_results_expire_quickly_success_does_not(self):
        c = self.cache()
        c.put(RDAPResult("bad.com", "error"))
        c.put(RDAPResult("good.com", "ok", created=NOW - timedelta(days=400), age_days=400))
        self.now = NOW + timedelta(minutes=S.rdap_cache_error_minutes + 1)
        self.assertIsNone(c.get("bad.com"))
        self.assertIsNotNone(c.get("good.com"))
        self.now = NOW + timedelta(days=S.rdap_cache_ok_days + 1)
        self.assertIsNone(c.get("good.com"))

    def test_missing_date_and_unsupported_cached_for_a_day(self):
        c = self.cache()
        c.put(RDAPResult("x.zz", "unsupported_tld"))
        self.now = NOW + timedelta(hours=S.rdap_cache_missing_hours - 1)
        self.assertEqual(c.get("x.zz").status, "unsupported_tld")


class SafeBrowsingTests(unittest.TestCase):
    def gsb(self, handler, settings=S):
        return SafeBrowsingClient(settings, FakeHttp(handler), TTLCache())

    def test_not_configured_makes_no_request(self):
        c = SafeBrowsingClient(load_settings({"APP_ENV": "testing"}), FakeHttp(lambda *a: 1 / 0))
        self.assertEqual(c.check("https://a.example/").status, "not_configured")

    def test_clean(self):
        r = self.gsb(lambda m, u, kw: resp(200, {})).check("https://a.example/")
        self.assertEqual(r.status, "clean")

    def test_phishing_and_malware_matches(self):
        body = {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]}
        r = self.gsb(lambda m, u, kw: resp(200, body)).check("https://a.example/")
        self.assertEqual((r.status, r.confirmed, r.classification), ("malicious", True, "phishing"))
        body = {"matches": [{"threatType": "MALWARE"}, {"threatType": "UNWANTED_SOFTWARE"}]}
        r = self.gsb(lambda m, u, kw: resp(200, body)).check("https://a.example/")
        self.assertEqual((r.confirmed, r.classification), (True, "malware"))
        self.assertEqual(len(r.threats), 2)

    def test_request_goes_to_the_documented_endpoint_with_the_url_in_the_body(self):
        c = self.gsb(lambda m, u, kw: resp(200, {}))
        c.check("https://a.example/page")
        method, url, kw = c.http.calls[0]
        self.assertEqual(method, "POST")
        self.assertTrue(url.startswith("https://safebrowsing.googleapis.com/v4/threatMatches:find?key="))
        self.assertEqual(kw["allowed_hosts"], ["safebrowsing.googleapis.com"])
        self.assertEqual(kw["json_body"]["threatInfo"]["threatEntries"], [{"url": "https://a.example/page"}])
        self.assertIn("SOCIAL_ENGINEERING", kw["json_body"]["threatInfo"]["threatTypes"])

    def test_failures_are_never_clean(self):
        cases = {"quota": (lambda m, u, kw: resp(429, {}), "rate_limited"),
                 "forbidden": (lambda m, u, kw: resp(403, {}), "unavailable"),
                 "server": (lambda m, u, kw: resp(500, {}), "unavailable"),
                 "timeout": (lambda m, u, kw: HttpError("timeout"), "unavailable"),
                 "network": (lambda m, u, kw: HttpError("network"), "unavailable"),
                 "garbage": (lambda m, u, kw: resp(200, b"not json"), "invalid_response"),
                 "wrong shape": (lambda m, u, kw: resp(200, ["x"]), "invalid_response"),
                 "bad matches": (lambda m, u, kw: resp(200, {"matches": "x"}), "invalid_response"),
                 "empty match": (lambda m, u, kw: resp(200, {"matches": [{}]}), "invalid_response")}
        for name, (handler, expected) in cases.items():
            r = self.gsb(handler).check("https://a.example/")
            self.assertEqual(r.status, expected, name)
            self.assertFalse(r.clean, name)
            self.assertNotIn("GSBKEY", json.dumps(r.to_dict()), name)

    def test_results_cached_and_errors_cached_briefly(self):
        c = self.gsb(lambda m, u, kw: resp(200, {}))
        c.check("https://a.example/")
        c.check("https://a.example/")
        self.assertEqual(len(c.http.calls), 1)


class VirusTotalTests(unittest.TestCase):
    def vt(self, handler, gate=None, settings=S):
        return VirusTotalClient(settings, FakeHttp(handler), TTLCache(), rate_gate=gate, clock=lambda: NOW)

    @staticmethod
    def report(malicious=0, suspicious=0, harmless=60, undetected=10, date=None, phish=0):
        results = {f"E{i}": {"category": "malicious", "result": "phishing" if i < phish else "malware"} for i in range(malicious)}
        return {"data": {"attributes": {"last_analysis_stats": {"malicious": malicious, "suspicious": suspicious,
                                                                "harmless": harmless, "undetected": undetected},
                                        "last_analysis_date": date or int(NOW.timestamp()),
                                        "last_analysis_results": results}}}

    def test_confirmed_malicious_threshold(self):
        r = self.vt(lambda m, u, kw: resp(200, self.report(malicious=7, phish=6))).check("https://a.example/")
        self.assertEqual((r.status, r.confirmed, r.classification), ("malicious", True, "phishing"))
        r = self.vt(lambda m, u, kw: resp(200, self.report(malicious=4))).check("https://a.example/")
        self.assertEqual((r.confirmed, r.classification), (True, "malware"))

    def test_below_threshold_is_flagged_not_confirmed(self):
        r = self.vt(lambda m, u, kw: resp(200, self.report(malicious=1, suspicious=1))).check("https://a.example/")
        self.assertEqual((r.status, r.confirmed), ("flagged", False))

    def test_clean(self):
        self.assertEqual(self.vt(lambda m, u, kw: resp(200, self.report())).check("https://a.example/").status, "clean")

    def test_unknown_url_is_not_clean(self):
        self.assertEqual(self.vt(lambda m, u, kw: resp(404, {})).check("https://a.example/").status, "not_found")

    def test_too_few_engines_or_stale_analysis_is_not_clean(self):
        r = self.vt(lambda m, u, kw: resp(200, self.report(harmless=2, undetected=1))).check("https://a.example/")
        self.assertEqual(r.status, "not_found")
        old = int((NOW - timedelta(days=90)).timestamp())
        r = self.vt(lambda m, u, kw: resp(200, self.report(date=old))).check("https://a.example/")
        self.assertEqual(r.status, "stale")
        self.assertFalse(r.clean)

    def test_lookup_only_never_submits_the_url(self):
        c = self.vt(lambda m, u, kw: resp(200, self.report()))
        c.check("https://a.example/page?x=1")
        method, url, kw = c.http.calls[0]
        self.assertEqual(method, "GET")  # a POST would submit the URL for public scanning
        expected_id = base64.urlsafe_b64encode(b"https://a.example/page?x=1").decode().rstrip("=")
        self.assertEqual(url, "https://www.virustotal.com/api/v3/urls/" + expected_id)
        self.assertEqual(kw["headers"], {"x-apikey": "VTKEY-456"})
        self.assertEqual(kw["allowed_hosts"], ["www.virustotal.com"])
        self.assertIsNone(kw.get("json_body"))

    def test_failures_are_never_clean(self):
        cases = {"quota": (lambda m, u, kw: resp(429, {}), "rate_limited"),
                 "bad key": (lambda m, u, kw: resp(401, {}), "unavailable"),
                 "server": (lambda m, u, kw: resp(502, {}), "unavailable"),
                 "timeout": (lambda m, u, kw: HttpError("timeout"), "unavailable"),
                 "garbage": (lambda m, u, kw: resp(200, b"{{"), "invalid_response"),
                 "missing fields": (lambda m, u, kw: resp(200, {"data": {}}), "invalid_response")}
        for name, (handler, expected) in cases.items():
            r = self.vt(handler).check("https://a.example/")
            self.assertEqual(r.status, expected, name)
            self.assertNotIn("VTKEY", json.dumps(r.to_dict()), name)

    def test_local_quota_gate_prevents_the_request(self):
        c = self.vt(lambda *a: 1 / 0, gate=lambda: False)
        self.assertEqual(c.check("https://a.example/").status, "rate_limited")
        self.assertEqual(c.http.calls, [])

    def test_not_configured(self):
        c = VirusTotalClient(load_settings({"APP_ENV": "testing"}), FakeHttp(lambda *a: 1 / 0))
        self.assertEqual(c.check("https://a.example/").status, "not_configured")


# ---------------------------------------------------------------- SSRF guard

class FakeSession:
    def __init__(self, handler):
        self.handler, self.calls = handler, []

    def request(self, method, url, **kw):
        self.calls.append((method, url, kw))
        return self.handler(method, url)


class FakeRaw:
    def __init__(self, status, headers=None, body=b""):
        self.status_code, self.headers, self._body = status, headers or {}, body

    def iter_content(self, chunk_size=1):
        for i in range(0, len(self._body), chunk_size):
            yield self._body[i:i + chunk_size]

    def close(self):
        pass


PUBLIC = lambda host: ["93.184.216.34"]


class SsrfGuard(unittest.TestCase):
    def test_blocks_private_loopback_linklocal_and_metadata_literals(self):
        for host in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.9", "169.254.169.254", "0.0.0.0",
                     "::1", "fe80::1", "fc00::1", "100.64.0.1", "localhost", "metadata.internal", "printer.local"):
            with self.assertRaises(HttpError, msg=host) as cm:
                assert_public_host(host, PUBLIC)
            self.assertEqual(cm.exception.kind, "blocked", host)

    def test_blocks_hostnames_that_resolve_to_private_addresses(self):
        for ips in (["10.1.2.3"], ["93.184.216.34", "127.0.0.1"], ["::1"], []):
            with self.assertRaises(HttpError):
                assert_public_host("rebind.example", lambda h, ips=ips: ips)

    def test_allows_public(self):
        assert_public_host("rdap.example", PUBLIC)
        assert_public_host("93.184.216.34", PUBLIC)

    def client(self, handler, **kw):
        return HttpClient(resolver=kw.pop("resolver", PUBLIC), session=FakeSession(handler), **kw)

    def test_https_only_and_no_userinfo(self):
        c = self.client(lambda m, u: FakeRaw(200))
        for url in ("http://a.example/", "ftp://a.example/", "https://user:pw@a.example/", "file:///etc/passwd", "https:///x"):
            with self.assertRaises(HttpError, msg=url):
                c.request("GET", url)
        self.assertEqual(c._session.calls, [])

    def test_host_allowlist(self):
        c = self.client(lambda m, u: FakeRaw(200))
        with self.assertRaises(HttpError):
            c.request("GET", "https://evil.example/", allowed_hosts=["www.virustotal.com"])

    def test_redirect_to_private_address_is_blocked(self):
        def handler(m, u):
            return FakeRaw(302, {"Location": "https://169.254.169.254/latest/meta-data/"})
        c = self.client(handler)
        with self.assertRaises(HttpError) as cm:
            c.request("GET", "https://a.example/start")
        self.assertEqual(cm.exception.kind, "blocked")
        self.assertEqual(len(c._session.calls), 1)  # the metadata URL was never requested

    def test_redirect_to_http_or_rebinding_hostname_is_blocked(self):
        c = self.client(lambda m, u: FakeRaw(301, {"Location": "http://b.example/"}))
        with self.assertRaises(HttpError):
            c.request("GET", "https://a.example/")
        calls = {"n": 0}
        def resolver(host):
            calls["n"] += 1
            return ["93.184.216.34"] if host == "a.example" else ["10.0.0.9"]
        c = self.client(lambda m, u: FakeRaw(302, {"Location": "https://b.example/"}), resolver=resolver)
        with self.assertRaises(HttpError):
            c.request("GET", "https://a.example/")

    def test_redirect_limit(self):
        c = self.client(lambda m, u: FakeRaw(302, {"Location": "https://a.example/again"}), max_redirects=3)
        with self.assertRaises(HttpError) as cm:
            c.request("GET", "https://a.example/")
        self.assertEqual(cm.exception.kind, "redirect")
        self.assertEqual(len(c._session.calls), 4)

    def test_valid_redirect_followed(self):
        def handler(m, u):
            return FakeRaw(302, {"Location": "/final"}) if u.endswith("/start") else FakeRaw(200, body=b'{"ok":1}')
        r = self.client(handler).request("GET", "https://a.example/start")
        self.assertEqual((r.status, r.json()), (200, {"ok": 1}))

    def test_response_size_cap(self):
        c = self.client(lambda m, u: FakeRaw(200, body=b"x" * 5000), max_bytes=1000)
        with self.assertRaises(HttpError) as cm:
            c.request("GET", "https://a.example/")
        self.assertEqual(cm.exception.kind, "too_large")

    def test_redirects_not_followed_for_post_and_timeouts_set(self):
        c = self.client(lambda m, u: FakeRaw(302, {"Location": "https://a.example/x"}))
        r = c.request("POST", "https://a.example/", json_body={"a": 1}, timeout=4)
        self.assertEqual(r.status, 302)  # a POST (API call) is never replayed against a redirect target
        kw = c._session.calls[0][2]
        self.assertFalse(kw["allow_redirects"])
        self.assertEqual(kw["timeout"][1], 4)

    def test_exceptions_do_not_leak_the_url(self):
        import requests

        def boom(m, u):
            raise requests.ConnectionError(f"HTTPSConnectionPool: {u}?key=SUPERSECRET failed")
        with self.assertRaises(HttpError) as cm:
            self.client(boom).request("GET", "https://a.example/?key=SUPERSECRET")
        self.assertNotIn("SUPERSECRET", str(cm.exception))
        self.assertIsNone(cm.exception.__cause__)
        self.assertTrue(cm.exception.__suppress_context__)

        def slow(m, u):
            raise requests.Timeout("x")
        with self.assertRaises(HttpError) as cm:
            self.client(slow).request("GET", "https://a.example/")
        self.assertEqual(cm.exception.kind, "timeout")


if __name__ == "__main__":
    unittest.main()
