"""POST /api/analyze end to end: RDAP age, external intelligence, community lookup, verdict precedence."""
import json

from cybershield.intel import ExternalResult
from cybershield.netsafe import HttpError

from .base import AppTestCase, FakeHttp, FakeIntel, FakeRDAP, resp


class ScanBasics(AppTestCase):
    def test_official_urls(self):
        for url in ("https://binghamuni.edu.ng", "https://www.jamb.gov.ng/"):
            r = self.scan(url)
            self.assertEqual(r["verdict"], "No Known Threat Detected", url)
            self.assertTrue(r["official_domain"]["matched"])
            self.assertEqual(r["confidence"], "medium")  # no external confirmation available

    def test_response_keeps_legacy_fields_and_adds_new_ones(self):
        r = self.scan("https://example.com/login")
        for key in ("valid", "url", "domain", "risk_level", "risk_class", "score", "flags", "recommendation", "disclaimer"):
            self.assertIn(key, r)
        for key in ("verdict", "confidence", "signals", "domain_age", "external_reputation", "community", "evidence"):
            self.assertIn(key, r)
        self.assertEqual(r["risk_level"], r["verdict"])
        self.assertTrue(all(isinstance(f, str) for f in r["flags"]))
        self.assertTrue(all({"id", "severity", "weight", "title", "explanation"} <= set(s) for s in r["signals"]))

    def test_invalid_url_returns_400(self):
        r = self.client.post("/api/analyze", json={"url": "javascript:alert(1)"})
        self.assertEqual(r.status_code, 400)
        self.assertFalse(r.json["valid"])
        self.assertTrue(r.json["error"])
        r = self.client.post("/api/analyze", json={"url": 42})
        self.assertEqual(r.status_code, 400)

    def test_fake_government_grant(self):
        r = self.scan("billnova.online/fg50k")
        self.assertEqual(r["verdict"], "High Risk")
        self.assertEqual(r["risk_class"], "high")
        self.assertIn("combo_official_claim", {s["id"] for s in r["signals"]})

    def test_unknown_site_is_unknown_not_safe(self):
        r = self.scan("https://en.wikipedia.org/wiki/Phishing")
        self.assertEqual(r["verdict"], "Unknown / Unverified")
        self.assertEqual(r["risk_class"], "unknown")
        self.assertEqual(r["external_reputation"]["overall"], "not_configured")


class DomainAge(AppTestCase):
    def test_newly_registered_domain_with_grant_claim(self):
        self.svc.analyzer.rdap = FakeRDAP(days=3)
        r = self.scan("https://billnova.online/fg50k")
        ids = {s["id"] for s in r["signals"]}
        self.assertIn("domain_age_strong_sensitive", ids)
        self.assertEqual(r["domain_age_days"], 3)
        self.assertGreaterEqual(r["score"], 80)
        self.assertEqual(r["verdict"], "High Risk")

    def test_young_domain_alone_is_a_risk_indicator_not_proof(self):
        self.svc.analyzer.rdap = FakeRDAP(days=20)
        r = self.scan("https://my-new-shop.example.org")
        self.assertIn("domain_age_recent", {s["id"] for s in r["signals"]})
        self.assertNotIn(r["verdict"], ("Confirmed Phishing", "Malicious"))

    def test_under_seven_days_is_stronger_than_under_thirty(self):
        self.svc.analyzer.rdap = FakeRDAP(days=3)
        strong = self.scan("https://fresh-one.org")["score"]
        self.svc.analyzer.rdap = FakeRDAP(days=20)
        recent = self.scan("https://fresh-two.org")["score"]
        self.assertGreater(strong, recent)

    def test_old_domain_not_automatically_safe(self):
        self.svc.analyzer.rdap = FakeRDAP(days=2000)
        r = self.scan("https://old.example.org")
        self.assertEqual(r["verdict"], "Unknown / Unverified")
        self.assertEqual(r["domain_age_days"], 2000)

    def test_rdap_unavailable_does_not_crash(self):
        self.svc.analyzer.rdap = FakeRDAP(days=None)  # returns error result
        r = self.scan("https://example.org/x")
        self.assertEqual(r["domain_age"]["message"], "Registration age unavailable")
        self.assertIsNone(r["domain_age_days"])

    def test_rdap_worker_exception_is_contained(self):
        class Boom:
            def fetch(self, *a):
                raise RuntimeError("boom")
        self.svc.analyzer.rdap = Boom()
        r = self.scan("https://example.org/x")
        self.assertTrue(r["valid"])
        self.assertEqual(r["domain_age"]["status"], "error")

    def test_missing_registration_date(self):
        from cybershield.rdap import RDAPResult
        self.svc.analyzer.rdap = FakeRDAP(result=RDAPResult("example.org", "no_date"))
        r = self.scan("https://example.org")
        self.assertEqual(r["domain_age"]["message"], "Registration age unavailable")

    def test_rdap_results_are_cached_in_database(self):
        rdap = FakeRDAP(days=400)
        self.svc.analyzer.rdap = rdap
        self.scan("https://cached.example.org/a")
        self.scan("https://cached.example.org/b")
        self.assertEqual(len(rdap.calls), 1)  # second scan served from cache

    def test_failed_lookups_are_cached_too(self):
        rdap = FakeRDAP(days=None)
        self.svc.analyzer.rdap = rdap
        self.scan("https://flaky.example.org/a")
        self.scan("https://flaky.example.org/b")
        self.assertEqual(len(rdap.calls), 1)

    def test_rdap_can_be_disabled(self):
        app = self.make_app(enable_rdap=False)
        svc = app.extensions["cybershield"]
        svc.analyzer.rdap = FakeRDAP(days=1)
        r = app.test_client().post("/api/analyze", json={"url": "https://example.org"}).json
        self.assertEqual(r["domain_age"]["status"], "disabled")
        self.assertEqual(svc.analyzer.rdap.calls, [])

    def test_configurable_threshold(self):
        app = self.make_app(domain_age_days=14, domain_age_strong_days=3)
        svc = app.extensions["cybershield"]
        svc.analyzer.rdap = FakeRDAP(days=20)
        svc.analyzer.gsb, svc.analyzer.vt = FakeIntel("google_safe_browsing"), FakeIntel("virustotal")
        r = app.test_client().post("/api/analyze", json={"url": "https://example.org"}).json
        self.assertNotIn("domain_age_recent", {s["id"] for s in r["signals"]})  # 20 days >= 14-day threshold


class ExternalIntelligence(AppTestCase):
    def test_confirmed_by_google_overrides_official_domain_and_clean_heuristics(self):
        self.svc.analyzer.gsb = FakeIntel("google_safe_browsing", "malicious", confirmed=True,
                                          classification="phishing", threats=["phishing / social engineering"])
        r = self.scan("https://portal.binghamuni.edu.ng/login")
        self.assertEqual(r["verdict"], "Confirmed Phishing")
        self.assertEqual(r["score"], 100)
        self.assertEqual(r["confidence"], "high")
        self.assertEqual(r["external_reputation"]["overall"], "confirmed_malicious")
        cats = {e["category"] for e in r["evidence"]}
        self.assertIn("confirmed_malicious_external", cats)

    def test_malware_classification_gives_malicious(self):
        self.svc.analyzer.vt = FakeIntel("virustotal", "malicious", confirmed=True, classification="malware",
                                         threats=["9 security vendors flagged this URL"])
        r = self.scan("https://example.org/download.exe")
        self.assertEqual(r["verdict"], "Malicious")

    def test_low_vt_detections_are_a_warning_not_a_confirmation(self):
        self.svc.analyzer.vt = FakeIntel("virustotal", "flagged", threats=["2 security vendor(s) flagged this URL"])
        r = self.scan("https://example.org/x")
        self.assertEqual(r["verdict"], "Suspicious")
        self.assertIn("external_flagged_low", {s["id"] for s in r["signals"]})

    def test_clean_external_on_established_domain_gives_no_known_threat(self):
        self.svc.analyzer.rdap = FakeRDAP(days=900)
        self.svc.analyzer.gsb = FakeIntel("google_safe_browsing", "clean")
        r = self.scan("https://www.example.org/about")
        self.assertEqual(r["verdict"], "No Known Threat Detected")
        self.assertEqual(r["confidence"], "medium")
        self.assertIn("no_known_threat", {e["category"] for e in r["evidence"]})

    def test_clean_external_on_brand_new_domain_is_not_trusted(self):
        self.svc.analyzer.rdap = FakeRDAP(days=2)
        self.svc.analyzer.gsb = FakeIntel("google_safe_browsing", "clean")
        r = self.scan("https://www.example.org/about")
        self.assertNotEqual(r["verdict"], "No Known Threat Detected")

    def test_official_domain_with_clean_external_has_high_confidence(self):
        self.svc.analyzer.gsb = FakeIntel("google_safe_browsing", "clean")
        r = self.scan("https://binghamuni.edu.ng")
        self.assertEqual((r["verdict"], r["confidence"]), ("No Known Threat Detected", "high"))

    def test_google_unavailable_is_not_reported_as_safe(self):
        self.svc.analyzer.rdap = FakeRDAP(days=900)
        self.svc.analyzer.gsb = FakeIntel("google_safe_browsing", "unavailable", detail="timeout")
        r = self.scan("https://www.example.org/about")
        self.assertEqual(r["verdict"], "Unknown / Unverified")
        self.assertEqual(r["external_reputation"]["overall"], "unable_to_verify")
        self.assertIn("unable_to_verify", {e["category"] for e in r["evidence"]})

    def test_virustotal_unavailable_is_not_reported_as_safe(self):
        self.svc.analyzer.rdap = FakeRDAP(days=900)
        self.svc.analyzer.vt = FakeIntel("virustotal", "rate_limited")
        r = self.scan("https://www.example.org/about")
        self.assertEqual(r["verdict"], "Unknown / Unverified")

    def test_one_source_clean_other_unavailable(self):
        self.svc.analyzer.rdap = FakeRDAP(days=900)
        self.svc.analyzer.gsb = FakeIntel("google_safe_browsing", "clean")
        self.svc.analyzer.vt = FakeIntel("virustotal", "unavailable")
        r = self.scan("https://www.example.org/about")
        cats = {e["category"] for e in r["evidence"]}
        self.assertTrue({"no_known_threat", "unable_to_verify"} <= cats)

    def test_real_clients_with_failing_transport_never_crash_the_scan(self):
        app = self.make_app(gsb_api_key="TOPSECRET-GSB-KEY", vt_api_key="TOPSECRET-VT-KEY")
        svc = app.extensions["cybershield"]
        svc.analyzer.rdap = FakeRDAP(days=None)
        svc.gsb.http = FakeHttp(lambda m, u, kw: HttpError("timeout"))
        svc.vt.http = FakeHttp(lambda m, u, kw: resp(500, {}))
        r = app.test_client().post("/api/analyze", json={"url": "https://www.example.org/a"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json["external_reputation"]["overall"], "unable_to_verify")
        self.assertNotIn("TOPSECRET", r.get_data(as_text=True))  # keys never reach the browser
        self.assertNotIn("TOPSECRET", json.dumps(r.json))

    def test_private_and_ip_targets_are_never_sent_to_third_parties(self):
        gsb, vt = FakeIntel("google_safe_browsing", "clean"), FakeIntel("virustotal", "clean")
        self.svc.analyzer.gsb, self.svc.analyzer.vt = gsb, vt
        r = self.scan("http://192.168.1.10/admin")
        self.assertEqual((gsb.calls, vt.calls), ([], []))
        self.assertIn("raw_ip", {s["id"] for s in r["signals"]})

    def test_urls_sent_externally_have_credentials_and_fragments_removed(self):
        gsb = FakeIntel("google_safe_browsing", "clean")
        self.svc.analyzer.gsb = gsb
        self.scan("https://user:hunter2@www.example.org/a#frag")
        self.assertEqual(len(gsb.calls), 1)
        self.assertNotIn("hunter2", gsb.calls[0])
        self.assertNotIn("#", gsb.calls[0])
