"""Community reporting: dedupe, evidence, verified-vs-anonymous trust, voting, confirmation policy, lookup."""
from cybershield.community import Identity
from cybershield.db import transaction

from .base import AppTestCase, FakeIntel

URL = "https://billnova.online/fg50k"
OFFICIAL_URL = "https://binghamuni.edu.ng/news"


class ReportingBasics(AppTestCase):
    def report(self, client=None, token=None, url=URL, desc="Got this text claiming a government grant", cat="Fake giveaway"):
        c = client or self.client
        return self.post(c, "/api/reports", {"url": url, "description": desc, "category": cat}, token)

    def test_first_report_with_suspicious_indicators_is_pending(self):
        r = self.report()
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.json["report"]["status"], "Suspicious (Pending Verification)")
        self.assertFalse(r.json["duplicate"])

    def test_first_report_without_indicators_is_unverified(self):
        r = self.report(url="https://harmless-looking.example.org/page")
        self.assertEqual(r.json["report"]["status"], "Community Reported - Unverified")

    def test_verified_first_report_is_pending_even_without_indicators(self):
        c, tok = self.login("alice")
        r = self.report(c, tok, url="https://harmless-looking.example.org/page")
        self.assertEqual(r.json["report"]["status"], "Suspicious (Pending Verification)")

    def test_legacy_fields_present(self):
        self.report()
        rep = self.client.get("/api/reports").json["reports"][0]
        for k in ("id", "url", "description", "category", "created_at", "status", "upvotes", "downvotes"):
            self.assertIn(k, rep)
        self.assertEqual(self.client.get("/api/reports").json["total_reports"], 1)

    def test_validation(self):
        for payload in ({"url": "nope nope", "description": "long enough text", "category": "Phishing"},
                        {"url": URL, "description": "short", "category": "Phishing"},
                        {"url": URL, "description": "x" * 1001, "category": "Phishing"},
                        {"url": URL, "description": "long enough text", "category": "Bogus"},
                        {"url": URL, "description": 5, "category": "Phishing"}):
            r = self.post(self.client, "/api/reports", payload)
            self.assertEqual(r.status_code, 400, payload)
            self.assertIn("error", r.json)

    def test_control_characters_stripped_from_description(self):
        self.report(desc="line one\x00\x07 and more text here")
        d = self.client.get("/api/reports").json["reports"][0]["description"]
        self.assertNotIn("\x00", d)
        self.assertNotIn("\x07", d)

    def test_sql_injection_attempts_are_inert(self):
        payload = "https://example.org/x?q=1';DROP%20TABLE%20reports;--"
        r = self.post(self.client, "/api/reports", {"url": payload, "description": "'); DROP TABLE votes;-- bad", "category": "Phishing"})
        self.assertEqual(r.status_code, 201)
        self.assertEqual(self.client.get("/api/reports").status_code, 200)
        self.assertEqual(self.client.get("/api/reports").json["total_reports"], 1)

    def test_html_in_description_is_stored_verbatim_for_the_client_to_escape(self):
        self.report(desc="<script>alert(1)</script> phishing text")
        self.assertIn("<script>", self.client.get("/api/reports").json["reports"][0]["description"])
        self.assertEqual(self.client.get("/api/reports").mimetype, "application/json")


class Deduplication(AppTestCase):
    def test_same_normalised_url_adds_evidence_instead_of_a_new_report(self):
        r1 = self.post(self.client, "/api/reports", {"url": "https://Example.org/Path/?utm_source=x", "description": "first report text", "category": "Phishing"})
        other = self.app.test_client()
        r2 = self.post(other, "/api/reports", {"url": "example.org/Path?utm_campaign=y", "description": "second report text", "category": "Payment scam"})
        self.assertEqual((r1.status_code, r2.status_code), (201, 200))
        self.assertTrue(r2.json["duplicate"])
        self.assertEqual(r2.json["report"]["id"], r1.json["report"]["id"])
        self.assertEqual(r2.json["report"]["report_count"], 2)
        self.assertEqual(self.client.get("/api/reports").json["total_reports"], 1)
        names = {c["name"] for c in r2.json["report"]["categories"]}
        self.assertEqual(names, {"Phishing", "Payment scam"})

    def test_explicit_evidence_endpoint_and_evidence_listing(self):
        rid = self.post(self.client, "/api/reports", {"url": URL, "description": "first report text", "category": "Phishing"}).json["report"]["id"]
        o = self.app.test_client()
        r = self.post(o, f"/api/reports/{rid}/evidence", {"description": "I also received this by SMS", "category": "Phishing"})
        self.assertEqual(r.status_code, 200)
        detail = self.client.get(f"/api/reports/{rid}").json["report"]
        self.assertEqual(len(detail["evidence"]), 2)
        self.assertNotIn("user_id", str(detail["evidence"]))  # no reporter identity exposed
        self.assertEqual(self.post(o, "/api/reports/9999/evidence", {"description": "text text text", "category": "Phishing"}).status_code, 404)

    def test_same_reporter_cannot_inflate_a_report(self):
        c, tok = self.login("bob")
        body = {"url": URL, "description": "first report text", "category": "Phishing"}
        self.assertEqual(self.post(c, "/api/reports", body, tok).status_code, 201)
        r = self.post(c, "/api/reports", body, tok)
        self.assertEqual((r.status_code, r.json["code"]), (409, "already_reported"))
        self.assertEqual(self.client.get("/api/reports").json["reports"][0]["report_count"], 1)

    def test_same_anonymous_session_cannot_repeat_either(self):
        body = {"url": URL, "description": "first report text", "category": "Phishing"}
        tok = self.csrf(self.client)
        self.assertEqual(self.post(self.client, "/api/reports", body, tok).status_code, 201)
        self.assertEqual(self.post(self.client, "/api/reports", body, tok).status_code, 409)


class ConfirmationPolicy(AppTestCase):
    def three_verified(self, url=URL, n=3, start=0):
        out = None
        for name in ("s1", "s2", "s3", "s4", "s5")[start:start + n]:
            c, tok = self.login(name)
            out = self.post(c, "/api/reports", {"url": url, "description": f"{name} saw this scam link", "category": "Phishing"}, tok)
            self.assertIn(out.status_code, (200, 201), out.json)
        return out.json["report"]

    def test_three_independent_verified_reports_confirm(self):
        self.assertEqual(self.three_verified(n=2)["status"], "Suspicious (Pending Verification)")
        self.assertEqual(self.three_verified(n=1, start=2)["status"], "Confirmed Phishing")  # third distinct verified student

    def test_threshold_is_configurable(self):
        app = self.make_app(confirm_min_verified_reporters=2)
        self.app = app
        self.svc = app.extensions["cybershield"]
        self.mailer = self.svc.mailer
        self.assertEqual(self.three_verified(n=2)["status"], "Confirmed Phishing")

    def test_anonymous_reports_never_confirm(self):
        for i in range(8):  # eight different anonymous sessions
            r = self.post(self.app.test_client(), "/api/reports", {"url": URL, "description": f"anon report number {i}", "category": "Phishing"})
        rep = r.json["report"]
        self.assertEqual(rep["report_count"], 8)
        self.assertEqual(rep["verified_reporters"], 0)
        self.assertNotEqual(rep["status"], "Confirmed Phishing")
        self.assertEqual(rep["confidence"], "low")

    def test_two_verified_plus_many_anonymous_still_not_confirmed(self):
        self.three_verified(n=2)
        for i in range(10):
            r = self.post(self.app.test_client(), "/api/reports", {"url": URL, "description": f"anon number {i} text", "category": "Phishing"})
        self.assertNotEqual(r.json["report"]["status"], "Confirmed Phishing")

    def test_cookie_reset_cannot_manufacture_verified_identities(self):
        for _ in range(5):
            c = self.app.test_client()  # brand-new cookie jar each time
            r = self.post(c, "/api/reports", {"url": URL, "description": "fresh session report", "category": "Phishing"})
        self.assertEqual(r.json["report"]["verified_reporters"], 0)

    def test_plus_aliases_of_one_mailbox_count_once(self):
        for alias in ("sam+a", "sam+b", "sam+c"):
            c, tok = self.login(alias)
            r = self.post(c, "/api/reports", {"url": URL, "description": "same person again here", "category": "Phishing"}, tok)
        self.assertEqual(r.status_code, 409)
        self.assertEqual(self.client.get("/api/reports").json["reports"][0]["verified_reporters"], 1)

    def test_verified_not_helpful_majority_blocks_confirmation(self):
        self.three_verified(n=2)
        rid = self.client.get("/api/reports").json["reports"][0]["id"]
        for name in ("v1", "v2", "v3", "v4", "v5"):
            c, tok = self.login(name)
            self.post(c, f"/api/reports/{rid}/vote", {"value": -1}, tok)
        c, tok = self.login("s3")
        r = self.post(c, "/api/reports", {"url": URL, "description": "third reporter text", "category": "Phishing"}, tok)
        self.assertEqual(r.json["report"]["status"], "Suspicious (Pending Verification)")  # disputed: 5 > 2 reporters + 0 helpful

    def test_confirmation_is_sticky_and_votes_cannot_erase_it(self):
        rep = self.three_verified()
        for i in range(12):
            c, tok = self.login(f"hater{i}")
            r = self.post(c, f"/api/reports/{rep['id']}/vote", {"value": -1}, tok)
        self.assertEqual(r.json["report"]["status"], "Confirmed Phishing")

    def test_official_domains_are_never_auto_confirmed_by_the_crowd(self):
        rep = self.three_verified(url=OFFICIAL_URL)
        self.assertEqual(rep["verified_reporters"], 3)
        self.assertEqual(rep["status"], "Suspicious (Pending Verification)")


class Voting(AppTestCase):
    def make_report(self):
        return self.post(self.client, "/api/reports", {"url": URL, "description": "first report text", "category": "Phishing"}).json["report"]["id"]

    def test_repeated_voting_by_same_verified_user_counts_once(self):
        rid = self.make_report()
        c, tok = self.login("voter")
        for _ in range(5):
            r = self.post(c, f"/api/reports/{rid}/vote", {"value": 1}, tok)
        self.assertEqual((r.json["report"]["upvotes"], r.json["report"]["downvotes"]), (1, 0))
        self.assertEqual(r.json["report"]["votes"]["verified_helpful"], 1)
        r = self.post(c, f"/api/reports/{rid}/vote", {"value": -1}, tok)  # changing your mind replaces the vote
        self.assertEqual((r.json["report"]["upvotes"], r.json["report"]["downvotes"]), (0, 1))

    def test_repeated_voting_by_same_anonymous_session_counts_once(self):
        rid = self.make_report()
        tok = self.csrf(self.client)
        for _ in range(4):
            r = self.post(self.client, f"/api/reports/{rid}/vote", {"value": 1}, tok)
        self.assertEqual(r.json["report"]["upvotes"], 1)
        self.assertEqual(r.json["report"]["votes"]["anonymous_helpful"], 1)
        self.assertEqual(r.json["report"]["votes"]["verified_helpful"], 0)

    def test_unique_voters_are_counted_separately(self):
        rid = self.make_report()
        for name, value in (("a1", 1), ("a2", 1), ("a3", -1)):
            c, tok = self.login(name)
            r = self.post(c, f"/api/reports/{rid}/vote", {"value": value}, tok)
        self.assertEqual((r.json["report"]["upvotes"], r.json["report"]["downvotes"]), (2, 1))

    def test_invalid_votes_and_missing_report(self):
        rid = self.make_report()
        for bad in (0, 2, "x", None, -5):
            self.assertEqual(self.post(self.client, f"/api/reports/{rid}/vote", {"value": bad}).status_code, 400, bad)
        self.assertEqual(self.post(self.client, "/api/reports/424242/vote", {"value": 1}).status_code, 404)

    def test_anonymous_participation_can_be_disabled(self):
        app = self.make_app(allow_anonymous_reports=False, allow_anonymous_votes=False)
        c = app.test_client()
        tok = c.get("/api/session").json["csrf_token"]
        r = c.post("/api/reports", json={"url": URL, "description": "first report text", "category": "Phishing"}, headers={"X-CSRF-Token": tok})
        self.assertEqual((r.status_code, r.json["code"]), (401, "verification_required"))


class CommunityLookupOnScan(AppTestCase):
    def test_reported_url_shows_counts_votes_categories_and_activity(self):
        c1, t1 = self.login("l1")
        rid = self.post(c1, "/api/reports", {"url": URL, "description": "scam text number one", "category": "Fake giveaway"}, t1).json["report"]["id"]
        self.post(self.app.test_client(), "/api/reports", {"url": URL, "description": "scam text number two", "category": "Phishing"})
        self.post(c1, f"/api/reports/{rid}/vote", {"value": 1}, t1)
        r = self.scan(URL)
        comm = r["community"]
        self.assertTrue(comm["has_reports"])
        self.assertEqual((comm["report_count"], comm["verified_reporters"], comm["anonymous_reports"]), (2, 1, 1))
        self.assertEqual(comm["upvotes"], 1)
        self.assertEqual({x["name"] for x in comm["categories"]}, {"Fake giveaway", "Phishing"})
        self.assertEqual(comm["recent_reports_7d"], 2)
        self.assertIsNotNone(comm["last_reported_at"])
        self.assertIn("community_reported", {e["category"] for e in r["evidence"]})
        self.assertIn("lower-confidence", comm["note"])

    def test_pending_report_raises_risk_but_does_not_confirm(self):
        before = self.scan("https://harmless-looking.example.org/page")["score"]
        c, tok = self.login("m1")
        self.post(c, "/api/reports", {"url": "https://harmless-looking.example.org/page", "description": "suspicious page here", "category": "Other"}, tok)
        r = self.scan("https://harmless-looking.example.org/page")
        self.assertGreater(r["score"], before)
        self.assertEqual(r["verdict"], "Suspicious")
        self.assertFalse(r["community"]["confirmed"])

    def test_confirmed_report_gives_prominent_confirmed_phishing_verdict(self):
        for name in ("c1", "c2", "c3"):
            c, tok = self.login(name)
            self.post(c, "/api/reports", {"url": "https://harmless-looking.example.org/page", "description": f"{name} says phishing", "category": "Phishing"}, tok)
        r = self.scan("https://harmless-looking.example.org/page?utm_source=x")  # normalises to the same URL
        self.assertEqual(r["verdict"], "Confirmed Phishing")
        self.assertEqual((r["score"], r["confidence"], r["risk_class"]), (100, "high", "critical"))
        self.assertTrue(r["community"]["confirmed"])
        self.assertEqual(r["community"]["verified_reporters"], 3)

    def test_trusted_domain_does_not_override_a_confirmed_community_report(self):
        conn = self.svc.db.connect()
        with transaction(conn):
            conn.execute("INSERT INTO reports(url,description,category,created_at,status,normalized_url,host,updated_at) "
                         "VALUES(?,?,?,?,?,?,?,?)", ("https://binghamuni.edu.ng/hacked", "compromised page", "Phishing", "2026-01-01T00:00:00+00:00",
                                                     "Confirmed Phishing", "https://binghamuni.edu.ng/hacked", "binghamuni.edu.ng", "2026-01-01T00:00:00+00:00"))
        conn.close()
        r = self.scan("https://binghamuni.edu.ng/hacked")
        self.assertEqual(r["verdict"], "Confirmed Phishing")
        self.assertTrue(r["official_domain"]["matched"])  # still reported as official, but not trusted blindly

    def test_negative_votes_cannot_erase_external_confirmation(self):
        rid = self.post(self.client, "/api/reports", {"url": URL, "description": "first report text", "category": "Phishing"}).json["report"]["id"]
        for i in range(6):
            c, tok = self.login(f"dn{i}")
            self.post(c, f"/api/reports/{rid}/vote", {"value": -1}, tok)
        self.svc.analyzer.gsb = FakeIntel("google_safe_browsing", "malicious", confirmed=True, classification="phishing", threats=["phishing"])
        r = self.scan(URL)
        self.assertEqual(r["verdict"], "Confirmed Phishing")
        self.assertEqual(r["community"]["downvotes"], 6)

    def test_confirmed_url_on_same_host_raises_risk_for_other_pages(self):
        for name in ("h1", "h2", "h3"):
            c, tok = self.login(name)
            self.post(c, "/api/reports", {"url": "https://scam-host.example.org/a", "description": f"{name} reports this", "category": "Phishing"}, tok)
        r = self.scan("https://scam-host.example.org/b")
        self.assertIn("community_domain_confirmed", {s["id"] for s in r["signals"]})
        self.assertEqual(r["verdict"], "High Risk")
        self.assertEqual(r["community"]["same_host_confirmed"], 1)

    def test_shared_hosting_domains_only_match_exact_urls(self):
        for name in ("g1", "g2", "g3"):
            c, tok = self.login(name)
            self.post(c, "/api/reports", {"url": "https://sites.google.com/view/evil", "description": f"{name} reports this", "category": "Phishing"}, tok)
        other = self.scan("https://sites.google.com/view/someone-elses-legit-site")
        self.assertNotIn("community_domain_confirmed", {s["id"] for s in other["signals"]})
        self.assertEqual(self.scan("https://sites.google.com/view/evil")["verdict"], "Confirmed Phishing")

    def test_unreported_url_has_empty_community_block(self):
        c = self.scan("https://nobody-reported-this.example.org")["community"]
        self.assertFalse(c["has_reports"])
        self.assertEqual(c["report_count"], 0)
