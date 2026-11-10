"""Offline detection engine: heuristics, impersonation, scoring and false positives."""
import unittest

from cybershield.config import load_settings
from cybershield.domains import TrustedRegistry, parse_url
from cybershield.heuristics import analyze_heuristics
from cybershield.scoring import (HIGH_RISK, NO_KNOWN_THREAT, SUSPICIOUS, UNKNOWN, ExternalSummary, decide,
                                 group_scores, total_score)
from cybershield.signals import Signal

S = load_settings({"APP_ENV": "testing"})
REG = TrustedRegistry.load(S.trusted_domains_file)


def assess(url):
    parsed, err = parse_url(url)
    assert err is None, err
    h = analyze_heuristics(parsed, REG, S)
    v = decide(h.signals, settings=S, official=bool(h.official), external=ExternalSummary(),
               community_confirmed=False, domain_age_days=None)
    return v, {s.id for s in h.signals if s.weight > 0}, h


class OfficialDomains(unittest.TestCase):
    def test_bingham_official_and_subdomain(self):
        for url in ("https://binghamuni.edu.ng", "https://portal.binghamuni.edu.ng/student/login"):
            v, ids, h = assess(url)
            self.assertEqual(v.verdict, NO_KNOWN_THREAT, url)
            self.assertEqual(h.official.domain, "binghamuni.edu.ng")
            self.assertEqual(ids, set())

    def test_jamb_official(self):
        v, ids, h = assess("https://www.jamb.gov.ng/results")
        self.assertEqual(v.verdict, NO_KNOWN_THREAT)
        self.assertEqual(h.official.domain, "jamb.gov.ng")

    def test_suffix_boundary(self):
        # 'evilbinghamuni.edu.ng' must not be treated as a subdomain of the official domain
        self.assertIsNone(REG.match("evilbinghamuni.edu.ng"))
        v, ids, _ = assess("https://evilbinghamuni.edu.ng/login")
        self.assertNotEqual(v.verdict, NO_KNOWN_THREAT)


class Impersonation(unittest.TestCase):
    def test_bingham_lookalikes(self):
        cases = {
            "https://binghamuni-login.com": "brand_in_domain",
            "https://binghamuni.edu.ng.security-update.com": "official_as_subdomain",
            "https://binghamunl.edu.ng": "homoglyph",
            "https://b1nghamuni.com/login": "homoglyph",
            "https://binghamuni.com/apply": "brand_tld_swap",
            "https://binghamuni.secure-login.xyz": "brand_in_subdomain",
            "https://binghamuniversity.com": "brand_in_domain",
            "https://bingamuni.edu.ng": "lookalike_typo",
        }
        for url, expected in cases.items():
            v, ids, _ = assess(url)
            self.assertIn(expected, ids, url)
            self.assertIn(v.verdict, (SUSPICIOUS, HIGH_RISK), url)

    def test_jamb_lookalikes(self):
        for url in ("https://jamb-portal-students.net", "https://jarnb.org.ng", "https://jamb-results-2025.com",
                    "https://jamb.com"):
            v, ids, _ = assess(url)
            self.assertIn(v.verdict, (SUSPICIOUS, HIGH_RISK), url)
            self.assertTrue(ids & {"brand_in_domain", "homoglyph", "brand_tld_swap"}, url)

    def test_no_false_positive_on_similar_real_words(self):
        for url in ("https://binghamton.edu/admissions", "https://doorjamb.com", "https://bingham-law.com",
                    "https://jambalaya-recipes.com"):
            v, ids, _ = assess(url)
            self.assertFalse(ids & {"brand_in_domain", "homoglyph", "lookalike_typo", "brand_tld_swap"}, (url, ids))

    def test_allowlist_for_known_legitimate_lookalike(self):
        s = load_settings({"APP_ENV": "testing"}, impersonation_allowlist=("binghamuni.com",))
        parsed, _ = parse_url("https://binghamuni.com")
        h = analyze_heuristics(parsed, REG, s)
        self.assertFalse([x for x in h.signals if x.group == "impersonation"])

    def test_registry_is_extendable(self):
        reg = TrustedRegistry.load(S.trusted_domains_file, extra=["unilag.edu.ng"])
        self.assertEqual(reg.match("mail.unilag.edu.ng").domain, "unilag.edu.ng")
        parsed, _ = parse_url("https://unilag-portal.com")
        h = analyze_heuristics(parsed, reg, S)
        self.assertIn("brand_in_domain", {x.id for x in h.signals})


class StructureAndKeywords(unittest.TestCase):
    def test_raw_ip(self):
        v, ids, _ = assess("http://203.0.113.9/login")
        self.assertIn("raw_ip", ids)
        self.assertNotEqual(v.verdict, NO_KNOWN_THREAT)

    def test_obfuscated_ip(self):
        _, ids, _ = assess("http://3232235777/")
        self.assertTrue({"raw_ip", "obfuscated_ip"} <= ids)

    def test_excessive_subdomains(self):
        _, ids, _ = assess("https://a.b.c.d.e.example.com/")
        self.assertIn("excessive_subdomains_severe", ids)
        _, ids, _ = assess("https://a.b.c.d.example.com/")
        self.assertIn("excessive_subdomains", ids)
        _, ids, _ = assess("https://www.mail.example.com/")
        self.assertNotIn("excessive_subdomains", ids)

    def test_userinfo(self):
        _, ids, _ = assess("https://binghamuni.edu.ng@evil.example.com/")
        self.assertTrue({"userinfo", "userinfo_domain_like"} <= ids)

    def test_shortener_and_http(self):
        _, ids, _ = assess("http://bit.ly/abc123")
        self.assertTrue({"shortener", "no_https"} <= ids)

    def test_punycode_mixed_script(self):
        # Cyrillic 'а' + Latin letters
        _, ids, _ = assess("https://аpple.com")
        self.assertTrue({"punycode", "mixed_script"} <= ids)

    def test_suspicious_encoding(self):
        _, ids, _ = assess("https://example.com/%252e%252e/%2Fadmin")
        self.assertIn("suspicious_encoding", ids)

    def test_fake_government_grant(self):
        v, ids, h = assess("https://billnova.online/fg50k")
        self.assertEqual(v.verdict, HIGH_RISK)
        self.assertTrue({"high_risk_term", "combo_official_claim"} <= ids)
        self.assertTrue(h.claims)

    def test_phishing_hostname_with_stuffed_keywords(self):
        v, ids, _ = assess("https://secure-login-update.example-bank.xyz/verify-account")
        self.assertEqual(v.verdict, HIGH_RISK)
        self.assertIn("combo_credential_lure", ids)

    def test_separator_insensitive_matching(self):
        for url in ("https://x.example/verify_account", "https://x.example/verifyaccount", "https://x.example/Verify-Account"):
            _, ids, _ = assess(url)
            self.assertIn("high_risk_term", ids, url)

    def test_keyword_in_query_string(self):
        _, ids, _ = assess("https://example.com/redirect?to=claim-prize")
        self.assertIn("high_risk_term", ids)


class FalsePositives(unittest.TestCase):
    """Ordinary sites must never be rated Suspicious or worse just for common words."""

    URLS = (
        "https://github.com/login", "https://accounts.google.com/signin/v2/identifier", "https://en.wikipedia.org/wiki/Phishing",
        "https://www.example.com/support/account/update", "https://secure.examplebank.com/login/update",
        "https://shop.example.com/gift-card/buy", "https://example.org/password-reset", "https://news.example.com/bonus-tips",
        "https://www.bbc.co.uk/news", "https://learn.microsoft.com/en-us/azure/", "https://paystack.com/pricing",
        "https://example.com/free-trial", "https://help.example.com/support/webmail",
    )

    def test_not_flagged(self):
        for url in self.URLS:
            v, ids, _ = assess(url)
            self.assertIn(v.verdict, (UNKNOWN, NO_KNOWN_THREAT), (url, v.score, ids))
            self.assertLess(v.score, S.suspicious_min, url)

    def test_single_common_word_is_weak(self):
        v, _, _ = assess("https://example.com/login")
        self.assertLessEqual(v.score, 5)

    def test_unknown_not_safe(self):
        v, _, _ = assess("https://en.wikipedia.org/wiki/Phishing")
        self.assertEqual(v.verdict, UNKNOWN)  # never "safe" just because nothing matched


class ScoringEngine(unittest.TestCase):
    def test_correlated_signals_not_double_counted(self):
        sigs = [Signal("a", "impersonation", "impersonation", 40, "", ""), Signal("b", "impersonation", "impersonation", 40, "", ""),
                Signal("c", "impersonation", "impersonation", 40, "", "")]
        # 40 + 25% of 80 = 60 (the group cap), not 120
        self.assertEqual(group_scores(sigs, S)["impersonation"], 60)
        self.assertEqual(total_score(sigs, S), 60)

    def test_weights_are_configurable(self):
        s = load_settings({"APP_ENV": "testing", "SUSPICIOUS_MIN_SCORE": "5", "HIGH_RISK_MIN_SCORE": "9"})
        parsed, _ = parse_url("http://bit.ly/x")
        h = analyze_heuristics(parsed, REG, s)
        v = decide(h.signals, settings=s, official=False, external=ExternalSummary(), community_confirmed=False, domain_age_days=None)
        self.assertEqual(v.verdict, HIGH_RISK)  # 10 >= 9 with the lowered thresholds

    def test_scoring_file_override(self):
        import json, os, tempfile
        path = os.path.join(tempfile.mkdtemp(), "s.json")
        with open(path, "w") as fh:
            json.dump({"weights": {"shortener": 50}, "high_risk_terms": {"nitro-drop": 30}}, fh)
        s = load_settings({"APP_ENV": "testing", "SCORING_CONFIG_FILE": path})
        self.assertEqual(s.weights["shortener"], 50)
        self.assertIn("nitro-drop", s.high_risk_terms)
        self.assertEqual(s.weights["raw_ip"], 15)  # untouched defaults remain


class UrlParsing(unittest.TestCase):
    def test_invalid_inputs(self):
        for bad in ("", "   ", "javascript:alert(1)", "ftp://example.com", "http://", "localhost", "https://exa mple.com",
                    "a" * 3000, None, 123, "https://a..b.com", "http://example.com:99999", "https://-bad-.com"):
            parsed, err = parse_url(bad)
            self.assertIsNone(parsed, bad)
            self.assertTrue(err, bad)

    def test_normalisation_for_dedupe(self):
        a, _ = parse_url("HTTPS://Example.COM:443/path/?utm_source=x&b=2&a=1#frag")
        b, _ = parse_url("example.com/path?a=1&b=2")
        self.assertEqual(a.normalized, b.normalized)

    def test_credentials_stripped_from_normalised_form(self):
        p, _ = parse_url("https://user:secret@example.com/x")
        self.assertNotIn("secret", p.normalized)
        self.assertTrue(p.has_userinfo)

    def test_registrable_domain_uses_public_suffix(self):
        p, _ = parse_url("https://portal.binghamuni.edu.ng")
        self.assertEqual(p.parts.registrable, "binghamuni.edu.ng")
        p, _ = parse_url("https://a.b.example.co.uk")
        self.assertEqual(p.parts.registrable, "example.co.uk")


class TldextractIntegration(unittest.TestCase):
    """tldextract could not be installed in the build sandbox, so this checks only our glue code against a
    stand-in with the same interface (subdomain/domain/suffix attributes). Run the real thing in CI."""

    def test_split_host_uses_tldextract_when_present(self):
        from types import SimpleNamespace
        from cybershield import domains
        calls = []

        def fake(host):
            calls.append(host)
            return SimpleNamespace(subdomain="portal", domain="binghamuni", suffix="edu.ng")
        original = domains._EXTRACTOR
        domains._EXTRACTOR = fake
        try:
            parts = domains.split_host("portal.binghamuni.edu.ng")
        finally:
            domains._EXTRACTOR = original
        self.assertEqual(calls, ["portal.binghamuni.edu.ng"])
        self.assertEqual((parts.registrable, parts.subdomain, parts.suffix), ("binghamuni.edu.ng", "portal", "edu.ng"))

    def test_unknown_suffix_yields_no_registrable_domain(self):
        from types import SimpleNamespace
        from cybershield import domains
        original = domains._EXTRACTOR
        domains._EXTRACTOR = lambda host: SimpleNamespace(subdomain="", domain="intranet", suffix="")
        try:
            self.assertEqual(domains.split_host("intranet").registrable, "")
        finally:
            domains._EXTRACTOR = original


if __name__ == "__main__":
    unittest.main()
