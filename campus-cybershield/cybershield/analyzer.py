"""Orchestrates one URL scan: heuristics + RDAP + external intelligence + community.

Slow lookups (RDAP, Google Safe Browsing, VirusTotal) run concurrently on a small
thread pool so a scan costs roughly the slowest single timeout, not their sum.
Worker threads never touch the database or Flask context; caching of RDAP results is
done on the request thread.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout

from . import community as community_mod
from .config import Settings
from .domains import ParsedURL, TrustedRegistry, parse_url
from .heuristics import HeuristicResult, analyze_heuristics
from .intel import ExternalResult, SafeBrowsingClient, VirusTotalClient
from .rdap import RDAPCache, RDAPClient, RDAPResult
from .scoring import DISCLAIMER, ExternalSummary, decide, total_score
from .signals import Signal

ANALYSIS_VERSION = 2
SOURCE_LABELS = {"google_safe_browsing": "Google Safe Browsing", "virustotal": "VirusTotal"}


class Analyzer:
    def __init__(self, settings: Settings, registry: TrustedRegistry, rdap: RDAPClient,
                 gsb: SafeBrowsingClient, vt: VirusTotalClient, executor: ThreadPoolExecutor | None = None):
        self.settings = settings
        self.registry = registry
        self.rdap = rdap
        self.gsb = gsb
        self.vt = vt
        self.executor = executor or ThreadPoolExecutor(max_workers=6, thread_name_prefix="cs-intel")

    # ------------------------------------------------------------- offline-only
    def heuristic(self, parsed: ParsedURL) -> HeuristicResult:
        return analyze_heuristics(parsed, self.registry, self.settings)

    def is_suspicious(self, url_or_parsed) -> bool:
        """Heuristics only (no network). Used to classify a first community report."""
        parsed = url_or_parsed
        if isinstance(url_or_parsed, str):
            parsed, err = parse_url(url_or_parsed)
            if err:
                return False
        h = self.heuristic(parsed)
        return total_score(h.signals, self.settings) >= self.settings.suspicious_min

    # ------------------------------------------------------------------ helpers
    def _age_signal(self, age_days: int, claims: list[str]) -> Signal | None:
        s, W = self.settings, self.settings.weights
        sens = "_sensitive" if claims else ""
        about = f" and the site presents itself as {claims[0]}" if claims else ""
        if age_days < s.domain_age_strong_days:
            return Signal("domain_age_strong" + sens, "domain_age", "domain_age", W["domain_age_strong" + sens],
                          "Domain registered only days ago",
                          f"The domain was registered {age_days} day(s) ago{about}. Newly registered domains are a strong "
                          "warning sign, though not proof of fraud.", [str(age_days)])
        if age_days < s.domain_age_days:
            return Signal("domain_age_recent" + sens, "domain_age", "domain_age", W["domain_age_recent" + sens],
                          "Recently registered domain",
                          f"The domain was registered {age_days} days ago (less than {s.domain_age_days}){about}. "
                          "This is a risk indicator, not proof of fraud.", [str(age_days)])
        return Signal("domain_age_established", "domain_age", "domain_age", 0, "Domain age",
                      f"The domain was registered {age_days} days ago. An older domain is not automatically trustworthy.",
                      [str(age_days)])

    def _safe(self, fut, source: str, default_factory):
        try:
            return fut.result(timeout=self.settings.external_timeout + 2 * self.settings.rdap_timeout + 2)
        except FutureTimeout:
            return default_factory("worker_timeout")
        except Exception:  # a worker must never take the scan down
            return default_factory("error")

    # ---------------------------------------------------------------- full scan
    def analyze(self, raw_url: object, conn=None) -> tuple[dict, int]:
        parsed, error = parse_url(raw_url)
        if error:
            return {"valid": False, "error": error, "code": "invalid_url"}, 400
        s = self.settings
        parts = parsed.parts
        h = self.heuristic(parsed)
        signals: list[Signal] = list(h.signals)
        official = h.official

        # ---- kick off network lookups -----------------------------------------
        public_target = (parts.is_ip and parts.ip_is_public) or (not parts.is_ip and bool(parts.registrable))
        rdap_future = ext_futures = None
        rdap_result: RDAPResult | None = None
        cache = RDAPCache(conn, s) if conn is not None else None
        if not s.enable_rdap:
            rdap_result = RDAPResult(parts.registrable, "disabled")
        elif parts.is_ip or not parts.registrable or official:
            rdap_result = RDAPResult(parts.registrable, "unsupported_tld" if not parts.is_ip else "error",
                                     detail="not_applicable")
        else:
            rdap_result = cache.get(parts.registrable) if cache else None
            if rdap_result is None:
                rdap_future = self.executor.submit(self.rdap.fetch, parts.registrable, parts.suffix)
        if public_target:
            ext_futures = {"google_safe_browsing": self.executor.submit(self.gsb.check, parsed.normalized),
                           "virustotal": self.executor.submit(self.vt.check, parsed.normalized)}

        comm = community_mod.lookup(conn, s, parsed) if conn is not None else None

        # ---- collect ---------------------------------------------------------------
        if rdap_future is not None:
            rdap_result = self._safe(rdap_future, "rdap", lambda d: RDAPResult(parts.registrable, "error", detail=d))
            # A lookup that merely outlived our wait is not cached; real failures (incl. network
            # timeouts reported by the client) are cached briefly so a dead registry is not hammered.
            if cache is not None and rdap_result.detail != "worker_timeout":
                cache.put(rdap_result)
        externals: dict[str, ExternalResult] = {}
        for name, client in (("google_safe_browsing", self.gsb), ("virustotal", self.vt)):
            if ext_futures:
                externals[name] = self._safe(ext_futures[name], name,
                                             lambda d, n=name: ExternalResult(n, "unavailable", detail=d))
            else:
                externals[name] = ExternalResult(name, "unavailable", detail="private_or_unresolvable_target")

        # ---- domain age -------------------------------------------------------------
        age_days = rdap_result.age_days if rdap_result and rdap_result.status == "ok" else None
        if age_days is not None:
            sig = self._age_signal(age_days, h.claims)
            if sig:
                signals.append(sig)
        elif rdap_result and rdap_result.status not in ("disabled",) and not official and not parts.is_ip:
            signals.append(Signal("domain_age_unavailable", "domain_age", "domain_age", 0, "Registration age unavailable",
                                  "We could not determine when this domain was registered, so no age-based judgement was made."))

        # ---- external intelligence ----------------------------------------------------
        ext = ExternalSummary()
        for name, r in externals.items():
            label = SOURCE_LABELS[name]
            if r.confirmed:
                ext.confirmed = True
                if r.classification == "phishing" or ext.classification is None:
                    ext.classification = r.classification
                signals.append(Signal("external_confirmed", "external", "external", 100,
                                      f"Flagged as dangerous by {label}",
                                      f"{label} lists this URL as {', '.join(r.threats) or 'malicious'}.", r.threats))
            elif r.status == "flagged":
                signals.append(Signal("external_flagged_low", "external", "external", s.weights["external_flagged_low"],
                                      f"Some warnings from {label}",
                                      f"{label}: {', '.join(r.threats)}. Below our confirmation threshold, so treated as a warning sign.",
                                      r.threats))
            elif r.clean:
                ext.clean_sources.append(label)
            else:
                ext.unverified_sources.append(label)

        # ---- community --------------------------------------------------------------
        community_confirmed = False
        if comm:
            rep = comm["url_report"]
            if rep:
                if rep["confirmed"]:
                    community_confirmed = True
                    signals.append(Signal("community_confirmed", "community", "community", 100,
                                          "Confirmed phishing by verified student reports",
                                          f"{rep['verified_reporters']} verified students reported this exact link and it reached the "
                                          "confirmation threshold.", []))
                else:
                    if rep["verified_reporters"] >= 1:
                        w = min(s.weights["community_verified_cap"], s.weights["community_verified_base"] +
                                s.weights["community_verified_per_extra"] * (rep["verified_reporters"] - 1))
                        signals.append(Signal("community_verified_reports", "community", "community", w,
                                              "Reported by verified students",
                                              f"{rep['verified_reporters']} verified student(s) reported this link; it is pending "
                                              "further confirmation.", []))
                    if rep["anonymous_reports"] >= 1:
                        w = min(s.weights["community_anonymous_cap"], s.weights["community_anonymous_each"] * rep["anonymous_reports"])
                        signals.append(Signal("community_anonymous_reports", "community", "community", w,
                                              "Reported by unverified users (lower confidence)",
                                              f"{rep['anonymous_reports']} unverified report(s). These are weak signals because "
                                              "anonymous sessions are easy to fake.", []))
            if comm["host_confirmed"] and not community_confirmed:
                signals.append(Signal("community_domain_confirmed", "community", "community", s.weights["community_domain_confirmed"],
                                      "Another page on this site is a confirmed phishing report",
                                      "A different URL on the same hostname was confirmed as phishing by verified students.", []))

        # ---- verdict ---------------------------------------------------------------------
        v = decide(signals, settings=s, official=official is not None, external=ext,
                   community_confirmed=community_confirmed, domain_age_days=age_days)
        order = sorted(signals, key=lambda x: (-x.weight, x.id))
        flags = [x.explanation for x in order if x.weight > 0 or x.id in ("official_domain_match", "domain_age_unavailable", "domain_age_established")]
        if not flags:
            flags = ["No known high-risk patterns were detected by the current rules."]

        return {
            "valid": True, "url": parsed.normalized, "domain": parsed.host, "registrable_domain": parts.registrable or None,
            "verdict": v.verdict, "risk_level": v.verdict, "risk_class": v.risk_class, "score": v.score,
            "confidence": v.confidence, "flags": flags, "signals": [x.to_dict() for x in order],
            "recommendation": v.recommendation, "disclaimer": DISCLAIMER,
            "domain_age": (rdap_result or RDAPResult(parts.registrable, "error")).to_dict(s.domain_age_days),
            "domain_age_days": age_days,
            "external_reputation": self._external_block(externals),
            "community": self._community_block(comm),
            "evidence": self._evidence(signals, externals, comm, official, ext),
            "official_domain": {"matched": True, "name": official.name, "domain": official.domain} if official else None,
            "analysis_version": ANALYSIS_VERSION,
        }, 200

    # -------------------------------------------------------------- response parts
    @staticmethod
    def _external_block(externals: dict[str, ExternalResult]) -> dict:
        rs = list(externals.values())
        if any(r.confirmed for r in rs):
            overall = "confirmed_malicious"
        elif any(r.status == "flagged" for r in rs):
            overall = "flagged"
        elif all(r.status == "not_configured" for r in rs):
            overall = "not_configured"
        elif any(r.clean for r in rs):
            overall = "no_known_threat"
        else:
            overall = "unable_to_verify"
        return {"overall": overall, "sources": {n: r.to_dict() for n, r in externals.items()}}

    @staticmethod
    def _community_block(comm: dict | None) -> dict:
        if comm is None:
            return {"checked": False}
        rep = comm["url_report"]
        return {
            "checked": True, "has_reports": comm["has_reports"], "confirmed": comm["confirmed"],
            "status": rep["status"] if rep else None,
            "report_id": rep["id"] if rep else None,
            "report_count": rep["report_count"] if rep else 0,
            "verified_reporters": rep["verified_reporters"] if rep else 0,
            "anonymous_reports": rep["anonymous_reports"] if rep else 0,
            "recent_reports_7d": rep["recent_reports_7d"] if rep else 0,
            "last_reported_at": rep["last_reported_at"] if rep else comm["same_host"]["last_reported_at"],
            "categories": rep["categories"] if rep else [{"name": c, "count": 1} for c in comm["same_host"]["categories"]],
            "votes": rep["votes"] if rep else None,
            "upvotes": rep["upvotes"] if rep else 0, "downvotes": rep["downvotes"] if rep else 0,
            "same_host_reports": comm["same_host"]["count"], "same_host_confirmed": comm["same_host"]["confirmed"],
            "note": comm["note"],
        }

    def _evidence(self, signals, externals, comm, official, ext: ExternalSummary) -> list[dict]:
        """The five clearly separated evidence categories requested for the UI."""
        out = []
        if ext.confirmed:
            names = [SOURCE_LABELS[n] for n, r in externals.items() if r.confirmed]
            out.append({"category": "confirmed_malicious_external", "label": "Confirmed malicious by external intelligence",
                        "detail": "Reported by " + ", ".join(names) + "."})
        heur = [x for x in signals if x.weight > 0 and x.source in ("url_analysis", "impersonation", "domain_age")]
        if heur:
            out.append({"category": "flagged_heuristics", "label": "Flagged by heuristics",
                        "detail": "; ".join(x.title for x in sorted(heur, key=lambda y: -y.weight)[:4])})
        if comm and comm["has_reports"]:
            rep = comm["url_report"]
            if rep:
                detail = f"{rep['report_count']} report(s), status: {rep['status']}."
            else:
                detail = f"{comm['same_host']['count']} report(s) on other pages of this site."
            out.append({"category": "community_reported", "label": "Community reported", "detail": detail})
        if ext.clean_sources:
            out.append({"category": "no_known_threat", "label": "No known threat found",
                        "detail": "No match in " + ", ".join(ext.clean_sources) + "."})
        if official:
            out.append({"category": "no_known_threat", "label": "Official domain",
                        "detail": f"Matches the trusted domain for {official.name}."})
        unverified = []
        for n, r in externals.items():
            if not r.clean and not r.confirmed and r.status != "flagged":
                why = {"not_configured": "not configured", "not_found": "no record for this URL",
                       "stale": "only an old analysis exists", "rate_limited": "rate limited"}.get(r.status, "unavailable")
                unverified.append(f"{SOURCE_LABELS[n]} ({why})")
        if unverified:
            out.append({"category": "unable_to_verify", "label": "Unable to verify",
                        "detail": "Could not get a reputation result from: " + ", ".join(unverified) + "."})
        return out
