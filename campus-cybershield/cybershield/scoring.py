"""Centralised, explainable risk scoring and verdict logic.

Pure functions: no I/O, no Flask. All numbers come from `Settings`.

Verdict precedence (highest first):
  1. confirmed by external threat intelligence   -> Confirmed Phishing / Malicious
  2. confirmed by verified community reports      -> Confirmed Phishing
  3. weighted score >= high_risk_min              -> High Risk
  4. weighted score >= suspicious_min             -> Suspicious
  5. otherwise "No Known Threat Detected" ONLY with positive evidence of trust
     (official registry match, or a clean external result on an established domain);
     anything else is "Unknown / Unverified" - never "Safe" by default.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from .config import Settings
from .signals import Signal

CONFIRMED_PHISHING = "Confirmed Phishing"
MALICIOUS = "Malicious"
HIGH_RISK = "High Risk"
SUSPICIOUS = "Suspicious"
UNKNOWN = "Unknown / Unverified"
NO_KNOWN_THREAT = "No Known Threat Detected"

RISK_CLASS = {CONFIRMED_PHISHING: "critical", MALICIOUS: "critical", HIGH_RISK: "high",
              SUSPICIOUS: "medium", UNKNOWN: "unknown", NO_KNOWN_THREAT: "low"}

RECOMMENDATION = {
    CONFIRMED_PHISHING: "Do not open this link or enter any information. If you already did, change the password "
                        "for any account you used and tell your campus IT/security team.",
    MALICIOUS: "Do not open this link. It is flagged as malicious by a threat-intelligence provider.",
    HIGH_RISK: "Do not open this link or enter personal information. Report it to your campus IT/security team.",
    SUSPICIOUS: "Treat this link cautiously. Verify the sender and reach the service by typing its official "
                "address yourself or using a saved bookmark.",
    UNKNOWN: "We could not verify this link either way. Do not enter passwords or payment details unless you are "
             "sure of the sender and the site.",
    NO_KNOWN_THREAT: "No known threat was found for this link. This is not a guarantee: stay alert for unexpected "
                     "requests for passwords, codes or payments.",
}

DISCLAIMER = ("Automated assessment from URL patterns, domain information, reputation services and student "
              "reports. New or carefully disguised scam sites may not be detected, and absence of warnings is "
              "not proof that a site is safe.")


def group_scores(signals: Iterable[Signal], settings: Settings) -> dict[str, float]:
    """Combine signals per group: strongest counts fully, the rest at 25% (correlated evidence), then cap."""
    by_group: dict[str, list[float]] = {}
    for s in signals:
        if s.weight > 0:
            by_group.setdefault(s.group, []).append(s.weight)
    out = {}
    for group, weights in by_group.items():
        weights.sort(reverse=True)
        raw = weights[0] + 0.25 * sum(weights[1:])
        out[group] = min(raw, settings.group_caps.get(group, 50))
    return out


def total_score(signals: Iterable[Signal], settings: Settings) -> int:
    return int(round(min(100.0, sum(group_scores(signals, settings).values()))))


@dataclass
class ExternalSummary:
    confirmed: bool = False
    classification: str | None = None  # phishing | malware
    clean_sources: list = field(default_factory=list)
    unverified_sources: list = field(default_factory=list)  # unavailable / not configured / not found / stale


@dataclass
class Verdict:
    verdict: str
    risk_class: str
    score: int
    confidence: str
    recommendation: str
    reason: str  # short machine-readable reason, e.g. "external_confirmed"


def decide(signals: list[Signal], *, settings: Settings, official: bool, external: ExternalSummary,
           community_confirmed: bool, domain_age_days: int | None) -> Verdict:
    heuristic_score = total_score(signals, settings)
    sources = {s.source for s in signals if s.weight > 0} - {"trust"}
    # url_analysis and impersonation are both "the URL itself": count as one independent source
    sources = {"url" if x in ("url_analysis", "impersonation") else x for x in sources}

    if external.confirmed:
        verdict = CONFIRMED_PHISHING if external.classification == "phishing" else MALICIOUS
        return Verdict(verdict, RISK_CLASS[verdict], 100, "high", RECOMMENDATION[verdict], "external_confirmed")
    if community_confirmed:
        return Verdict(CONFIRMED_PHISHING, RISK_CLASS[CONFIRMED_PHISHING], 100, "high",
                       RECOMMENDATION[CONFIRMED_PHISHING], "community_confirmed")

    if heuristic_score >= settings.high_risk_min:
        conf = "medium" if len(sources) >= 2 else "low"
        return Verdict(HIGH_RISK, RISK_CLASS[HIGH_RISK], heuristic_score, conf, RECOMMENDATION[HIGH_RISK], "score_high")
    if heuristic_score >= settings.suspicious_min:
        conf = "medium" if len(sources) >= 2 else "low"
        return Verdict(SUSPICIOUS, RISK_CLASS[SUSPICIOUS], heuristic_score, conf, RECOMMENDATION[SUSPICIOUS], "score_suspicious")

    established = domain_age_days is not None and domain_age_days >= settings.domain_age_days
    if official:
        conf = "high" if external.clean_sources else "medium"
        return Verdict(NO_KNOWN_THREAT, RISK_CLASS[NO_KNOWN_THREAT], heuristic_score, conf,
                       RECOMMENDATION[NO_KNOWN_THREAT], "official_domain")
    if external.clean_sources and established and not sources - {"url"}:
        return Verdict(NO_KNOWN_THREAT, RISK_CLASS[NO_KNOWN_THREAT], heuristic_score, "medium",
                       RECOMMENDATION[NO_KNOWN_THREAT], "clean_established")
    return Verdict(UNKNOWN, RISK_CLASS[UNKNOWN], heuristic_score, "low", RECOMMENDATION[UNKNOWN], "insufficient_evidence")
