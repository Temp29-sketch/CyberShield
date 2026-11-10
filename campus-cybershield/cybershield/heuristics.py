"""Offline, deterministic URL heuristics. Never touches the network.

Design rules:
  * a keyword alone never makes a site "malicious" - weights are modest and the
    verdict thresholds need several independent signals (or one very specific
    scam phrase plus supporting structure) to reach High Risk;
  * keywords are ignored on genuine official domains;
  * correlated signals share a `group` so scoring does not double-count them.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import unquote

from .config import SHORTENERS, Settings
from .domains import ParsedURL, TrustedDomain, TrustedRegistry, mixed_scripts
from .impersonation import impersonation_signals
from .signals import Signal


@dataclass
class HeuristicResult:
    signals: list = field(default_factory=list)
    official: TrustedDomain | None = None
    claims: list = field(default_factory=list)  # institutions / programmes the URL claims to be


def _norm(text: str) -> str:
    """Lowercase, separators -> '-', padded so '-term-' matches whole words only."""
    return "-" + re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") + "-"


def _squash(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _has_term(norm: str, squashed: str, term: str) -> bool:
    if f"-{term}-" in norm:
        return True
    if "-" in term:  # compound term: also match with separators removed (verifyaccount)
        flat = term.replace("-", "")
        return len(flat) >= 8 and flat in squashed
    return False


def _find(terms, segments) -> dict[str, str]:
    """term -> first location ('host' > 'path' > 'query') where it appears."""
    hits: dict[str, str] = {}
    for term in terms:
        for loc in ("host", "path", "query"):
            norm, sq = segments[loc]
            if _has_term(norm, sq, term):
                hits[term] = loc
                break
    return hits


def analyze_heuristics(parsed: ParsedURL, registry: TrustedRegistry, settings: Settings) -> HeuristicResult:
    W = settings.weights
    parts = parsed.parts
    res = HeuristicResult()
    sig = res.signals
    official = registry.match(parsed.host) if not parts.is_ip else None
    res.official = official

    def add(sid, group, weight, title, explanation, matched=None, source="url_analysis"):
        sig.append(Signal(sid, source, group, weight, title, explanation, list(matched or [])))

    # ---------------- structure (always evaluated; these are facts about the URL)
    if parts.is_ip:
        if parsed.obfuscated_ip:
            add("obfuscated_ip", "structure", W["obfuscated_ip"], "Disguised IP address",
                f"The address is written in an unusual numeric form that resolves to {parsed.host}. "
                "Legitimate sites do not do this.")
        add("raw_ip", "structure", W["raw_ip"], "Raw IP address instead of a domain name",
            "The link points at a numeric IP address rather than a named website, which is common in phishing "
            "kits and throwaway servers." + ("" if parts.ip_is_public else " It is also a private/internal address."))
    if parsed.has_userinfo:
        add("userinfo", "structure", W["userinfo"], "Embedded username/password in the link",
            "Text before an '@' in the address is ignored by the browser, so the real destination is "
            f"'{parsed.host}'. This trick is used to disguise where a link goes.")
        if parsed.username and "." in parsed.username:
            add("userinfo_domain_like", "structure", W["userinfo_domain_like"],
                "The text before '@' looks like a domain",
                f"'{parsed.username}' looks like a website address placed before '@' to mislead you.")
    if parsed.host in SHORTENERS:
        add("shortener", "structure", W["shortener"], "URL-shortening service",
            "Shortened links hide their real destination, so the final site cannot be judged from the link.")
    if "xn--" in parsed.host:
        add("punycode", "structure", W["punycode"], "Internationalised (punycode) domain",
            f"The domain uses non-ASCII characters (shown as '{parsed.unicode_host}'), which can imitate familiar names.")
        scripts = mixed_scripts(parsed.unicode_host)
        if len(scripts) > 1 and "LATIN" in scripts:
            add("mixed_script", "structure", W["mixed_script"], "Mixed alphabets in one domain",
                f"The domain mixes {', '.join(sorted(scripts))} letters, a signature of look-alike (homograph) domains.")
    if parsed.scheme != "https":
        add("no_https", "structure", W["no_https"], "Not using HTTPS",
            "The connection is unencrypted. This is a minor warning on its own, not proof of phishing.")
    n_sub = len([x for x in parts.subdomain_labels if x != "www"])
    if n_sub >= settings.subdomain_limit + 2:
        add("excessive_subdomains_severe", "structure", W["excessive_subdomains_severe"],
            "Very deeply nested subdomains",
            f"The address has {n_sub} subdomain levels before '{parts.registrable}'. Phishing links bury the real "
            "domain at the end of a long chain.")
    elif n_sub > settings.subdomain_limit:
        add("excessive_subdomains", "structure", W["excessive_subdomains"], "Many nested subdomains",
            f"The address has {n_sub} subdomain levels before '{parts.registrable}'.")

    # encoding tricks: double encoding, or encoded '/', '.', '@', '\\', ':' in the *path*
    raw_pq = parsed.raw_path + "?" + parsed.raw_query
    enc_in_path = re.findall(r"%[0-9a-fA-F]{2}", parsed.raw_path)
    odd_enc = re.findall(r"%(?:2[eEfF]|40|5[cC]|3[aA])", parsed.raw_path)
    heavy = len(parsed.raw_path) >= 12 and (len(enc_in_path) * 3 / len(parsed.raw_path)) > 0.4
    if re.search(r"%25[0-9a-fA-F]{2}", raw_pq) or len(odd_enc) >= 2 or heavy:
        add("suspicious_encoding", "structure", W["suspicious_encoding"], "Unusual URL encoding",
            "The link uses double or heavy percent-encoding, which can be used to evade filters.")

    if official:
        add("official_domain_match", "trust", 0, "Official domain",
            f"The domain belongs to {official.name} ({official.domain}) in the trusted-domain registry.",
            [official.domain], source="trust")
        return res  # keyword/combination/impersonation scoring is skipped for genuine official hosts

    # ---------------- keywords
    path_text = unquote(parsed.raw_path)
    query_text = unquote(parsed.raw_query)
    host_text = parsed.unicode_host
    segments = {loc: (_norm(t), _squash(t)) for loc, t in
                (("host", host_text), ("path", path_text), ("query", query_text))}

    high_hits = _find(settings.high_risk_terms, segments)
    mult = {"host": 1.0, "path": W["path_multiplier"], "query": W["query_multiplier"]}
    for term, loc in high_hits.items():
        weight, _implies = settings.high_risk_terms[term]
        add("high_risk_term", "keywords", weight * mult[loc], f"High-risk wording: '{term}'",
            f"'{term}' appears in the {'domain name' if loc == 'host' else 'path' if loc == 'path' else 'query string'}. "
            "This phrase is strongly associated with scams, though some legitimate sites use similar wording.", [term])

    low_hits = {t: l for t, l in _find(settings.suspicious_terms, segments).items() if t not in high_hits}
    if low_hits:
        per = {"host": W["suspicious_term_host"], "path": W["suspicious_term_path"], "query": W["suspicious_term_query"]}
        total = min(W["suspicious_terms_cap"], sum(per[l] for l in low_hits.values()))
        add("suspicious_terms", "keywords", total, "Common scam wording",
            "Words such as " + ", ".join(f"'{t}'" for t in sorted(low_hits)) + " appear in the link. These are common on "
            "legitimate sites too, so on their own they only add a small amount of risk.", sorted(low_hits))

    # ---------------- combinations
    host_norm, host_sq = segments["host"]
    lure_in_host = [t for t in settings.lure_terms if _has_term(host_norm, host_sq, t)]
    if len({t.replace("-", "") for t in lure_in_host}) >= 2:
        add("combo_credential_lure", "combo", W["combo_credential_lure"], "Several login/verification words in the domain",
            "The domain name itself stuffs together words like " + ", ".join(f"'{t}'" for t in lure_in_host[:4]) +
            ". Real services rarely put several of these in their domain name.", lure_in_host[:4])

    claim_hits = [t for t in settings.claim_terms if _has_term(
        "-" + "-".join(n.strip("-") for n, _ in segments.values()) + "-",
        "".join(s for _, s in segments.values()), t)]
    program_term = next((t for t in high_hits if settings.high_risk_terms[t][1]), None)
    anchors = [t for t in claim_hits if t in settings.claim_anchors]
    if program_term or (anchors and len(set(claim_hits)) >= 2):
        what = program_term or ", ".join(sorted(set(claim_hits))[:3])
        add("combo_official_claim", "combo", W["combo_official_claim"], "Claims to be a grant, relief or scholarship",
            f"The link advertises a grant/relief/scholarship-style offer ('{what}') but the domain is not a trusted "
            "official one. Fake government and scholarship offers are a major scam theme.", [what])
        res.claims.append("a grant, relief or scholarship programme")
    if len(high_hits) >= 2:
        add("combo_multiple_scam_terms", "combo", W["combo_multiple_scam_terms"], "Several scam phrases together",
            "More than one high-risk phrase appears in the link: " + ", ".join(f"'{t}'" for t in high_hits) + ".",
            list(high_hits))

    # ---------------- misc structure that only matters for unofficial hosts
    if not parts.is_ip and parts.suffix.split(".")[-1] in settings.suspicious_tlds:
        add("suspicious_tld", "structure", W["suspicious_tld"], "Domain ending often abused",
            f"'.{parts.suffix}' is a low-cost domain ending that is disproportionately used for scams. "
            "Many legitimate sites use it too, so this is only a minor indicator.")
    if parts.domain.count("-") >= 3:
        add("many_hyphens", "structure", W["many_hyphens"], "Many hyphens in the domain",
            f"'{parts.domain}' contains several hyphens, a common pattern in throwaway phishing domains.")

    # ---------------- impersonation of trusted institutions
    blob = (parsed.unicode_host + path_text + ("?" + query_text if query_text else "")).lower()
    imp, claims = impersonation_signals(parsed, registry, settings, blob)
    sig.extend(imp)
    res.claims.extend(claims)
    return res
