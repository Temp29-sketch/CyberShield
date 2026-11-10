"""Lookalike-domain and brand-impersonation detection against the trusted registry.

Comparison is done on the *registrable label* (PSL-aware), never on raw substrings
of the whole URL, and fuzzy matching has length guards so ordinary unrelated
domains (e.g. binghamton.edu) are not flagged.
"""
from __future__ import annotations

import re

from .config import Settings
from .domains import ParsedURL, TrustedDomain, TrustedRegistry
from .signals import Signal

try:
    from rapidfuzz.distance import Levenshtein as _RF  # optional speed-up
except Exception:  # pragma: no cover
    _RF = None

PORTAL_WORDS = {"login", "log-in", "signin", "sign-in", "portal", "webmail", "student", "students",
                "admission", "admissions", "result", "results", "registration", "apply", "scholarship",
                "verify", "account", "utme", "postutme", "post-utme"}
# words that make a bare brand token (e.g. 'jamb', 'bingham') meaningful in a hyphenated domain
CONTEXT_WORDS = PORTAL_WORDS | {"official", "edu", "university", "uni", "school", "online", "secure",
                                "support", "update", "form", "forms", "pin", "slip", "check", "checker"}

# visually confusable characters mapped to a canonical class; applied to BOTH sides of a comparison
_CONFUSABLES = str.maketrans({
    "0": "o", "1": "l", "i": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "ѕ": "s", "і": "l", "ј": "j",
    "ԁ": "d", "ɡ": "g", "ո": "n", "ս": "u", "ν": "v", "ο": "o", "ι": "l", "ρ": "p", "τ": "t", "ı": "l",
})


def levenshtein(a: str, b: str) -> int:
    if _RF is not None:
        return _RF.distance(a, b)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(cur[-1] + 1, prev[j] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def skeleton(label: str) -> str:
    s = label.lower().translate(_CONFUSABLES)
    return s.replace("rn", "m").replace("vv", "w")


def _max_distance(n: int) -> int:
    """Edit-distance allowance by label length: none for short labels (too many real words)."""
    if n < 6:
        return 0
    return 1 if n < 8 else 2


def _tokens(label: str) -> list[str]:
    return [t for t in re.split(r"[-_]+", label.lower()) if t]


def impersonation_signals(parsed: ParsedURL, registry: TrustedRegistry, settings: Settings,
                          text_blob: str) -> tuple[list[Signal], list[str]]:
    """Return (signals, institution names the URL appears to claim to be).

    `text_blob` is the lowercase host+path+query used to look for a brand in the path.
    """
    parts = parsed.parts
    out: list[Signal] = []
    claims: list[str] = []
    if parts.is_ip or not parts.registrable:
        return out, claims
    if parts.registrable in settings.impersonation_allowlist:
        return out, claims
    W = settings.weights
    host = parsed.host
    uni_labels = parsed.unicode_host.split(".")
    n_suffix = len(parts.suffix.split("."))
    cand_label = parts.domain
    cand_uni = uni_labels[-(n_suffix + 1)] if len(uni_labels) > n_suffix else cand_label
    sub_labels = parts.subdomain_labels
    sub_uni = uni_labels[: len(sub_labels)]
    squashed_host = re.sub(r"[^a-z0-9]", "", host)

    for td in registry:
        if host == td.domain or host.endswith("." + td.domain):
            continue  # genuine official host (or subdomain)
        found: list[Signal] = []
        brand_in_host = False

        # 1. official domain name embedded in a different registrable domain
        padded = "." + host + "."
        td_squashed = re.sub(r"[^a-z0-9]", "", td.domain)
        if "." + td.domain + "." in padded or (len(td_squashed) >= 10 and td_squashed in squashed_host):
            found.append(Signal(
                "official_as_subdomain", "impersonation", "impersonation", W["official_as_subdomain"],
                "Official domain name used inside another domain",
                f"The address contains '{td.domain}' but actually belongs to '{parts.registrable}'. "
                f"Attackers add a real domain name in front to look legitimate.", [td.domain]))
            brand_in_host = True

        # 2. same-looking label (homoglyphs / rn->m / digits for letters / mixed script)
        tl = td.label
        if cand_uni != tl and len(tl) >= 4 and skeleton(cand_uni) == skeleton(tl):
            found.append(Signal(
                "homoglyph", "impersonation", "impersonation", W["homoglyph"],
                "Look-alike characters imitate an official domain",
                f"'{cand_uni}' uses look-alike characters to imitate '{tl}' ({td.name}).", [tl]))
            brand_in_host = True
        # 3. small typo of an official label
        elif cand_label != tl and min(len(cand_label), len(tl)) >= 6 and \
                levenshtein(cand_label, tl) <= _max_distance(min(len(cand_label), len(tl))):
            found.append(Signal(
                "lookalike_typo", "impersonation", "impersonation", W["lookalike_typo"],
                "Misspelling of an official domain",
                f"'{parts.registrable}' is one or two characters away from the official '{td.domain}' "
                f"({td.name}).", [td.domain]))
            brand_in_host = True
        # 4. same name, different suffix (binghamuni.com vs binghamuni.edu.ng)
        elif cand_label == tl and parts.registrable != td.domain:
            found.append(Signal(
                "brand_tld_swap", "impersonation", "impersonation", W["brand_tld_swap"],
                "Official name under a different domain ending",
                f"'{parts.registrable}' reuses the name '{tl}' but is not the official '{td.domain}'.", [tl]))
            brand_in_host = True
        else:
            # 5. brand string / token inside the registrable label (hyphenated imitation)
            toks = _tokens(cand_label)
            string_hit = next((b for b in td.brand_strings if b in cand_label and cand_label != b), None)
            token_hit = next((b for b in td.brand_tokens if b in toks), None)
            others = [t for t in toks if t != token_hit]
            if string_hit or (token_hit and len(toks) >= 2 and any(t in CONTEXT_WORDS for t in others)):
                found.append(Signal(
                    "brand_in_domain", "impersonation", "impersonation", W["brand_in_domain"],
                    "Institution name used in an unrelated domain",
                    f"'{parts.registrable}' includes the name '{string_hit or token_hit}' ({td.name}) "
                    f"but is not an official domain.", [string_hit or token_hit]))
                brand_in_host = True

        # 6. brand as a subdomain label of an unrelated domain
        if not brand_in_host and sub_labels:
            for lab, lab_uni in zip(sub_labels, sub_uni):
                toks = _tokens(lab)
                hit = (lab_uni == tl or skeleton(lab_uni) == skeleton(tl) or
                       any(b in lab for b in td.brand_strings) or
                       (any(b in toks for b in td.brand_tokens) and len(toks) >= 2
                        and any(t in CONTEXT_WORDS for t in toks)))
                if hit:
                    found.append(Signal(
                        "brand_in_subdomain", "impersonation", "impersonation", W["brand_in_subdomain"],
                        "Institution name used as a subdomain of another site",
                        f"'{host}' puts '{lab}' in front of '{parts.registrable}'. The real owner is "
                        f"'{parts.registrable}', not {td.name}.", [lab]))
                    brand_in_host = True
                    break

        # 7. fake login/portal page: brand + portal wording
        path_part = text_blob.split("/", 1)[1] if "/" in text_blob else ""
        brand_in_path = any(re.search(rf"(?<![a-z0-9]){re.escape(b)}(?![a-z0-9])", path_part)
                            for b in (*td.brand_tokens, *td.brand_strings))
        if brand_in_host or brand_in_path:
            norm = "-" + re.sub(r"[^a-z0-9]+", "-", text_blob) + "-"
            portal = sorted(w for w in PORTAL_WORDS if f"-{w}-" in norm)
            if portal:
                found.append(Signal(
                    "fake_portal", "impersonation", "impersonation", W["fake_portal"],
                    "Looks like a fake institution portal",
                    f"The link mentions {td.name} together with {', '.join(portal[:3])}, a common pattern in "
                    f"fake student portals.", portal[:3]))
        if found:
            out.extend(found)
            claims.append(td.name)
    return out, claims
