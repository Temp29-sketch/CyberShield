"""URL normalisation, Public-Suffix-aware host splitting and the trusted-domain registry.

Host splitting uses `tldextract` (bundled PSL snapshot, never fetched at runtime)
when it is installed. If it is not, a small built-in suffix table is used. That
fallback is deliberately conservative but is NOT a full Public Suffix List, so
production installs must keep `tldextract` in requirements.txt.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import unicodedata
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit

from .config import ConfigError

try:  # pragma: no cover - exercised only when tldextract is installed
    import tldextract

    # suffix_list_urls=() => use the snapshot shipped inside the package; no network at runtime.
    _EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)
except Exception:  # ImportError or any init problem -> fall back
    _EXTRACTOR = None

MAX_URL_LEN = 2048
_DEFAULT_PORTS = {"http": 80, "https": 443}
_TRACKING_PARAM = re.compile(r"^(utm_[a-z0-9_]+|fbclid|gclid|msclkid|mc_cid|mc_eid|igshid|ref_src)$", re.I)
_HOST_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_TLD_LABEL = re.compile(r"^([a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
_OBFUSCATED_IPV4 = re.compile(r"^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$", re.I)

# Fallback suffix table (multi-label public suffixes). Not exhaustive; see module docstring.
_FALLBACK_SUFFIXES = frozenset("""
com.ng edu.ng gov.ng org.ng net.ng sch.ng name.ng mobi.ng mil.ng i.ng
co.za org.za ac.za gov.za net.za edu.za com.gh edu.gh gov.gh org.gh co.ke or.ke ac.ke go.ke
co.uk org.uk ac.uk gov.uk ltd.uk plc.uk me.uk net.uk sch.uk
com.au net.au org.au edu.au gov.au co.nz org.nz govt.nz ac.nz co.in net.in org.in ac.in gov.in edu.in
co.jp ne.jp or.jp ac.jp go.jp com.br net.br org.br gov.br edu.br com.cn net.cn org.cn gov.cn edu.cn
com.mx org.mx gob.mx edu.mx com.tr org.tr gov.tr edu.tr com.eg gov.eg edu.eg com.sa gov.sa edu.sa
co.il org.il ac.il gov.il com.sg edu.sg gov.sg com.my edu.my gov.my com.pk edu.pk gov.pk
com.ph edu.ph gov.ph com.vn edu.vn gov.vn com.hk edu.hk gov.hk com.tw edu.tw gov.tw
github.io gitlab.io blogspot.com herokuapp.com vercel.app netlify.app pages.dev web.app firebaseapp.com
wixsite.com weebly.com azurewebsites.net cloudfront.net 000webhostapp.com workers.dev glitch.me
""".split())


@dataclass(frozen=True)
class HostParts:
    host: str  # lowercase ASCII (punycode) host, no trailing dot; IPs in canonical form
    subdomain: str = ""
    domain: str = ""  # registrable label, e.g. 'binghamuni' in binghamuni.edu.ng
    suffix: str = ""  # e.g. 'edu.ng'
    registrable: str = ""  # 'binghamuni.edu.ng' or '' (IPs / unknown suffix)
    is_ip: bool = False
    ip_is_public: bool = False

    @property
    def subdomain_labels(self) -> list[str]:
        return [x for x in self.subdomain.split(".") if x]


def _fallback_split(host: str) -> tuple[str, str, str]:
    labels = host.split(".")
    if len(labels) < 2:
        return "", host, ""
    for n in (3, 2):  # longest multi-label suffix first
        if len(labels) > n - 1 and ".".join(labels[-n:]) in _FALLBACK_SUFFIXES and len(labels) >= n + 1:
            return ".".join(labels[:-(n + 1)]), labels[-(n + 1)], ".".join(labels[-n:])
    return ".".join(labels[:-2]), labels[-2], labels[-1]


def split_host(host: str) -> HostParts:
    """Split an ASCII host into subdomain / registrable label / public suffix."""
    host = host.strip().rstrip(".").lower()
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return HostParts(host=str(ip), is_ip=True, ip_is_public=ip.is_global)
    except ValueError:
        pass
    if _EXTRACTOR is not None:
        r = _EXTRACTOR(host)
        sub, dom, suf = r.subdomain, r.domain, r.suffix
    else:
        sub, dom, suf = _fallback_split(host)
    registrable = f"{dom}.{suf}" if dom and suf else ""
    return HostParts(host=host, subdomain=sub, domain=dom, suffix=suf, registrable=registrable)


@dataclass(frozen=True)
class ParsedURL:
    original: str
    normalized: str  # canonical form used for storage, dedupe and external lookups
    scheme: str
    host: str
    unicode_host: str
    port: int | None
    username: str | None
    has_userinfo: bool
    raw_path: str
    raw_query: str
    parts: HostParts
    obfuscated_ip: bool = False

    @property
    def is_ip(self) -> bool:
        return self.parts.is_ip


def _parse_ip(host: str) -> tuple[ipaddress._BaseAddress | None, bool]:
    """Return (ip, was_obfuscated). Handles decimal/octal/hex IPv4 forms that browsers accept."""
    try:
        return ipaddress.ip_address(host.strip("[]")), False
    except ValueError:
        pass
    if _OBFUSCATED_IPV4.match(host):
        try:
            return ipaddress.ip_address(socket.inet_ntoa(socket.inet_aton(host))), True
        except (OSError, ValueError):
            return None, False
    return None, False


def _normalize_query(query: str) -> str:
    if not query:
        return ""
    try:
        pairs = [(k, v) for k, v in parse_qsl(query, keep_blank_values=True) if not _TRACKING_PARAM.match(k)]
    except ValueError:
        return query
    return urlencode(sorted(pairs))


def parse_url(raw: object) -> tuple[ParsedURL | None, str | None]:
    """Validate and normalise user input. Returns (parsed, None) or (None, user-facing error)."""
    if not isinstance(raw, str):
        return None, "Please enter a URL."
    raw = raw.strip()
    if not raw or len(raw) > MAX_URL_LEN:
        return None, "Enter a URL between 1 and 2,048 characters."
    if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in raw):
        return None, "The URL contains invalid control or whitespace characters."
    candidate = raw if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw) else "https://" + raw
    try:
        p = urlsplit(candidate)
        scheme = p.scheme.lower()
        if scheme not in _DEFAULT_PORTS:
            return None, "Only http:// and https:// URLs can be checked."
        if not p.hostname:
            return None, "That doesn't look like a valid web address."
        port = p.port  # raises ValueError for an invalid port
        host_raw = p.hostname.rstrip(".").lower()
    except ValueError:
        return None, "That doesn't look like a valid URL."

    ip, obfuscated = _parse_ip(host_raw)
    if ip is not None:
        host = str(ip)
        unicode_host = host
    else:
        try:
            host = host_raw.encode("idna").decode("ascii")
        except UnicodeError:
            return None, "That doesn't look like a valid domain name."
        labels = host.split(".")
        if len(host) > 253 or len(labels) < 2:
            return None, "Enter a complete domain name, such as example.com."
        if not all(_HOST_LABEL.match(x) for x in labels) or not _TLD_LABEL.match(labels[-1]):
            return None, "That doesn't look like a valid domain name."
        try:
            unicode_host = host.encode("ascii").decode("idna")
        except UnicodeError:
            unicode_host = host

    netloc = f"[{host}]" if ip is not None and ip.version == 6 else host
    if port and port != _DEFAULT_PORTS[scheme]:
        netloc += f":{port}"
    path = p.path or "/"
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    query = _normalize_query(p.query)
    # Credentials and fragments are dropped from the stored form (privacy + dedupe).
    normalized = f"{scheme}://{netloc}{path}" + (f"?{query}" if query else "")
    if len(normalized) > MAX_URL_LEN:
        return None, "Enter a URL between 1 and 2,048 characters."
    return ParsedURL(
        original=raw, normalized=normalized, scheme=scheme, host=host, unicode_host=unicode_host,
        port=port, username=p.username, has_userinfo="@" in p.netloc, raw_path=p.path, raw_query=p.query,
        parts=split_host(host), obfuscated_ip=obfuscated,
    ), None


def normalize_url(raw: object) -> tuple[str | None, str | None]:
    """Backward-compatible helper: (normalized_url, error)."""
    parsed, error = parse_url(raw)
    return (parsed.normalized if parsed else None), error


# ------------------------------------------------------------------ registry

@dataclass(frozen=True)
class TrustedDomain:
    domain: str  # registrable (or deliberately scoped) official domain
    name: str
    kind: str = "organisation"
    brand_strings: tuple = ()
    brand_tokens: tuple = ()

    @property
    def label(self) -> str:
        parts = split_host(self.domain)
        return parts.domain or self.domain.split(".")[0]


class TrustedRegistry:
    """Configurable registry of official domains, compared by registrable domain."""

    def __init__(self, entries: Iterable[TrustedDomain]):
        self.entries: tuple[TrustedDomain, ...] = tuple(entries)

    def match(self, host: str) -> TrustedDomain | None:
        host = host.lower().rstrip(".")
        for e in self.entries:
            # boundary-aware: 'evilbinghamuni.edu.ng' must NOT match 'binghamuni.edu.ng'
            if host == e.domain or host.endswith("." + e.domain):
                return e
        return None

    def __iter__(self):
        return iter(self.entries)

    def __len__(self) -> int:
        return len(self.entries)

    @classmethod
    def load(cls, path: str, extra: Iterable[str] = ()) -> "TrustedRegistry":
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError) as exc:
            raise ConfigError(f"Cannot read trusted domain file: {exc.__class__.__name__}") from None
        entries: list[TrustedDomain] = []
        for item in data.get("domains", []):
            domain = str(item.get("domain", "")).strip().lower()
            if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", domain):
                raise ConfigError(f"Invalid trusted domain entry: {domain!r}")
            entries.append(TrustedDomain(
                domain=domain, name=str(item.get("name") or domain), kind=str(item.get("kind") or "organisation"),
                brand_strings=tuple(s.lower() for s in item.get("brand_strings", []) if len(s) >= 6),
                brand_tokens=tuple(s.lower() for s in item.get("brand_tokens", [])),
            ))
        known = {e.domain for e in entries}
        for domain in extra:
            if domain and domain not in known:
                label = split_host(domain).domain or domain.split(".")[0]
                entries.append(TrustedDomain(domain=domain, name=domain, brand_tokens=(label,),
                                             brand_strings=(label,) if len(label) >= 6 else ()))
        return cls(entries)


# ------------------------------------------------------------ script analysis

def mixed_scripts(unicode_host: str) -> set[str]:
    """Return the set of Unicode scripts used by letters in the host (LATIN, CYRILLIC, GREEK, ...)."""
    scripts = set()
    for ch in unicode_host:
        if ch.isalpha():
            try:
                scripts.add(unicodedata.name(ch).split()[0])
            except ValueError:
                continue
    return scripts
