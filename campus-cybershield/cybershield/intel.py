"""Optional external threat intelligence: Google Safe Browsing and VirusTotal.

* Both are OFF unless an API key is configured; the app starts and works without them.
* Keys live only in server-side settings and request headers/query to the provider.
  They are never returned to the browser or written to logs, and HTTP exceptions
  are stripped of their text (see netsafe.py) because they can contain the key.
* URLs go ONLY to the providers' documented endpoints (fixed hosts, allowlisted).
* VirusTotal is queried with a *lookup* of the URL's report (GET /urls/{id}); we never
  POST a URL to VirusTotal for scanning, because submitted URLs become visible to
  VirusTotal's other customers. An unknown URL returns "not_found" = unable to verify.
* Failures (quota, timeout, bad JSON, bad key) produce an explicit non-clean status.
  An unavailable service is NEVER reported as "clean".
"""
from __future__ import annotations

import base64
import hashlib
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from .config import Settings
from .netsafe import HttpClient, HttpError

GSB_HOST = "safebrowsing.googleapis.com"
GSB_ENDPOINT = f"https://{GSB_HOST}/v4/threatMatches:find"
VT_HOST = "www.virustotal.com"
VT_ENDPOINT = f"https://{VT_HOST}/api/v3/urls/"

GSB_PHISHING = {"SOCIAL_ENGINEERING"}
GSB_LABELS = {"SOCIAL_ENGINEERING": "phishing / social engineering", "MALWARE": "malware",
              "UNWANTED_SOFTWARE": "unwanted software", "POTENTIALLY_HARMFUL_APPLICATION": "harmful application"}


@dataclass
class ExternalResult:
    source: str  # google_safe_browsing | virustotal
    # not_configured | clean | flagged | malicious | not_found | stale | unavailable | rate_limited | invalid_response
    status: str
    confirmed: bool = False
    classification: str | None = None  # phishing | malware
    threats: list = field(default_factory=list)
    detail: str = ""
    stats: dict | None = None

    @property
    def clean(self) -> bool:
        return self.status == "clean"

    def to_dict(self) -> dict:  # never includes keys or request details
        d = {"status": self.status, "confirmed": self.confirmed}
        if self.classification:
            d["classification"] = self.classification
        if self.threats:
            d["threats"] = list(self.threats)
        if self.detail:
            d["detail"] = self.detail
        if self.stats:
            d["stats"] = self.stats
        return d


class TTLCache:
    def __init__(self, maxsize: int = 4096):
        self._data: dict[str, tuple[float, ExternalResult]] = {}
        self._lock = threading.Lock()
        self.maxsize = maxsize

    def get(self, key: str) -> ExternalResult | None:
        with self._lock:
            item = self._data.get(key)
            if item and item[0] > time.time():
                return item[1]
            self._data.pop(key, None)
            return None

    def put(self, key: str, value: ExternalResult, ttl: int) -> None:
        if ttl <= 0:
            return
        with self._lock:
            if len(self._data) >= self.maxsize:
                now = time.time()
                self._data = {k: v for k, v in self._data.items() if v[0] > now}
                if len(self._data) >= self.maxsize:
                    self._data.pop(next(iter(self._data)))
            self._data[key] = (time.time() + ttl, value)


def _key(source: str, url: str) -> str:
    return f"{source}:{hashlib.sha256(url.encode()).hexdigest()}"


class SafeBrowsingClient:
    source = "google_safe_browsing"

    def __init__(self, settings: Settings, http: HttpClient | None = None, cache: TTLCache | None = None):
        self.settings = settings
        self.http = http or HttpClient(timeout=settings.external_timeout, max_bytes=256_000)
        self.cache = cache or TTLCache()

    @property
    def configured(self) -> bool:
        return bool(self.settings.gsb_api_key)

    def check(self, url: str) -> ExternalResult:
        if not self.configured:
            return ExternalResult(self.source, "not_configured")
        ck = _key(self.source, url)
        hit = self.cache.get(ck)
        if hit:
            return hit
        result = self._lookup(url)
        ttl = self.settings.external_cache_seconds if result.status in ("clean", "malicious", "flagged") \
            else self.settings.external_error_cache_seconds
        self.cache.put(ck, result, ttl)
        return result

    def _lookup(self, url: str) -> ExternalResult:
        body = {
            "client": {"clientId": "campus-cybershield", "clientVersion": "2.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        try:
            resp = self.http.request("POST", f"{GSB_ENDPOINT}?key={self.settings.gsb_api_key}", json_body=body,
                                     headers={"Content-Type": "application/json"},
                                     timeout=self.settings.external_timeout, allowed_hosts=[GSB_HOST])
        except HttpError as exc:
            return ExternalResult(self.source, "unavailable", detail=exc.kind)
        if resp.status == 429:
            return ExternalResult(self.source, "rate_limited", detail="quota")
        if resp.status in (400, 401, 403):
            # 403 is also how Google reports an exhausted quota or a bad/restricted key
            return ExternalResult(self.source, "unavailable", detail=f"http_{resp.status}")
        if resp.status != 200:
            return ExternalResult(self.source, "unavailable", detail=f"http_{resp.status}")
        try:
            data = resp.json()
        except ValueError:
            return ExternalResult(self.source, "invalid_response")
        if not isinstance(data, dict):
            return ExternalResult(self.source, "invalid_response")
        matches = data.get("matches")
        if not matches:
            return ExternalResult(self.source, "clean")
        if not isinstance(matches, list):
            return ExternalResult(self.source, "invalid_response")
        types = sorted({m.get("threatType") for m in matches if isinstance(m, dict) and m.get("threatType")})
        if not types:
            return ExternalResult(self.source, "invalid_response")
        phishing = any(t in GSB_PHISHING for t in types)
        return ExternalResult(self.source, "malicious", confirmed=True,
                              classification="phishing" if phishing else "malware",
                              threats=[GSB_LABELS.get(t, t.lower()) for t in types])


class VirusTotalClient:
    source = "virustotal"

    def __init__(self, settings: Settings, http: HttpClient | None = None, cache: TTLCache | None = None,
                 rate_gate: Callable[[], bool] | None = None, clock=None):
        self.settings = settings
        self.http = http or HttpClient(timeout=settings.external_timeout, max_bytes=2_000_000)
        self.cache = cache or TTLCache()
        self.rate_gate = rate_gate  # outbound quota guard (free tier is ~4 requests/minute)
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    @property
    def configured(self) -> bool:
        return bool(self.settings.vt_api_key)

    def check(self, url: str) -> ExternalResult:
        if not self.configured:
            return ExternalResult(self.source, "not_configured")
        ck = _key(self.source, url)
        hit = self.cache.get(ck)
        if hit:
            return hit
        if self.rate_gate is not None and not self.rate_gate():
            return ExternalResult(self.source, "rate_limited", detail="local_quota")
        result = self._lookup(url)
        ttl = self.settings.external_cache_seconds if result.status in ("clean", "malicious", "flagged") \
            else self.settings.external_error_cache_seconds
        self.cache.put(ck, result, ttl)
        return result

    def _lookup(self, url: str) -> ExternalResult:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        try:
            resp = self.http.request("GET", VT_ENDPOINT + url_id, headers={"x-apikey": self.settings.vt_api_key},
                                     timeout=self.settings.external_timeout, allowed_hosts=[VT_HOST])
        except HttpError as exc:
            return ExternalResult(self.source, "unavailable", detail=exc.kind)
        if resp.status == 404:
            return ExternalResult(self.source, "not_found")  # unknown to VirusTotal != safe
        if resp.status == 429:
            return ExternalResult(self.source, "rate_limited", detail="quota")
        if resp.status in (401, 403):
            return ExternalResult(self.source, "unavailable", detail="auth")
        if resp.status != 200:
            return ExternalResult(self.source, "unavailable", detail=f"http_{resp.status}")
        try:
            attrs = resp.json()["data"]["attributes"]
            stats = attrs["last_analysis_stats"]
            malicious, suspicious = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
            engines = int(stats.get("harmless", 0)) + int(stats.get("undetected", 0)) + malicious + suspicious
        except (ValueError, KeyError, TypeError, AttributeError):
            return ExternalResult(self.source, "invalid_response")
        compact = {"malicious": malicious, "suspicious": suspicious, "engines": engines}

        stamp = attrs.get("last_analysis_date")
        if isinstance(stamp, (int, float)):
            age_days = (self._clock() - datetime.fromtimestamp(stamp, timezone.utc)).days
            if age_days > self.settings.vt_max_analysis_age_days and malicious + suspicious == 0:
                return ExternalResult(self.source, "stale", detail="old_analysis", stats=compact)

        if malicious >= self.settings.vt_min_malicious:
            results = attrs.get("last_analysis_results") or {}
            phish = sum(1 for r in results.values() if isinstance(r, dict) and r.get("category") == "malicious"
                        and "phish" in str(r.get("result", "")).lower())
            classification = "phishing" if phish and phish * 2 >= malicious else "malware"
            return ExternalResult(self.source, "malicious", confirmed=True, classification=classification,
                                  threats=[f"{malicious} security vendors flagged this URL"], stats=compact)
        if malicious + suspicious > 0:
            return ExternalResult(self.source, "flagged", stats=compact,
                                  threats=[f"{malicious + suspicious} security vendor(s) flagged this URL"])
        if engines < 10:
            return ExternalResult(self.source, "not_found", detail="too_few_engines", stats=compact)
        return ExternalResult(self.source, "clean", stats=compact)
