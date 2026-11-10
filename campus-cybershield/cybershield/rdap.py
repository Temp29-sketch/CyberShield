"""Domain registration age via RDAP (not legacy WHOIS).

Flow: registrable domain (PSL-aware, from domains.py) -> IANA bootstrap file picks
the registry's RDAP server for the TLD -> GET <server>/domain/<registrable> ->
read the 'registration' event date. Successful AND failed lookups are cached in
the database so repeated scans never hammer registries.

Statuses: ok | no_date | not_found | unsupported_tld | error | disabled
Every failure path returns a result; nothing here raises into the scanner.
"""
from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .config import Settings
from .netsafe import HttpClient, HttpError

_DOMAIN_RE = re.compile(r"^[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$")


@dataclass
class RDAPResult:
    domain: str
    status: str
    created: datetime | None = None
    age_days: int | None = None
    cached: bool = False
    detail: str = ""

    def to_dict(self, threshold_days: int) -> dict:
        """Public JSON form. `message` is user-facing text."""
        if self.status == "ok" and self.age_days is not None:
            msg = f"Registered {self.age_days} day{'s' if self.age_days != 1 else ''} ago"
            if self.age_days < threshold_days:
                msg += f" (newer than {threshold_days} days)"
        elif self.status == "disabled":
            msg = "Registration age check is turned off"
        else:
            msg = "Registration age unavailable"
        return {"status": self.status, "days": self.age_days,
                "created": self.created.date().isoformat() if self.created else None,
                "threshold_days": threshold_days, "message": msg, "cached": self.cached}


def _age(created: datetime, now: datetime) -> int | None:
    if created > now + timedelta(days=1):  # future date = bad data
        return None
    return max(0, (now - created).days)


def _parse_date(value: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def parse_rdap_payload(payload: dict) -> datetime | None:
    """Pull the registration date out of an RDAP domain object."""
    events = payload.get("events") if isinstance(payload, dict) else None
    if not isinstance(events, list):
        return None
    for ev in events:
        if isinstance(ev, dict) and str(ev.get("eventAction", "")).lower() in ("registration", "registered"):
            dt = _parse_date(str(ev.get("eventDate", "")))
            if dt:
                return dt.astimezone(timezone.utc)
    return None


class RDAPClient:
    """Network side only. Safe to call from worker threads (no DB access)."""

    def __init__(self, settings: Settings, http: HttpClient | None = None, clock=None):
        self.settings = settings
        self.http = http or HttpClient(timeout=settings.rdap_timeout, max_bytes=512_000)
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()
        self._bootstrap: dict[str, list[str]] | None = None
        self._bootstrap_expires = 0.0

    def _servers_for(self, tld: str) -> list[str] | None:
        with self._lock:
            if self._bootstrap is not None and time.time() < self._bootstrap_expires:
                return self._bootstrap.get(tld)
        resp = self.http.request("GET", self.settings.rdap_bootstrap_url, timeout=self.settings.rdap_timeout,
                                 allowed_hosts=None)
        if resp.status != 200:
            raise HttpError("unavailable")
        table: dict[str, list[str]] = {}
        for service in resp.json().get("services", []):
            tlds, urls = service[0], service[1]
            https = [u for u in urls if u.lower().startswith("https://")]
            for t in tlds:
                table[str(t).lower()] = https
        with self._lock:
            self._bootstrap, self._bootstrap_expires = table, time.time() + 86400
        return table.get(tld)

    def fetch(self, registrable: str, suffix: str) -> RDAPResult:
        now = self._clock()
        if not self.settings.enable_rdap:
            return RDAPResult(registrable, "disabled")
        # Strict validation: this string is placed into a URL path on the RDAP server.
        if not registrable or not _DOMAIN_RE.match(registrable) or not suffix:
            return RDAPResult(registrable, "error", detail="invalid_domain")
        tld = suffix.split(".")[-1].lower()
        try:
            servers = self._servers_for(tld)
            if not servers:
                return RDAPResult(registrable, "unsupported_tld")
            resp = self.http.request("GET", servers[0].rstrip("/") + "/domain/" + registrable,
                                     headers={"Accept": "application/rdap+json, application/json"},
                                     timeout=self.settings.rdap_timeout)
        except HttpError as exc:
            return RDAPResult(registrable, "error", detail=exc.kind)
        except (ValueError, KeyError, IndexError, TypeError):
            return RDAPResult(registrable, "error", detail="bad_bootstrap")
        if resp.status == 404:
            return RDAPResult(registrable, "not_found")
        if resp.status in (400, 501):
            return RDAPResult(registrable, "unsupported_tld")
        if resp.status != 200:
            return RDAPResult(registrable, "error", detail=f"http_{resp.status}")
        try:
            created = parse_rdap_payload(resp.json())
        except ValueError:
            return RDAPResult(registrable, "error", detail="bad_json")
        if created is None:
            return RDAPResult(registrable, "no_date")
        age = _age(created, now)
        if age is None:
            return RDAPResult(registrable, "no_date", detail="future_date")
        return RDAPResult(registrable, "ok", created=created, age_days=age)


class RDAPCache:
    """Database-backed cache for successful and unsuccessful lookups (main thread only)."""

    def __init__(self, conn, settings: Settings, clock=None):
        self.conn = conn
        self.settings = settings
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def get(self, domain: str) -> RDAPResult | None:
        row = self.conn.execute("SELECT status, created_date, expires_at FROM rdap_cache WHERE domain=?", (domain,)).fetchone()
        if not row:
            return None
        now = self._clock()
        expires = _parse_date(row["expires_at"])
        if expires is None or expires <= now:
            return None
        created = _parse_date(row["created_date"]) if row["created_date"] else None
        age = _age(created, now) if created else None
        return RDAPResult(domain, row["status"], created=created, age_days=age, cached=True)

    def put(self, result: RDAPResult) -> None:
        s = self.settings
        ttl = {"ok": timedelta(days=s.rdap_cache_ok_days),
               "no_date": timedelta(hours=s.rdap_cache_missing_hours),
               "not_found": timedelta(hours=s.rdap_cache_missing_hours),
               "unsupported_tld": timedelta(hours=s.rdap_cache_missing_hours)}.get(
            result.status, timedelta(minutes=s.rdap_cache_error_minutes))
        if result.status == "disabled":
            return
        now = self._clock()
        self.conn.execute(
            "INSERT INTO rdap_cache(domain, status, created_date, fetched_at, expires_at) VALUES(?,?,?,?,?) "
            "ON CONFLICT(domain) DO UPDATE SET status=excluded.status, created_date=excluded.created_date, "
            "fetched_at=excluded.fetched_at, expires_at=excluded.expires_at",
            (result.domain, result.status, result.created.isoformat() if result.created else None,
             now.isoformat(), (now + ttl).isoformat()))
