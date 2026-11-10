"""Outbound HTTP with SSRF protections.

The application NEVER fetches user-submitted URLs. The only outbound calls are to
fixed, trusted API endpoints (Google Safe Browsing, VirusTotal, the IANA RDAP
bootstrap) and to RDAP servers named by that bootstrap. This client still
enforces, for every request and every redirect hop:

  * https only
  * optional host allowlist
  * the hostname must resolve only to globally-routable addresses
    (blocks loopback, RFC1918, link-local/metadata 169.254.x, ULA, etc.)
  * no automatic redirects (each hop is re-validated, max 3)
  * hard timeout and response-size cap
  * exceptions never carry the URL (it may contain an API key)

Residual risk (documented in the README): DNS is resolved by this check and again
by the HTTP library, so a hostile DNS server could in theory rebind between the
two. That cannot be exploited here because no hostname in these requests is
attacker-controlled. If URL fetching of user input is ever added, connect to the
validated IP directly (pin) instead of re-resolving.
"""
from __future__ import annotations

import ipaddress
import json
import socket
from dataclasses import dataclass
from typing import Callable, Iterable
from urllib.parse import urljoin, urlsplit

try:
    import requests
except Exception:  # pragma: no cover
    requests = None

Resolver = Callable[[str], Iterable[str]]


class HttpError(Exception):
    """kind: timeout | network | dns | blocked | too_large | redirect | unavailable"""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


@dataclass
class HttpResponse:
    status: int
    headers: dict
    body: bytes

    def json(self):
        return json.loads(self.body.decode("utf-8"))


def default_resolver(host: str) -> list[str]:
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)})
    except (socket.gaierror, UnicodeError, OSError):
        raise HttpError("dns") from None


def is_public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value.split("%")[0]).is_global
    except ValueError:
        return False


def assert_public_host(host: str, resolver: Resolver = default_resolver) -> None:
    """Raise HttpError('blocked') unless every address behind `host` is public."""
    host = host.strip("[]").lower()
    if host in {"localhost", "localhost.localdomain"} or host.endswith((".local", ".internal", ".localhost")):
        raise HttpError("blocked")
    try:
        ipaddress.ip_address(host)
        addresses = [host]
    except ValueError:
        addresses = list(resolver(host))
    if not addresses or not all(is_public_ip(a) for a in addresses):
        raise HttpError("blocked")


class HttpClient:
    def __init__(self, *, timeout: float = 5.0, max_bytes: int = 1_000_000, max_redirects: int = 3,
                 resolver: Resolver = default_resolver, session=None):
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.max_redirects = max_redirects
        self.resolver = resolver
        self._session = session

    @property
    def session(self):
        if self._session is None:
            if requests is None:
                raise HttpError("unavailable")
            self._session = requests.Session()
        return self._session

    def request(self, method: str, url: str, *, headers: dict | None = None, json_body=None,
                timeout: float | None = None, allowed_hosts: Iterable[str] | None = None) -> HttpResponse:
        allowed = {h.lower() for h in allowed_hosts} if allowed_hosts else None
        for _hop in range(self.max_redirects + 1):
            parts = urlsplit(url)
            if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
                raise HttpError("blocked")
            if allowed is not None and parts.hostname.lower() not in allowed:
                raise HttpError("blocked")
            assert_public_host(parts.hostname, self.resolver)
            resp = self._send(method, url, headers, json_body, timeout or self.timeout)
            if resp.status in (301, 302, 303, 307, 308) and method.upper() == "GET":
                location = resp.headers.get("location") or resp.headers.get("Location")
                if not location:
                    raise HttpError("redirect")
                url = urljoin(url, location)
                continue
            return resp
        raise HttpError("redirect")

    def _send(self, method, url, headers, json_body, timeout) -> HttpResponse:
        if requests is None:
            raise HttpError("unavailable")
        try:
            r = self.session.request(method, url, headers=headers, json=json_body,
                                     timeout=(min(timeout, 3.05), timeout), allow_redirects=False, stream=True)
            try:
                body = b""
                for chunk in r.iter_content(chunk_size=16384):
                    body += chunk
                    if len(body) > self.max_bytes:
                        raise HttpError("too_large")
                return HttpResponse(r.status_code, dict(r.headers), body)
            finally:
                r.close()
        except HttpError:
            raise
        except requests.Timeout:
            raise HttpError("timeout") from None
        except requests.RequestException:
            # deliberately drop the original exception: its text can include the full URL (API key)
            raise HttpError("network") from None
