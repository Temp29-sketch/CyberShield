"""Request security: rate limiting, CSRF, security headers, JSON errors, log redaction."""
from __future__ import annotations

import logging
import re
import secrets
import sqlite3
import threading
import time
from functools import wraps

from flask import Flask, current_app, g, jsonify, request, session
from werkzeug.exceptions import HTTPException

from .config import ConfigError, Settings, parse_rate

log = logging.getLogger("cybershield")


class ApiError(Exception):
    def __init__(self, code: str, message: str, status: int = 400, headers: dict | None = None):
        super().__init__(message)
        self.code, self.message, self.status, self.headers = code, message, status, headers or {}


# ------------------------------------------------------------------ rate limiting

class MemoryBackend:
    """Fixed-window counters held in this process. Per-worker only: use Redis when running several workers."""

    def __init__(self):
        self._data: dict[str, tuple[int, int]] = {}
        self._lock = threading.Lock()

    def incr(self, key: str, window: int) -> tuple[int, int]:
        bucket = int(time.time() // window)
        with self._lock:
            if len(self._data) > 50_000:  # bound memory under attack
                self._data = {k: v for k, v in self._data.items() if v[0] >= bucket - 1}
            b, n = self._data.get(key, (bucket, 0))
            n = n + 1 if b == bucket else 1
            self._data[key] = (bucket, n)
        return n, window - int(time.time() % window)


class RedisBackend:
    def __init__(self, client):
        self.client = client

    def incr(self, key: str, window: int) -> tuple[int, int]:
        bucket = int(time.time() // window)
        rkey = f"cs:rl:{key}:{bucket}"
        n = self.client.incr(rkey)
        if n == 1:
            self.client.expire(rkey, window + 1)
        return int(n), window - int(time.time() % window)


class RateLimiter:
    def __init__(self, backend):
        self.backend = backend
        self._fallback = MemoryBackend()

    def hit(self, name: str, ident: str, spec: str) -> tuple[bool, int]:
        """Count one request. Returns (allowed, retry_after_seconds)."""
        limit, window = parse_rate(spec)
        key = f"{name}:{ident}"
        try:
            n, retry = self.backend.incr(key, window)
        except Exception:  # Redis down: degrade to per-process limits rather than failing open
            log.warning("Rate-limit backend unavailable; using in-process counters")
            n, retry = self._fallback.incr(key, window)
        return n <= limit, retry


def build_limiter(settings: Settings, redis_client=None) -> RateLimiter:
    if redis_client is not None:
        return RateLimiter(RedisBackend(redis_client))
    if settings.redis_url:
        try:
            import redis  # type: ignore
        except ImportError:
            raise ConfigError("REDIS_URL is set but the 'redis' package is not installed.") from None
        return RateLimiter(RedisBackend(redis.Redis.from_url(settings.redis_url, socket_timeout=1.0,
                                                             socket_connect_timeout=1.0)))
    if settings.is_production:
        log.warning("No REDIS_URL: rate limits are per-process. Set REDIS_URL when running multiple workers.")
    return RateLimiter(MemoryBackend())


def client_ip() -> str:
    # With TRUSTED_PROXY_COUNT>0 werkzeug's ProxyFix has already rewritten remote_addr from X-Forwarded-For.
    return request.remote_addr or "unknown"


def rate_limited(name: str):
    """Decorator: apply the configured limit for `name`, keyed by IP (and by user when verified)."""
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            svc = current_app.extensions["cybershield"]
            ident = client_ip()
            allowed, retry = svc.limiter.hit(name, ident, svc.settings.rate_limits[name])
            if allowed and session.get("user_id"):
                allowed, retry = svc.limiter.hit(name + ":user", session["user_id"][:16], svc.settings.rate_limits[name])
            if not allowed:
                raise ApiError("rate_limited", "Too many requests. Please slow down and try again shortly.", 429,
                               {"Retry-After": str(max(1, retry))})
            return fn(*a, **kw)
        return wrapper
    return deco


# --------------------------------------------------------------------- CSRF/JSON

def require_csrf() -> None:
    sent = request.headers.get("X-CSRF-Token", "")
    expected = session.get("csrf_token", "")
    if not (sent and expected and secrets.compare_digest(sent, expected)):
        raise ApiError("csrf_failed", "Your session token expired. Refresh the page and try again.", 403)


def json_body() -> dict:
    if not request.is_json:
        raise ApiError("unsupported_media_type", "Send the request as application/json.", 415)
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError("invalid_json", "The request body must be a JSON object.", 400)
    return data


# -------------------------------------------------------------------- redaction

_REDACT = re.compile(r"(?i)((?:api[_-]?key|x-apikey|key|token|secret|password|authorization)[\"'=:\s]+)[^\s&\"',;]+")


class RedactFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = _REDACT.sub(r"\1[REDACTED]", record.getMessage())
            record.args = ()
        except Exception:
            pass
        return True


def configure_logging(settings: Settings) -> None:
    logger = logging.getLogger("cybershield")
    logger.setLevel(logging.DEBUG if settings.debug else logging.INFO)
    if not any(isinstance(f, RedactFilter) for f in logger.filters):
        logger.addFilter(RedactFilter())
    if not logger.handlers and not logging.getLogger().handlers:
        h = logging.StreamHandler()
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
        logger.addHandler(h)


# --------------------------------------------------------------------- hooks

def install_security(app: Flask, settings: Settings) -> None:
    @app.before_request
    def _prepare():
        g.request_id = secrets.token_hex(8)
        g.csp_nonce = secrets.token_urlsafe(16)
        session.permanent = True
        session.setdefault("csrf_token", secrets.token_urlsafe(32))
        session.setdefault("voter_id", secrets.token_urlsafe(24))  # anonymous id: low-confidence only
        if request.path.startswith("/api/"):
            svc = current_app.extensions["cybershield"]
            ok, retry = svc.limiter.hit("default", client_ip(), settings.rate_limits["default"])
            if not ok:
                raise ApiError("rate_limited", "Too many requests. Please slow down.", 429, {"Retry-After": str(max(1, retry))})

    @app.context_processor
    def _ctx():
        return {"csp_nonce": g.get("csp_nonce", "")}

    @app.after_request
    def _headers(resp):
        nonce = g.get("csp_nonce", "")
        h = resp.headers
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "strict-origin-when-cross-origin"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        # Nonce-based CSP: no 'unsafe-inline' for scripts or styles.
        h["Content-Security-Policy"] = (
            f"default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'nonce-{nonce}' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; object-src 'none'; "
            "frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
        if settings.cookie_secure:
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.path.startswith("/api/"):
            h["Cache-Control"] = "no-store"
        h["X-Request-ID"] = g.get("request_id", "")
        return resp

    def _json_error(code: str, message: str, status: int, headers: dict | None = None):
        body = {"error": message, "code": code, "request_id": g.get("request_id")}
        resp = jsonify(body)
        resp.status_code = status
        for k, v in (headers or {}).items():
            resp.headers[k] = v
        return resp

    @app.errorhandler(ApiError)
    def _api_error(e: ApiError):
        return _json_error(e.code, e.message, e.status, e.headers)

    # domain-specific errors carry .code/.message/.status
    from .auth import AuthError
    from .community import CommunityError

    @app.errorhandler(AuthError)
    @app.errorhandler(CommunityError)
    def _domain_error(e):
        return _json_error(e.code, e.message, e.status)

    from .db import DatabaseUnavailable

    @app.errorhandler(DatabaseUnavailable)
    def _db_unavailable(_e):
        return _json_error("database_unavailable", "The service is temporarily unavailable. Please try again shortly.", 503,
                           {"Retry-After": "5"})

    @app.errorhandler(sqlite3.Error)
    def _sqlite_error(e: sqlite3.Error):
        # Log the real problem (including SQLite's message) server-side; never put paths or SQL in the response.
        log.error("Database error [%s]: %s: %s", g.get("request_id"), e.__class__.__name__, e)
        return _json_error("database_unavailable", "The service is temporarily unavailable. Please try again shortly.", 503,
                           {"Retry-After": "5"})

    @app.errorhandler(HTTPException)
    def _http_error(e: HTTPException):
        messages = {400: "Bad request.", 404: "Not found.", 405: "Method not allowed.",
                    413: "Request is too large.", 415: "Unsupported media type."}
        return _json_error(e.name.lower().replace(" ", "_"), messages.get(e.code, e.name), e.code or 500)

    @app.errorhandler(Exception)
    def _unhandled(e: Exception):
        # Log the traceback server-side with the request id; never send it to the client.
        log.error("Unhandled error [%s]: %s", g.get("request_id"), e.__class__.__name__, exc_info=True)
        return _json_error("internal_error", "Something went wrong on our side. Please try again.", 500)
