"""Campus CyberShield: URL threat detection for students.

`create_app()` wires settings, database migrations, the analysis engine and the
security hooks together. Services live in `app.extensions["cybershield"]` so tests
(and operators) can replace any of them.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

from .analyzer import Analyzer
from .auth import AuthService, Mailer, build_mailer
from .config import ROOT, ConfigError, Settings, load_settings
from .db import Database, close_conn
from .domains import TrustedRegistry
from .intel import SafeBrowsingClient, VirusTotalClient
from .migrations import migrate
from .netsafe import HttpClient
from .rdap import RDAPClient
from .routes import bp
from .security import RateLimiter, build_limiter, configure_logging, install_security

log = logging.getLogger("cybershield")

__all__ = ["create_app", "ConfigError", "Settings", "load_settings"]


@dataclass
class Services:
    settings: Settings
    db: Database
    registry: TrustedRegistry
    limiter: RateLimiter
    rdap: RDAPClient
    gsb: SafeBrowsingClient
    vt: VirusTotalClient
    analyzer: Analyzer
    auth: AuthService
    mailer: Mailer


def create_app(settings: Settings | None = None, *, redis_client: Any = None, mailer: Mailer | None = None) -> Flask:
    settings = settings or load_settings()
    configure_logging(settings)

    app = Flask(__name__, template_folder=f"{ROOT}/templates", static_folder=f"{ROOT}/static")
    app.config.update(
        SECRET_KEY=settings.secret_key,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=settings.cookie_secure,
        SESSION_COOKIE_NAME="__Host-cs" if settings.cookie_secure else "cs_session",
        PERMANENT_SESSION_LIFETIME=settings.session_hours * 3600,
        MAX_CONTENT_LENGTH=settings.max_content_length,
        PROPAGATE_EXCEPTIONS=False,
        DEBUG=settings.debug,
    )
    app.json.sort_keys = False
    if settings.trusted_proxy_count:
        # Only trust X-Forwarded-* from exactly this many proxies; otherwise clients could spoof their IP.
        n = settings.trusted_proxy_count
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=n, x_proto=n, x_host=n)  # type: ignore[assignment]

    registry = TrustedRegistry.load(settings.trusted_domains_file, settings.trusted_domains_extra)
    limiter = build_limiter(settings, redis_client)
    rdap = RDAPClient(settings, HttpClient(timeout=settings.rdap_timeout, max_bytes=512_000))
    gsb = SafeBrowsingClient(settings)
    vt = VirusTotalClient(settings, rate_gate=lambda: limiter.hit(
        "vt-outbound", "global", f"{settings.vt_requests_per_minute}/minute")[0])
    analyzer = Analyzer(settings, registry, rdap, gsb, vt)
    mail = mailer or build_mailer(settings)
    db = Database(settings.database_path)

    # One resolved absolute path is used by the preflight check, the migrations and every request.
    log.info("Database file: %s", db.path)
    db.preflight()  # creates the folder if needed; fails fast with a clear message if it is not writable
    # Migrations run at startup (safe to run from several workers at once).
    migrate(db, classify=analyzer.is_suspicious, backup=settings.migration_backup)
    db.enable_wal()

    if settings.mail_backend == "smtp" and not settings.smtp_configured:
        log.warning("Email delivery is NOT configured (missing or inconsistent: %s). Student verification will return "
                    "'email_delivery_unavailable' until this is fixed.", ", ".join(settings.smtp_problems()))
    elif settings.mail_backend == "disabled":
        log.warning("Email delivery is disabled (no SMTP_HOST). Student verification is unavailable; no codes are "
                    "printed anywhere.")
    else:
        log.info("Email delivery: SMTP %s:%s (%s)", settings.smtp_host, settings.smtp_port,
                 "SSL" if settings.smtp_use_ssl else "STARTTLS" if settings.smtp_use_tls else "plain")

    app.extensions["cybershield"] = Services(settings, db, registry, limiter, rdap, gsb, vt, analyzer,
                                             AuthService(settings, mail), mail)
    install_security(app, settings)
    app.teardown_appcontext(close_conn)
    app.register_blueprint(bp)
    return app
