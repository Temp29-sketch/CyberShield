"""Configuration for Campus CyberShield.

Everything tunable lives here: environment parsing, risk-scoring weights,
keyword lists and verdict thresholds. Nothing in the scoring path hard-codes a
number; it all comes from `Settings` (optionally overridden by the JSON file
named in SCORING_CONFIG_FILE).
"""
from __future__ import annotations

import json
import os
import re
import secrets
from dataclasses import dataclass, field, replace
from typing import Any, Mapping

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


class ConfigError(RuntimeError):
    """Raised for invalid or unsafe configuration. Fails fast at startup."""


# --------------------------------------------------------------------------
# Scoring configuration (all overridable via SCORING_CONFIG_FILE)
# --------------------------------------------------------------------------

# Weight per signal id. Signals sharing a `group` are combined with
# diminishing returns (see scoring.py) so correlated evidence is not double-counted.
DEFAULT_WEIGHTS: dict[str, float] = {
    # URL structure
    "raw_ip": 15, "obfuscated_ip": 10, "userinfo": 25, "userinfo_domain_like": 15,
    "shortener": 10, "punycode": 10, "mixed_script": 22, "no_https": 4,
    "excessive_subdomains": 8, "excessive_subdomains_severe": 14,
    "suspicious_tld": 8, "suspicious_encoding": 8, "many_hyphens": 5,
    # keywords (high-risk terms carry their own weight, see DEFAULT_HIGH_RISK_TERMS)
    "suspicious_terms_cap": 10,
    "suspicious_term_host": 4, "suspicious_term_path": 2, "suspicious_term_query": 1,
    "path_multiplier": 0.75, "query_multiplier": 0.5,
    # combinations
    "combo_credential_lure": 20, "combo_official_claim": 18, "combo_multiple_scam_terms": 10,
    # impersonation
    "official_as_subdomain": 45, "homoglyph": 40, "lookalike_typo": 35,
    "brand_in_domain": 30, "brand_in_subdomain": 30, "brand_tld_swap": 20, "fake_portal": 15,
    # domain registration age (second pair applies when the site claims to be an institution / grant)
    "domain_age_strong": 30, "domain_age_recent": 15,
    "domain_age_strong_sensitive": 45, "domain_age_recent_sensitive": 28,
    # external intelligence below the "confirmed" bar (e.g. 1-2 VirusTotal engines)
    "external_flagged_low": 25,
    # community
    "community_verified_base": 25, "community_verified_per_extra": 5, "community_verified_cap": 40,
    "community_anonymous_each": 6, "community_anonymous_cap": 12,
    "community_domain_confirmed": 40,
}

# group -> cap on the group's contribution to the 0-100 score
DEFAULT_GROUP_CAPS: dict[str, float] = {
    "structure": 40, "keywords": 50, "combo": 30, "impersonation": 60,
    "domain_age": 45, "external": 100, "community": 100,
}

# term -> (weight, implies_official_claim). Matching is separator-insensitive
# (verify-account == verify_account == verifyaccount).
DEFAULT_HIGH_RISK_TERMS: dict[str, tuple[float, bool]] = {
    # scam-specific phrases: strong on their own; the first block also claims an official programme
    "fg50k": (28, True), "fg-50k": (28, True), "free-government-grant": (28, True),
    "government-relief": (28, True), "cash-transfer": (28, True),
    "scholarship-grant": (28, True), "student-grant": (28, True),
    "free-cash": (28, False), "claim-reward": (28, False), "claim-prize": (28, False),
    "wallet-connect": (28, False), "seed-phrase": (28, False), "crypto-giveaway": (28, False),
    # credential-lure phrases: common on legitimate sites too, so moderate weight
    "verify-account": (14, False), "account-suspended": (14, False), "urgent-login": (14, False),
    "bank-details": (14, False), "confirm-payment": (14, False), "password-reset": (14, False),
    # single generic words / retail phrases: weak alone, matter mainly in combination
    "bonus": (8, False), "giveaway": (8, False), "gift-card": (8, False),
}

DEFAULT_SUSPICIOUS_TERMS = (
    "login", "log-in", "signin", "sign-in", "secure", "update", "verify", "account", "payment",
    "wallet", "reward", "prize", "free", "support", "webmail", "grant", "relief", "cash", "claim",
)

# Credential-lure words; two or more stuffed into the *hostname* is a classic phishing pattern.
DEFAULT_LURE_TERMS = ("login", "log-in", "signin", "sign-in", "secure", "update", "verify",
                      "account", "payment", "webmail", "support", "wallet")

# Words that, with an official-programme anchor, indicate a fake grant/relief/scholarship claim.
DEFAULT_CLAIM_TERMS = ("grant", "relief", "scholarship", "government", "cash", "claim", "free",
                       "reward", "prize", "student-grant", "scholarship-grant", "cash-transfer",
                       "government-relief", "free-government-grant", "fg50k", "fg-50k")
DEFAULT_CLAIM_ANCHORS = ("grant", "relief", "scholarship", "government")

DEFAULT_SUSPICIOUS_TLDS = frozenset({
    "online", "xyz", "top", "click", "site", "icu", "live", "shop", "buzz", "work", "link",
    "monster", "cfd", "sbs", "rest", "cyou", "tk", "ml", "ga", "cf", "gq", "men", "loan", "zip", "mov",
})

SHORTENERS = frozenset({"bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly", "buff.ly", "cutt.ly",
                        "rb.gy", "shorturl.at", "tiny.cc", "s.id", "t.ly", "rebrand.ly"})

# Hostnames where one hostname serves many unrelated users' content; community
# reports there only ever match the exact URL, never the whole hostname.
SHARED_HOSTING = frozenset({
    "sites.google.com", "docs.google.com", "drive.google.com", "forms.gle", "forms.office.com",
    "storage.googleapis.com", "linktr.ee", "medium.com", "notion.site", "wa.me", "t.me",
})

CATEGORIES = ("Phishing", "Fake giveaway", "Impersonation", "Payment scam", "Malware",
              "Suspicious website", "Other")

# community statuses (stored in reports.status)
STATUS_UNVERIFIED = "Community Reported - Unverified"
STATUS_PENDING = "Suspicious (Pending Verification)"
STATUS_CONFIRMED = "Confirmed Phishing"
LEGACY_STATUS = "Community reported"

_RATE_RE = re.compile(r"^\s*(\d+)\s*/\s*(second|minute|hour|day)\s*$")
_PERIODS = {"second": 1, "minute": 60, "hour": 3600, "day": 86400}


def parse_rate(spec: str) -> tuple[int, int]:
    """'30/minute' -> (30, 60)."""
    m = _RATE_RE.match(spec or "")
    if not m:
        raise ConfigError(f"Invalid rate limit {spec!r}; use e.g. '30/minute'.")
    return int(m.group(1)), _PERIODS[m.group(2)]


_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


def _bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = env.get(name)
    if raw is None or raw.strip() == "":  # an empty value (e.g. from .env.example) means "use the default"
        return default
    v = raw.strip().lower()
    if v in _TRUE:
        return True
    if v in _FALSE:
        return False
    raise ConfigError(f"{name} must be 1/0 or true/false.")


def _int(env: Mapping[str, str], name: str, default: int, lo: int | None = None, hi: int | None = None) -> int:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        v = int(raw.strip())
    except ValueError:
        raise ConfigError(f"{name} must be an integer.") from None
    if (lo is not None and v < lo) or (hi is not None and v > hi):
        raise ConfigError(f"{name} must be between {lo} and {hi}.")
    return v


def _float(env: Mapping[str, str], name: str, default: float, lo: float, hi: float) -> float:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        v = float(raw.strip())
    except ValueError:
        raise ConfigError(f"{name} must be a number.") from None
    if not lo <= v <= hi:
        raise ConfigError(f"{name} must be between {lo} and {hi}.")
    return v


def _list(env: Mapping[str, str], name: str, default: tuple[str, ...] = ()) -> tuple[str, ...]:
    raw = env.get(name)
    if raw is None:
        return default
    return tuple(x.strip().lower() for x in raw.split(",") if x.strip())


def resolve_database_path(raw: str, *, root: str = ROOT, cwd: str | None = None) -> str:
    """Return ONE absolute, normalised database path, independent of the working directory.

    * unset            -> <project>/data/cybershield.db, unless an older <project>/cybershield.db already
                          exists, in which case that file keeps being used (we never silently start a new database)
    * absolute         -> used as given (after ~ expansion)
    * relative         -> relative to the PROJECT folder, not the current directory. If a database from an older
                          cwd-relative setup exists and the project-relative file does not, that file is used.
    """
    cwd = cwd or os.getcwd()
    raw = (raw or "").strip().strip("\"'")  # tolerate quotes copied from .env files
    if raw == ":memory:":
        raise ConfigError("DATABASE_PATH=:memory: is not supported; use a file path.")
    if not raw:
        legacy = os.path.join(root, "cybershield.db")
        return legacy if os.path.isfile(legacy) else os.path.join(root, "data", "cybershield.db")
    expanded = os.path.expanduser(raw)
    if os.path.isabs(expanded):
        return os.path.normpath(expanded)
    primary = os.path.normpath(os.path.join(root, expanded))
    cwd_based = os.path.normpath(os.path.join(cwd, expanded))
    if not os.path.exists(primary) and os.path.isfile(cwd_based):
        return cwd_based
    return primary


def _smtp_host_is_gmail(host: str) -> bool:
    return host.lower() in {"smtp.gmail.com", "smtp.googlemail.com"}


@dataclass(frozen=True)
class Settings:
    env: str = "development"
    debug: bool = False
    secret_key: str = ""
    identity_pepper: str = ""
    database_path: str = os.path.join(ROOT, "data", "cybershield.db")  # always absolute after load_settings()
    migration_backup: bool = True
    cookie_secure: bool = False
    session_hours: int = 12
    max_content_length: int = 32 * 1024
    trusted_proxy_count: int = 0

    # RDAP / domain age
    enable_rdap: bool = True
    domain_age_days: int = 30
    domain_age_strong_days: int = 7
    rdap_timeout: float = 5.0
    rdap_bootstrap_url: str = "https://data.iana.org/rdap/dns.json"
    rdap_cache_ok_days: int = 30
    rdap_cache_missing_hours: int = 24
    rdap_cache_error_minutes: int = 15

    # external threat intelligence (all optional)
    gsb_api_key: str = field(default="", repr=False)
    vt_api_key: str = field(default="", repr=False)
    external_timeout: float = 5.0
    external_cache_seconds: int = 3600
    external_error_cache_seconds: int = 300
    vt_min_malicious: int = 3
    vt_max_analysis_age_days: int = 30
    vt_requests_per_minute: int = 4

    # rate limiting
    redis_url: str = field(default="", repr=False)
    rate_limits: dict = field(default_factory=lambda: {
        "scan": "30/minute", "report": "10/hour", "vote": "60/hour",
        "auth_request": "5/hour", "auth_verify": "20/hour", "default": "120/minute"})

    # community policy
    pending_min_verified_reports: int = 1
    confirm_min_verified_reporters: int = 3
    allow_anonymous_reports: bool = True
    allow_anonymous_votes: bool = True

    # verified student accounts (email one-time codes)
    verified_email_domains: tuple = ("binghamuni.edu.ng",)
    mail_backend: str = "disabled"  # smtp | disabled   (there is no console/"print the code" mode)
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_use_tls: bool = True  # STARTTLS (port 587)
    smtp_use_ssl: bool = False  # implicit TLS (port 465); mutually exclusive with smtp_use_tls
    smtp_username: str = ""
    smtp_password: str = field(default="", repr=False)
    smtp_from_email: str = ""
    smtp_timeout: float = 15.0
    auth_code_minutes: int = 10
    auth_code_max_attempts: int = 5

    # registry & scoring
    trusted_domains_file: str = os.path.join(DATA_DIR, "trusted_domains.json")
    trusted_domains_extra: tuple = ()
    impersonation_allowlist: tuple = ()
    suspicious_min: int = 20
    high_risk_min: int = 40
    subdomain_limit: int = 3
    weights: dict = field(default_factory=lambda: dict(DEFAULT_WEIGHTS))
    group_caps: dict = field(default_factory=lambda: dict(DEFAULT_GROUP_CAPS))
    high_risk_terms: dict = field(default_factory=lambda: dict(DEFAULT_HIGH_RISK_TERMS))
    suspicious_terms: tuple = DEFAULT_SUSPICIOUS_TERMS
    lure_terms: tuple = DEFAULT_LURE_TERMS
    claim_terms: tuple = DEFAULT_CLAIM_TERMS
    claim_anchors: tuple = DEFAULT_CLAIM_ANCHORS
    suspicious_tlds: frozenset = DEFAULT_SUSPICIOUS_TLDS
    shared_hosting: frozenset = SHARED_HOSTING

    @property
    def is_production(self) -> bool:
        return self.env == "production"

    def smtp_problems(self) -> list[str]:
        """Names of settings that are missing/inconsistent for real email delivery (never values)."""
        problems = []
        if not self.smtp_host:
            problems.append("SMTP_HOST")
        if not self.smtp_from_email or "@" not in self.smtp_from_email:
            problems.append("SMTP_FROM_EMAIL")
        if bool(self.smtp_username) != bool(self.smtp_password) or (_smtp_host_is_gmail(self.smtp_host) and not self.smtp_username):
            problems.append("SMTP_USERNAME and SMTP_PASSWORD (set both; Gmail always requires them)")
        if not (self.smtp_use_tls or self.smtp_use_ssl) and self.smtp_username:
            problems.append("SMTP_USE_TLS or SMTP_USE_SSL (credentials must not be sent unencrypted)")
        return problems

    @property
    def smtp_configured(self) -> bool:
        return self.mail_backend == "smtp" and not self.smtp_problems()


def _apply_scoring_file(path: str, base: dict[str, Any]) -> dict[str, Any]:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ConfigError(f"Cannot read SCORING_CONFIG_FILE: {exc.__class__.__name__}") from None
    if not isinstance(data, dict):
        raise ConfigError("SCORING_CONFIG_FILE must contain a JSON object.")
    out = dict(base)
    for key in ("weights", "group_caps"):
        if key in data:
            if not isinstance(data[key], dict) or not all(isinstance(v, (int, float)) for v in data[key].values()):
                raise ConfigError(f"{key} must map names to numbers.")
            out[key] = {**base[key], **data[key]}
    if "high_risk_terms" in data:
        merged = dict(base["high_risk_terms"])
        for term, spec in data["high_risk_terms"].items():
            weight, claim = (spec, False) if isinstance(spec, (int, float)) else (spec[0], bool(spec[1]))
            merged[term.lower()] = (float(weight), claim)
        out["high_risk_terms"] = merged
    for key in ("suspicious_terms", "lure_terms", "claim_terms", "claim_anchors"):
        if key in data:
            out[key] = tuple(str(x).lower() for x in data[key])
    for key in ("suspicious_tlds", "shared_hosting"):
        if key in data:
            out[key] = frozenset(str(x).lower() for x in data[key])
    for key in ("suspicious_min", "high_risk_min", "subdomain_limit"):
        if key in data:
            out[key] = int(data[key])
    return out


def load_settings(env: Mapping[str, str] | None = None, **overrides: Any) -> Settings:
    """Build Settings from the environment. Production mode refuses unsafe defaults."""
    env = os.environ if env is None else env
    app_env = (env.get("APP_ENV") or "development").strip().lower()
    if app_env not in {"development", "production", "testing"}:
        raise ConfigError("APP_ENV must be development, production or testing.")
    prod = app_env == "production"

    secret = env.get("SECRET_KEY", "").strip()
    if prod and len(secret) < 32:
        raise ConfigError("SECRET_KEY must be set (32+ characters) when APP_ENV=production.")
    if not secret:
        # Development convenience only: sessions reset on every restart.
        secret = secrets.token_hex(32)
    pepper = env.get("IDENTITY_PEPPER", "").strip() or secret

    debug = _bool(env, "FLASK_DEBUG", False)
    if prod and debug:
        raise ConfigError("FLASK_DEBUG must be off in production.")

    cookie_secure = _bool(env, "COOKIE_SECURE", prod)
    if prod and not cookie_secure:
        raise ConfigError("COOKIE_SECURE cannot be disabled in production (serve over HTTPS).")

    db_url = env.get("DATABASE_URL", "").strip()
    db_path = env.get("DATABASE_PATH", "").strip()
    if db_url:
        if db_url.startswith("sqlite:///"):
            db_path = db_url[len("sqlite:///"):]
        else:
            raise ConfigError("Only sqlite:/// DATABASE_URL values are implemented. "
                              "PostgreSQL is a planned adapter (see README), not yet supported.")
    database_path = resolve_database_path(db_path)

    smtp_host = env.get("SMTP_HOST", "").strip()
    requested = (env.get("MAIL_BACKEND") or "").strip().lower()
    if requested == "console":
        raise ConfigError("MAIL_BACKEND=console was removed: verification codes are never printed to the terminal. "
                          "Use MAIL_BACKEND=smtp with the SMTP_* settings, or MAIL_BACKEND=disabled.")
    if requested not in {"", "smtp", "disabled"}:
        raise ConfigError("MAIL_BACKEND must be smtp or disabled.")
    # Explicit and visible: real delivery when SMTP is configured, otherwise disabled. Never a silent fallback.
    mail_backend = requested or ("smtp" if smtp_host else "disabled")

    # TLS (STARTTLS, port 587) and SSL (implicit TLS, port 465) are mutually exclusive.
    legacy_tls = env.get("SMTP_STARTTLS")  # name used by the previous version
    tls_raw = env.get("SMTP_USE_TLS", legacy_tls)
    tls_given = tls_raw is not None and tls_raw.strip() != ""
    smtp_use_ssl = _bool(env, "SMTP_USE_SSL", False)
    smtp_use_tls = _bool({"X": tls_raw} if tls_raw is not None else {}, "X", True)
    if smtp_use_ssl and smtp_use_tls and tls_given:
        raise ConfigError("SMTP_USE_TLS and SMTP_USE_SSL cannot both be true. Use TLS=true/SSL=false with port 587, "
                          "or TLS=false/SSL=true with port 465.")
    if smtp_use_ssl and not tls_given:
        smtp_use_tls = False  # SSL chosen on its own: the TLS default must not accidentally stay on
    smtp_username = (env.get("SMTP_USERNAME") or env.get("SMTP_USER") or "").strip()
    smtp_password = env.get("SMTP_PASSWORD", "")
    if _smtp_host_is_gmail(smtp_host):
        smtp_password = "".join(smtp_password.split())  # Google shows App Passwords as 4 groups separated by spaces
    if smtp_username and not (smtp_use_tls or smtp_use_ssl):
        raise ConfigError("SMTP credentials are set but both SMTP_USE_TLS and SMTP_USE_SSL are false; refusing to "
                          "send the password unencrypted.")

    rate_limits = {"scan": "30/minute", "report": "10/hour", "vote": "60/hour",
                   "auth_request": "5/hour", "auth_verify": "20/hour", "default": "120/minute"}
    for name in rate_limits:
        override = env.get(f"RATE_LIMIT_{name.upper()}")
        if override:
            rate_limits[name] = override
    for spec in rate_limits.values():
        parse_rate(spec)  # validate early

    age_days = _int(env, "DOMAIN_AGE_DAYS", 30, 1, 3650)
    strong = min(_int(env, "DOMAIN_AGE_STRONG_DAYS", 7, 1, 3650), age_days)

    base: dict[str, Any] = dict(
        weights=dict(DEFAULT_WEIGHTS), group_caps=dict(DEFAULT_GROUP_CAPS),
        high_risk_terms=dict(DEFAULT_HIGH_RISK_TERMS), suspicious_terms=DEFAULT_SUSPICIOUS_TERMS,
        lure_terms=DEFAULT_LURE_TERMS, claim_terms=DEFAULT_CLAIM_TERMS, claim_anchors=DEFAULT_CLAIM_ANCHORS,
        suspicious_tlds=DEFAULT_SUSPICIOUS_TLDS, shared_hosting=SHARED_HOSTING,
        suspicious_min=_int(env, "SUSPICIOUS_MIN_SCORE", 20, 1, 99),
        high_risk_min=_int(env, "HIGH_RISK_MIN_SCORE", 40, 2, 100),
        subdomain_limit=_int(env, "SUBDOMAIN_LIMIT", 3, 1, 20),
    )
    if env.get("SCORING_CONFIG_FILE"):
        base = _apply_scoring_file(env["SCORING_CONFIG_FILE"], base)
    if base["suspicious_min"] >= base["high_risk_min"]:
        raise ConfigError("SUSPICIOUS_MIN_SCORE must be lower than HIGH_RISK_MIN_SCORE.")

    settings = Settings(
        env=app_env, debug=debug, secret_key=secret, identity_pepper=pepper,
        database_path=database_path, migration_backup=_bool(env, "MIGRATION_BACKUP", True),
        cookie_secure=cookie_secure, session_hours=_int(env, "SESSION_HOURS", 12, 1, 24 * 30),
        max_content_length=_int(env, "MAX_CONTENT_LENGTH", 32 * 1024, 1024, 1024 * 1024),
        trusted_proxy_count=_int(env, "TRUSTED_PROXY_COUNT", 0, 0, 10),
        enable_rdap=_bool(env, "ENABLE_RDAP", True), domain_age_days=age_days, domain_age_strong_days=strong,
        rdap_timeout=_float(env, "RDAP_TIMEOUT", 5.0, 0.5, 30.0),
        rdap_bootstrap_url=env.get("RDAP_BOOTSTRAP_URL", "https://data.iana.org/rdap/dns.json"),
        gsb_api_key=env.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip(),
        vt_api_key=env.get("VIRUSTOTAL_API_KEY", "").strip(),
        external_timeout=_float(env, "EXTERNAL_TIMEOUT", 5.0, 0.5, 30.0),
        external_cache_seconds=_int(env, "EXTERNAL_CACHE_SECONDS", 3600, 0, 86400),
        vt_min_malicious=_int(env, "VIRUSTOTAL_MIN_MALICIOUS", 3, 1, 70),
        vt_requests_per_minute=_int(env, "VIRUSTOTAL_REQUESTS_PER_MINUTE", 4, 1, 1000),
        redis_url=env.get("REDIS_URL", "").strip(), rate_limits=rate_limits,
        pending_min_verified_reports=_int(env, "PENDING_MIN_VERIFIED_REPORTS", 1, 1, 100),
        confirm_min_verified_reporters=_int(env, "CONFIRM_MIN_VERIFIED_REPORTERS", 3, 1, 100),
        allow_anonymous_reports=_bool(env, "ALLOW_ANONYMOUS_REPORTS", True),
        allow_anonymous_votes=_bool(env, "ALLOW_ANONYMOUS_VOTES", True),
        verified_email_domains=_list(env, "VERIFIED_EMAIL_DOMAINS", ("binghamuni.edu.ng",)),
        mail_backend=mail_backend, smtp_host=smtp_host,
        smtp_port=_int(env, "SMTP_PORT", 465 if (smtp_use_ssl and not env.get("SMTP_PORT")) else 587, 1, 65535),
        smtp_use_tls=smtp_use_tls, smtp_use_ssl=smtp_use_ssl, smtp_username=smtp_username,
        smtp_password=smtp_password,
        smtp_from_email=(env.get("SMTP_FROM_EMAIL") or env.get("SMTP_FROM") or "").strip(),
        smtp_timeout=_float(env, "SMTP_TIMEOUT", 15.0, 1.0, 120.0),
        auth_code_minutes=_int(env, "AUTH_CODE_MINUTES", 10, 1, 60),
        auth_code_max_attempts=_int(env, "AUTH_CODE_MAX_ATTEMPTS", 5, 1, 20),
        trusted_domains_file=env.get("TRUSTED_DOMAINS_FILE") or os.path.join(DATA_DIR, "trusted_domains.json"),
        trusted_domains_extra=_list(env, "TRUSTED_DOMAINS_EXTRA"),
        impersonation_allowlist=_list(env, "IMPERSONATION_ALLOWLIST"),
        **base,
    )
    if overrides:
        settings = replace(settings, **overrides)
    return settings
