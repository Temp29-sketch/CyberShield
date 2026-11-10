"""Verified student identity via email one-time codes.

Why: community confirmation must not rest on cookies a person can reset at will.
A student proves control of a campus mailbox (e.g. *@binghamuni.edu.ng) by entering a
6-digit code we email. Their identity is HMAC-SHA256(pepper, canonical_email), stored
instead of the address itself, so the same mailbox always maps to the same identity.

Limits you should know about (also in the README):
  * It proves mailbox control, not that the person is a real, unique student.
    Someone with several mailboxes/aliases counts as several people.
  * "+tag" aliases are collapsed, but mail systems that ignore dots or have other
    alias schemes can still give one person more than one address.
  * It needs a working mail transport (SMTP). Without one, verification is
    unavailable and every report/vote stays low-confidence.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import re
import secrets
import smtplib
import socket
import ssl
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid

from .config import Settings

log = logging.getLogger("cybershield.auth")
_EMAIL_RE = re.compile(r"^[a-z0-9][a-z0-9._%+\-]{0,63}@([a-z0-9-]+(\.[a-z0-9-]+)+)$")


class AuthError(Exception):
    def __init__(self, code: str, message: str, status: int = 400):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def canonical_email(raw: object, allowed_domains: tuple) -> tuple[str, str]:
    """Return (canonical_address, domain). Raises AuthError for anything not an allowed campus address."""
    if not isinstance(raw, str):
        raise AuthError("invalid_email", "Enter your student email address.")
    email = raw.strip().lower()
    m = _EMAIL_RE.match(email) if len(email) <= 254 else None
    if not m:
        raise AuthError("invalid_email", "Enter a valid email address.")
    local, domain = email.rsplit("@", 1)
    local = local.split("+", 1)[0]  # collapse plus-aliases: name+1@ and name+2@ are one mailbox
    if not local:
        raise AuthError("invalid_email", "Enter a valid email address.")
    if not any(domain == d or domain.endswith("." + d) for d in allowed_domains):
        raise AuthError("email_domain_not_allowed",
                        "Use your campus email address (" + ", ".join("@" + d for d in allowed_domains) + ").")
    return f"{local}@{domain}", domain


# ----------------------------------------------------------------- mail backends

class Mailer:
    """A mailer either delivers the message or raises AuthError. It never pretends, and never prints codes."""

    available = False

    def send_code(self, to: str, code: str, minutes: int) -> None:  # pragma: no cover - interface
        raise NotImplementedError


class MemoryMailer(Mailer):
    """Automated tests only (injected by the test suite; cannot be selected through configuration)."""

    available = True

    def __init__(self):
        self.outbox: list[tuple[str, str]] = []

    def send_code(self, to, code, minutes):
        self.outbox.append((to, code))


UNAVAILABLE = ("email_delivery_unavailable",
               "Email delivery is not configured on this server, so verification codes cannot be sent. "
               "Ask the administrator to set the SMTP_* settings.", 503)


class DisabledMailer(Mailer):
    """MAIL_BACKEND=disabled: verification is off. Requests fail with a clear error; nothing is sent or printed."""

    available = False

    def send_code(self, to, code, minutes):
        raise AuthError(*UNAVAILABLE)


class SmtpMailer(Mailer):
    """Real delivery over SMTP: STARTTLS (587) or implicit SSL (465), with authentication.

    send_code() returns only after the SMTP server has ACCEPTED the message. Every failure becomes an
    AuthError (so the route can never answer 2xx) and a log line that names the problem but never contains
    the password, the verification code or the recipient address.
    """

    def __init__(self, settings: Settings, smtp_factory=None, smtp_ssl_factory=None):
        self.s = settings
        self._smtp = smtp_factory or smtplib.SMTP
        self._smtp_ssl = smtp_ssl_factory or smtplib.SMTP_SSL

    @property
    def available(self) -> bool:  # type: ignore[override]
        return self.s.smtp_configured

    def _fail(self, code: str, public: str, status: int, detail: str) -> "AuthError":
        mode = "SSL" if self.s.smtp_use_ssl else "STARTTLS" if self.s.smtp_use_tls else "plain"
        log.error("Email delivery failed: %s (host=%s port=%s mode=%s)", detail, self.s.smtp_host, self.s.smtp_port, mode)
        return AuthError(code, public, status)

    def send_code(self, to: str, code: str, minutes: int) -> None:
        s = self.s
        problems = s.smtp_problems() if s.mail_backend == "smtp" else ["MAIL_BACKEND"]
        if problems:
            log.error("Email delivery is not configured; missing or inconsistent: %s", ", ".join(problems))
            raise AuthError(*UNAVAILABLE)
        msg = EmailMessage()
        msg["From"] = formataddr(("Campus CyberShield", s.smtp_from_email))
        msg["To"] = to
        msg["Subject"] = "Your Campus CyberShield verification code"
        msg["Date"] = formatdate(localtime=False)
        msg["Message-ID"] = make_msgid(domain=s.smtp_from_email.rsplit("@", 1)[-1])
        msg.set_content(f"Your verification code is {code}. It expires in {minutes} minutes.\n\n"
                        "If you did not request it, you can ignore this message. Never share this code with anyone.")
        try:
            context = ssl.create_default_context()
            if s.smtp_use_ssl:
                server = self._smtp_ssl(s.smtp_host, s.smtp_port, timeout=s.smtp_timeout, context=context)
            else:
                server = self._smtp(s.smtp_host, s.smtp_port, timeout=s.smtp_timeout)
            with server:
                server.ehlo()
                if s.smtp_use_tls and not s.smtp_use_ssl:
                    server.starttls(context=context)
                    server.ehlo()
                if s.smtp_username:
                    server.login(s.smtp_username, s.smtp_password)
                refused = server.send_message(msg)
            if refused:  # some recipients were refused without an exception
                raise smtplib.SMTPRecipientsRefused(refused)
        except smtplib.SMTPAuthenticationError as exc:
            raise self._fail("email_delivery_failed", "The server could not sign in to the mail provider. "
                             "The administrator needs to check the SMTP credentials.", 503,
                             f"SMTP authentication failed (server code {exc.smtp_code}); check SMTP_USERNAME and "
                             "SMTP_PASSWORD (Gmail requires an App Password)") from None
        except (smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused, smtplib.SMTPDataError) as exc:
            raise self._fail("email_rejected", "The mail server rejected the message. Check the address and try again, "
                             "or contact the administrator.", 502,
                             f"message rejected by the mail server ({exc.__class__.__name__})") from None
        except (TimeoutError, socket.timeout):
            raise self._fail("email_delivery_failed", "The mail server did not respond in time. Please try again.", 503,
                             f"connection to the mail server timed out after {s.smtp_timeout:g}s") from None
        except smtplib.SMTPServerDisconnected as exc:
            # smtplib reports a timeout while waiting for the server's reply as "Connection unexpectedly closed: timed out"
            if "timed out" in str(exc).lower():
                raise self._fail("email_delivery_failed", "The mail server did not respond in time. Please try again.", 503,
                                 f"connection to the mail server timed out after {s.smtp_timeout:g}s") from None
            raise self._fail("email_delivery_failed", "The mail server closed the connection unexpectedly. Please try again.", 503,
                             "the mail server closed the connection unexpectedly") from None
        except (smtplib.SMTPConnectError, smtplib.SMTPHeloError,
                smtplib.SMTPNotSupportedError, ssl.SSLError, socket.gaierror, ConnectionError, OSError) as exc:
            raise self._fail("email_delivery_failed", "Could not reach the mail server. Please try again later.", 503,
                             f"could not connect or negotiate with the mail server ({exc.__class__.__name__})") from None
        except smtplib.SMTPException as exc:
            raise self._fail("email_delivery_failed", "The mail server reported an error. Please try again later.", 503,
                             f"SMTP error ({exc.__class__.__name__})") from None


def build_mailer(settings: Settings) -> Mailer:
    """SMTP or disabled - chosen explicitly by configuration. There is no console fallback."""
    return SmtpMailer(settings) if settings.mail_backend == "smtp" else DisabledMailer()


# --------------------------------------------------------------------- service

def _now() -> datetime:
    return datetime.now(timezone.utc)


class AuthService:
    def __init__(self, settings: Settings, mailer: Mailer):
        self.s = settings
        self.mailer = mailer

    def _h(self, *parts: str) -> str:
        return hmac.new(self.s.identity_pepper.encode(), "\x1f".join(parts).encode(), hashlib.sha256).hexdigest()

    def user_id(self, email: str) -> str:
        return self._h("user", email)

    def request_code(self, conn, raw_email: object) -> None:
        email, _domain = canonical_email(raw_email, self.s.verified_email_domains)
        if not self.mailer.available:
            raise AuthError(*UNAVAILABLE)  # clear error up front; no code is generated or stored
        email_hash = self._h("email", email)
        row = conn.execute("SELECT created_at FROM auth_codes WHERE email_hash=?", (email_hash,)).fetchone()
        if row and _now() - datetime.fromisoformat(row["created_at"]) < timedelta(seconds=60):
            raise AuthError("code_recently_sent", "A code was just sent. Wait a minute before asking again.", 429)
        code = f"{secrets.randbelow(10**6):06d}"
        # send first: if mail fails we do not leave an unusable code behind
        self.mailer.send_code(email, code, self.s.auth_code_minutes)
        conn.execute(
            "INSERT INTO auth_codes(email_hash, code_hash, expires_at, attempts, created_at) VALUES(?,?,?,0,?) "
            "ON CONFLICT(email_hash) DO UPDATE SET code_hash=excluded.code_hash, expires_at=excluded.expires_at, "
            "attempts=0, created_at=excluded.created_at",
            (email_hash, self._h("code", email, code),
             (_now() + timedelta(minutes=self.s.auth_code_minutes)).isoformat(), _now().isoformat()))

    def verify(self, conn, raw_email: object, raw_code: object) -> str:
        """Return the verified user id, or raise AuthError."""
        email, domain = canonical_email(raw_email, self.s.verified_email_domains)
        code = raw_code.strip() if isinstance(raw_code, str) else ""
        generic = AuthError("invalid_code", "That code is invalid or has expired. Request a new one.")
        if not re.fullmatch(r"\d{6}", code):
            raise generic
        email_hash = self._h("email", email)
        row = conn.execute("SELECT code_hash, expires_at, attempts FROM auth_codes WHERE email_hash=?", (email_hash,)).fetchone()
        if not row or datetime.fromisoformat(row["expires_at"]) <= _now() or row["attempts"] >= self.s.auth_code_max_attempts:
            raise generic
        # count the attempt BEFORE comparing so parallel guesses cannot exceed the limit
        conn.execute("UPDATE auth_codes SET attempts=attempts+1 WHERE email_hash=?", (email_hash,))
        if not hmac.compare_digest(row["code_hash"], self._h("code", email, code)):
            raise generic
        conn.execute("DELETE FROM auth_codes WHERE email_hash=?", (email_hash,))
        uid = self.user_id(email)
        now = _now().isoformat()
        conn.execute("INSERT INTO users(id,email_domain,created_at,last_login_at) VALUES(?,?,?,?) "
                     "ON CONFLICT(id) DO UPDATE SET last_login_at=excluded.last_login_at", (uid, domain, now, now))
        return uid

    def user_exists(self, conn, uid: str) -> bool:
        return conn.execute("SELECT 1 FROM users WHERE id=?", (uid,)).fetchone() is not None
