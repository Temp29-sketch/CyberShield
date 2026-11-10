"""Configuration self-check:  python -m cybershield.doctor [--send-test you@example.com]

Prints where the database is, whether it can be opened and written, and whether email delivery is configured.
Never prints passwords or API keys. `--send-test` sends one harmless test message (no verification code) so you
can confirm real delivery before relying on it.
"""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys

from .config import ROOT, ConfigError, load_settings
from .db import Database
from .envfile import load_env_file


def run(argv=None, env=None, out=None) -> int:
    out = out or sys.stdout
    say = lambda *a: print(*a, file=out)
    ap = argparse.ArgumentParser(prog="python -m cybershield.doctor")
    ap.add_argument("--send-test", metavar="EMAIL", help="send a test message to this address")
    args = ap.parse_args(argv)
    if env is None:  # real run: behave exactly like app.py and read ./.env first
        env_file = os.path.join(ROOT, ".env")
        say(f".env file: {'loaded ' + env_file if load_env_file(env_file) or os.path.isfile(env_file) else 'none found at ' + env_file}")
    try:
        s = load_settings(env)
    except ConfigError as exc:
        say(f"CONFIG ERROR: {exc}")
        return 2

    code = 0
    db = Database(s.database_path)
    say("Database")
    say(f"  file:            {db.path}")
    say(f"  exists:          {os.path.exists(db.path)}")
    say(f"  folder writable: {os.access(os.path.dirname(db.path), os.W_OK) if os.path.isdir(os.path.dirname(db.path)) else 'folder does not exist yet (will be created)'}")
    try:
        db.preflight()
        conn = db.connect()
        counts = {}
        for t in ("reports", "report_evidence", "votes", "users"):
            try:
                counts[t] = conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            except sqlite3.Error:
                counts[t] = "n/a (migrations not applied yet)"
        conn.close()
        say("  open + write:    OK   " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    except ConfigError as exc:
        say(f"  open + write:    FAILED - {exc}")
        code = 1

    say("Email")
    say(f"  backend:         {s.mail_backend}")
    if s.mail_backend == "smtp":
        mode = "SSL (implicit TLS)" if s.smtp_use_ssl else "STARTTLS" if s.smtp_use_tls else "none"
        say(f"  server:          {s.smtp_host}:{s.smtp_port}   encryption: {mode}")
        say(f"  username set:    {bool(s.smtp_username)}   password set: {bool(s.smtp_password)}")
        say(f"  from address:    {s.smtp_from_email or '(not set)'}")
        problems = s.smtp_problems()
        say("  configured:      " + ("yes" if not problems else "NO - missing/inconsistent: " + ", ".join(problems)))
        if problems:
            code = code or 1
    else:
        say("  configured:      NO - SMTP_HOST is not set; verification emails cannot be sent")
        code = code or 1

    if args.send_test:
        from .auth import AuthError, SmtpMailer
        if not s.smtp_configured:
            say("Test email: not sent (email is not configured).")
            return code or 1
        try:
            SmtpMailer(s).send_code(args.send_test, "000000", 10)  # sends the normal template with a dummy code
            say("Test email: ACCEPTED by the mail server (check the inbox and spam folder). The code in it is a dummy.")
        except AuthError as exc:
            say(f"Test email: FAILED - {exc.message}  (details are in the log above)")
            code = 1
    return code


if __name__ == "__main__":
    raise SystemExit(run())
