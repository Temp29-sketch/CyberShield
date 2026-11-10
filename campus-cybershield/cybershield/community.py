"""Community threat intelligence: reports, evidence, votes and status progression.

Trust model (important):
  * A *verified* identity is a student who proved control of a campus mailbox with a
    one-time email code (see auth.py). Their id is a keyed hash of the canonical
    address, so it cannot be reset by clearing cookies or opening a new session.
  * An *anonymous* identity is just a session cookie. It is trivially resettable, so
    anonymous reports and votes are stored and displayed as LOW-CONFIDENCE signals and
    NEVER count toward confirmation.

Status policy (all thresholds configurable):
  Community Reported - Unverified   default for a first report with no suspicious indicators
  Suspicious (Pending Verification) heuristics flagged the URL, OR >= PENDING_MIN_VERIFIED_REPORTS verified reporters
  Confirmed Phishing                >= CONFIRM_MIN_VERIFIED_REPORTERS distinct verified reporters, unless
                                    verified "not helpful" votes outnumber verified supporters
                                    (reporters + helpful votes), or the URL is on an official domain
  Confirmation is sticky: votes can never automatically erase it (a moderator can, via SQL).
  Official-domain URLs are never auto-confirmed by the crowd (anti-defamation guard).
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .config import (CATEGORIES, STATUS_CONFIRMED, STATUS_PENDING, STATUS_UNVERIFIED, Settings)
from .db import transaction
from .domains import ParsedURL, TrustedRegistry


class CommunityError(Exception):
    def __init__(self, code: str, message: str, status: int = 400):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


@dataclass(frozen=True)
class Identity:
    kind: str  # "verified" | "anon"
    id: str

    @property
    def verified(self) -> bool:
        return self.kind == "verified"

    @property
    def vote_key(self) -> str:
        return ("u:" if self.verified else "a:") + self.id


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


_REPORT_SQL = """
SELECT r.*,
 (SELECT COUNT(*) FROM report_evidence e WHERE e.report_id=r.id) AS evidence_count,
 (SELECT COUNT(DISTINCT e.user_id) FROM report_evidence e WHERE e.report_id=r.id AND e.verified=1) AS verified_reporters,
 (SELECT COUNT(*) FROM report_evidence e WHERE e.report_id=r.id AND e.verified=0) AS anonymous_reporters,
 (SELECT MAX(e.created_at) FROM report_evidence e WHERE e.report_id=r.id) AS last_reported_at,
 (SELECT COUNT(*) FROM report_evidence e WHERE e.report_id=r.id AND e.created_at>=?) AS recent_reports,
 (SELECT COALESCE(SUM(CASE WHEN v.value=1 AND v.verified=1 THEN 1 ELSE 0 END),0) FROM votes v WHERE v.report_id=r.id) AS vup,
 (SELECT COALESCE(SUM(CASE WHEN v.value=-1 AND v.verified=1 THEN 1 ELSE 0 END),0) FROM votes v WHERE v.report_id=r.id) AS vdown,
 (SELECT COALESCE(SUM(CASE WHEN v.value=1 AND v.verified=0 THEN 1 ELSE 0 END),0) FROM votes v WHERE v.report_id=r.id) AS aup,
 (SELECT COALESCE(SUM(CASE WHEN v.value=-1 AND v.verified=0 THEN 1 ELSE 0 END),0) FROM votes v WHERE v.report_id=r.id) AS adown
FROM reports r
"""


def _week_ago() -> str:
    return (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()


def _categories(conn, ids: list[int]) -> dict[int, list[dict]]:
    if not ids:
        return {}
    marks = ",".join("?" * len(ids))  # placeholders only; values stay parameterised
    out: dict[int, list[dict]] = {i: [] for i in ids}
    for r in conn.execute(f"SELECT report_id, category, COUNT(*) AS n FROM report_evidence "
                          f"WHERE report_id IN ({marks}) GROUP BY report_id, category ORDER BY n DESC", ids):
        out[r["report_id"]].append({"name": r["category"], "count": r["n"]})
    return out


def _to_dict(row, cats: list[dict]) -> dict:
    confirmed = row["status"] == STATUS_CONFIRMED
    confidence = "high" if confirmed else "medium" if row["verified_reporters"] >= 1 else "low"
    return {
        "id": row["id"], "url": row["url"], "description": row["description"], "category": row["category"],
        "created_at": row["created_at"], "status": row["status"],
        # legacy fields: totals across verified + anonymous voters
        "upvotes": row["vup"] + row["aup"], "downvotes": row["vdown"] + row["adown"],
        # new fields
        "confirmed": confirmed, "confidence": confidence,
        "report_count": row["evidence_count"], "verified_reporters": row["verified_reporters"],
        "anonymous_reports": row["anonymous_reporters"], "recent_reports_7d": row["recent_reports"],
        "last_reported_at": row["last_reported_at"], "categories": cats,
        "votes": {"verified_helpful": row["vup"], "verified_not_helpful": row["vdown"],
                  "anonymous_helpful": row["aup"], "anonymous_not_helpful": row["adown"]},
    }


def get_report(conn, report_id: int) -> dict | None:
    row = conn.execute(_REPORT_SQL + " WHERE r.id=?", (_week_ago(), report_id)).fetchone()
    if not row:
        return None
    return _to_dict(row, _categories(conn, [row["id"]])[row["id"]])


def get_report_by_url(conn, normalized: str) -> dict | None:
    row = conn.execute(_REPORT_SQL + " WHERE r.normalized_url=?", (_week_ago(), normalized)).fetchone()
    return _to_dict(row, _categories(conn, [row["id"]])[row["id"]]) if row else None


def list_reports(conn, limit: int = 30) -> tuple[list[dict], int]:
    rows = conn.execute(_REPORT_SQL + " ORDER BY r.created_at DESC, r.id DESC LIMIT ?", (_week_ago(), limit)).fetchall()
    cats = _categories(conn, [r["id"] for r in rows])
    total = conn.execute("SELECT COUNT(*) AS n FROM reports").fetchone()["n"]
    return [_to_dict(r, cats[r["id"]]) for r in rows], total


def evidence_items(conn, report_id: int, limit: int = 50) -> list[dict]:
    """Evidence text without any reporter identity."""
    return [{"description": r["description"], "category": r["category"], "created_at": r["created_at"],
             "verified": bool(r["verified"])} for r in conn.execute(
        "SELECT description, category, created_at, verified FROM report_evidence WHERE report_id=? "
        "ORDER BY created_at DESC, id DESC LIMIT ?", (report_id, limit))]


def recompute_status(conn, settings: Settings, registry: TrustedRegistry, report_id: int) -> str:
    """Re-evaluate the status. Must run inside the caller's write transaction."""
    row = conn.execute(_REPORT_SQL + " WHERE r.id=?", (_week_ago(), report_id)).fetchone()
    if row["status"] == STATUS_CONFIRMED:
        return STATUS_CONFIRMED  # sticky
    verified = row["verified_reporters"]
    supporters = verified + row["vup"]
    disputed = row["vdown"] > supporters
    official = registry.match(row["host"] or "") is not None
    if verified >= settings.confirm_min_verified_reporters and not disputed and not official:
        conn.execute("UPDATE reports SET status=?, confirmed_at=?, updated_at=? WHERE id=?",
                     (STATUS_CONFIRMED, _now(), _now(), report_id))
        return STATUS_CONFIRMED
    if row["heuristic_suspicious"] or verified >= settings.pending_min_verified_reports:
        new = STATUS_PENDING
    else:
        new = STATUS_UNVERIFIED
    if new != row["status"]:
        conn.execute("UPDATE reports SET status=?, updated_at=? WHERE id=?", (new, _now(), report_id))
    return new


def _insert_evidence(conn, report_id: int, identity: Identity, description: str, category: str) -> None:
    try:
        conn.execute(
            "INSERT INTO report_evidence(report_id,user_id,anon_id,verified,description,category,created_at) "
            "VALUES(?,?,?,?,?,?,?)",
            (report_id, identity.id if identity.verified else None, None if identity.verified else identity.id,
             1 if identity.verified else 0, description, category, _now()))
    except sqlite3.IntegrityError:
        raise CommunityError("already_reported", "You have already reported this link. "
                             "Thank you - additional reports from you will not be counted again.", 409) from None


def validate_report_text(description: object, category: object) -> tuple[str, str]:
    if not isinstance(description, str) or len(description.strip()) < 8:
        raise CommunityError("invalid_description", "Please provide a description of at least 8 characters.")
    if len(description) > 1000:
        raise CommunityError("invalid_description", "Description must be 1,000 characters or fewer.")
    cleaned = "".join(ch for ch in description.strip() if ch == "\n" or ch >= " ")  # drop control chars
    if category not in CATEGORIES:
        raise CommunityError("invalid_category", "Choose a valid threat category.")
    return cleaned, category


def submit_report(conn, settings: Settings, registry: TrustedRegistry, parsed: ParsedURL, description: str,
                  category: str, identity: Identity, heuristic_suspicious: bool) -> dict:
    """Create a report, or add evidence to the existing report for the same normalised URL."""
    if not identity.verified and not settings.allow_anonymous_reports:
        raise CommunityError("verification_required", "Please verify your student email to submit reports.", 401)
    created = False
    with transaction(conn):
        row = conn.execute(
            "INSERT INTO reports(url, description, category, created_at, status, normalized_url, host, "
            "registrable_domain, heuristic_suspicious, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(normalized_url) DO NOTHING RETURNING id",
            (parsed.normalized, description, category, _now(), STATUS_UNVERIFIED, parsed.normalized, parsed.host,
             parsed.parts.registrable or None, 1 if heuristic_suspicious else 0, _now())).fetchone()
        if row is None:
            report_id = conn.execute("SELECT id FROM reports WHERE normalized_url=?", (parsed.normalized,)).fetchone()["id"]
        else:
            report_id, created = row["id"], True
        _insert_evidence(conn, report_id, identity, description, category)
        recompute_status(conn, settings, registry, report_id)
    return {"report": get_report(conn, report_id), "created": created}


def add_evidence(conn, settings: Settings, registry: TrustedRegistry, report_id: int, description: str,
                 category: str, identity: Identity) -> dict:
    if not identity.verified and not settings.allow_anonymous_reports:
        raise CommunityError("verification_required", "Please verify your student email to add evidence.", 401)
    with transaction(conn):
        if not conn.execute("SELECT 1 FROM reports WHERE id=?", (report_id,)).fetchone():
            raise CommunityError("not_found", "Report not found.", 404)
        _insert_evidence(conn, report_id, identity, description, category)
        recompute_status(conn, settings, registry, report_id)
    return {"report": get_report(conn, report_id), "created": False}


def cast_vote(conn, settings: Settings, registry: TrustedRegistry, report_id: int, value: int,
              identity: Identity) -> dict:
    if value not in (-1, 1):
        raise CommunityError("invalid_vote", "Vote must be 1 (helpful) or -1 (not helpful).")
    if not identity.verified and not settings.allow_anonymous_votes:
        raise CommunityError("verification_required", "Please verify your student email to vote.", 401)
    with transaction(conn):
        if not conn.execute("SELECT 1 FROM reports WHERE id=?", (report_id,)).fetchone():
            raise CommunityError("not_found", "Report not found.", 404)
        # PRIMARY KEY(report_id, voter_id) => one vote per voter; re-voting only changes it
        conn.execute(
            "INSERT INTO votes(report_id,voter_id,value,created_at,verified) VALUES(?,?,?,?,?) "
            "ON CONFLICT(report_id,voter_id) DO UPDATE SET value=excluded.value, created_at=excluded.created_at",
            (report_id, identity.vote_key, value, _now(), 1 if identity.verified else 0))
        recompute_status(conn, settings, registry, report_id)
    return {"report": get_report(conn, report_id)}


def lookup(conn, settings: Settings, parsed: ParsedURL) -> dict:
    """What does the community know about this URL and its hostname?"""
    url_report = get_report_by_url(conn, parsed.normalized)
    domain = {"count": 0, "confirmed": 0, "categories": [], "last_reported_at": None}
    if parsed.host not in settings.shared_hosting:  # shared platforms: exact-URL matches only
        row = conn.execute(
            "SELECT COUNT(*) AS n, COALESCE(SUM(CASE WHEN status=? THEN 1 ELSE 0 END),0) AS c, MAX(updated_at) AS last "
            "FROM reports WHERE host=? AND normalized_url<>?", (STATUS_CONFIRMED, parsed.host, parsed.normalized)).fetchone()
        domain.update(count=row["n"], confirmed=row["c"], last_reported_at=row["last"])
        if row["n"]:
            domain["categories"] = [r["category"] for r in conn.execute(
                "SELECT DISTINCT e.category FROM report_evidence e JOIN reports r ON r.id=e.report_id "
                "WHERE r.host=? AND r.normalized_url<>? LIMIT 10", (parsed.host, parsed.normalized))]
    return {
        "has_reports": bool(url_report) or domain["count"] > 0,
        "url_report": url_report,  # None when nobody has reported this exact URL
        "same_host": domain,
        "confirmed": bool(url_report and url_report["confirmed"]),
        "host_confirmed": domain["confirmed"] > 0,
        "note": "Reports from unverified (anonymous) users are lower-confidence signals and never count toward confirmation.",
    }
