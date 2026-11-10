"""HTTP routes. Existing endpoints are preserved; new ones are additive.

  GET  /                              page
  POST /api/analyze                   scan a URL
  GET  /api/reports                   recent community reports
  POST /api/reports                   report a URL (adds evidence if already reported)
  POST /api/reports/<id>/vote         vote helpful / not helpful
  GET  /api/health
  -- new --
  GET  /api/reports/<id>              one report with its evidence
  POST /api/reports/<id>/evidence     add evidence to an existing report
  GET  /api/session                   csrf token + verification state
  POST /api/auth/request-code         email a one-time code (campus addresses only)
  POST /api/auth/verify               exchange the code for a verified session
  POST /api/auth/logout
"""
from __future__ import annotations

import secrets

from flask import Blueprint, current_app, g, jsonify, render_template, session

from . import community
from .auth import AuthError
from .community import CommunityError, Identity
from .db import get_conn
from .domains import parse_url
from .security import ApiError, json_body, rate_limited, require_csrf

bp = Blueprint("cybershield", __name__)


def _svc():
    return current_app.extensions["cybershield"]


def current_identity() -> Identity:
    uid = session.get("user_id")
    if uid and _svc().auth.user_exists(get_conn(), uid):
        return Identity("verified", uid)
    if uid:
        session.pop("user_id", None)
    return Identity("anon", session["voter_id"])


@bp.get("/")
def index():
    return render_template("index.html", csrf_token=session["csrf_token"])


@bp.get("/api/health")
def health():
    return jsonify(status="ok", service="Campus CyberShield")


@bp.get("/api/session")
def api_session():
    ident = current_identity()
    svc = _svc()
    return jsonify(csrf_token=session["csrf_token"], verified=ident.verified,
                   verification_available=bool(svc.mailer.available),
                   email_domains=list(svc.settings.verified_email_domains))


@bp.post("/api/analyze")
@rate_limited("scan")
def api_analyze():
    data = json_body()
    body, status = _svc().analyzer.analyze(data.get("url", ""), get_conn())
    resp = jsonify(body)
    resp.status_code = status
    return resp


@bp.get("/api/reports")
def api_reports():
    reports, total = community.list_reports(get_conn(), 30)
    return jsonify(reports=reports, total_reports=total)


@bp.get("/api/reports/<int:report_id>")
def api_report(report_id: int):
    conn = get_conn()
    report = community.get_report(conn, report_id)
    if not report:
        raise ApiError("not_found", "Report not found.", 404)
    report["evidence"] = community.evidence_items(conn, report_id)
    return jsonify(report=report)


@bp.post("/api/reports")
@rate_limited("report")
def api_create_report():
    require_csrf()
    data = json_body()
    parsed, error = parse_url(data.get("url", ""))
    if error:
        raise ApiError("invalid_url", error, 400)
    description, category = community.validate_report_text(data.get("description", ""), data.get("category", ""))
    svc = _svc()
    result = community.submit_report(get_conn(), svc.settings, svc.registry, parsed, description, category,
                                     current_identity(), svc.analyzer.is_suspicious(parsed))
    created = result["created"]
    resp = jsonify(message="Threat report submitted." if created else
                   "This link was already reported. Your report was added as extra evidence.",
                   report=result["report"], duplicate=not created, evidence_added=True)
    resp.status_code = 201 if created else 200
    return resp


@bp.post("/api/reports/<int:report_id>/evidence")
@rate_limited("report")
def api_add_evidence(report_id: int):
    require_csrf()
    data = json_body()
    description, category = community.validate_report_text(data.get("description", ""), data.get("category", ""))
    svc = _svc()
    result = community.add_evidence(get_conn(), svc.settings, svc.registry, report_id, description, category,
                                    current_identity())
    return jsonify(message="Evidence added.", report=result["report"], duplicate=True, evidence_added=True)


@bp.post("/api/reports/<int:report_id>/vote")
@rate_limited("vote")
def api_vote(report_id: int):
    require_csrf()
    data = json_body()
    try:
        value = int(data.get("value"))
    except (TypeError, ValueError):
        value = 0
    svc = _svc()
    result = community.cast_vote(get_conn(), svc.settings, svc.registry, report_id, value, current_identity())
    return jsonify(report=result["report"])


# ------------------------------------------------------------------------ auth

@bp.post("/api/auth/request-code")
@rate_limited("auth_request")
def api_request_code():
    require_csrf()
    data = json_body()
    _svc().auth.request_code(get_conn(), data.get("email"))
    return jsonify(message="If that address can be verified, a 6-digit code is on its way.", expires_minutes=_svc().settings.auth_code_minutes), 202


@bp.post("/api/auth/verify")
@rate_limited("auth_verify")
def api_verify():
    require_csrf()
    data = json_body()
    uid = _svc().auth.verify(get_conn(), data.get("email"), data.get("code"))
    # new session identity + CSRF token on privilege change (prevents session fixation)
    session.clear()
    session["user_id"] = uid
    session["csrf_token"] = secrets.token_urlsafe(32)
    session["voter_id"] = secrets.token_urlsafe(24)
    session.permanent = True
    return jsonify(verified=True, csrf_token=session["csrf_token"], message="Email verified. Your reports and votes now count as verified.")


@bp.post("/api/auth/logout")
def api_logout():
    require_csrf()
    session.clear()
    return jsonify(verified=False, message="Signed out.")
