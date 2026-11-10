# Campus CyberShield API

All endpoints speak JSON. Fields marked **(new)** were added in this version; every field the original MVP returned
is still present with the same meaning.

## Conventions

**Session and CSRF.** The server sets an HTTP-only session cookie. State-changing endpoints (everything that creates a
report, evidence, vote or verification) require the header `X-CSRF-Token` with the value from `GET /api/session` (or the
`csrf_token` returned by `/api/auth/verify`, which rotates it). `POST /api/analyze` needs no token but still needs
`Content-Type: application/json`.

**Errors** always look like this, with a matching HTTP status:

```json
{"error": "Human-readable message", "code": "machine_code", "request_id": "9f3a..."}
```

| Status | Typical `code` |
|---|---|
| 400 | `invalid_url`, `invalid_description`, `invalid_category`, `invalid_vote`, `invalid_json`, `invalid_email`, `invalid_code`, `email_domain_not_allowed` |
| 401 | `verification_required` (only if anonymous participation is turned off) |
| 403 | `csrf_failed` |
| 404 | `not_found` |
| 409 | `already_reported` |
| 413 | request body larger than `MAX_CONTENT_LENGTH` (default 32 KB) |
| 415 | `unsupported_media_type` |
| 429 | `rate_limited` (see `Retry-After` header), `code_recently_sent` |
| 500 | `internal_error` (no internal detail is ever returned; quote `request_id` to the operator) |
| 502 | `email_rejected` (the mail server refused the message) |
| 503 | `email_delivery_unavailable` (SMTP not configured), `email_delivery_failed` (sign-in, connection or timeout problem), `database_unavailable` (generic; details only in server logs; `Retry-After: 5`) |

Every response carries an `X-Request-ID` header. Rate-limit defaults: scan 30/minute, report 10/hour, vote 60/hour,
code request 5/hour, code verify 20/hour, all `/api/*` 120/minute (per client IP, and additionally per verified user).

---

## `GET /api/health`

`200 {"status": "ok", "service": "Campus CyberShield"}`

## `GET /api/session` (new)

```json
{"csrf_token": "…", "verified": false, "verification_available": true, "email_domains": ["binghamuni.edu.ng"]}
```

`verification_available` is `false` when email delivery is not configured.

## `POST /api/analyze`

Request: `{"url": "https://example.com/path"}` (scheme optional; max 2,048 characters). The URL is analysed, **never
fetched**.

Invalid input returns **400** `{"valid": false, "error": "…", "code": "invalid_url"}`.

Success (200):

| Field | Meaning |
|---|---|
| `valid` | `true` |
| `url` | normalised URL (credentials, fragment and tracking parameters removed) |
| `domain` | hostname; **(new)** `registrable_domain` is the Public-Suffix-aware registrable part, or `null` |
| `verdict` **(new)** | `Confirmed Phishing`, `Malicious`, `High Risk`, `Suspicious`, `Unknown / Unverified`, `No Known Threat Detected` |
| `risk_level` | same text as `verdict` (kept for the original UI) |
| `risk_class` | `critical`, `high`, `medium`, `unknown`, `low` (CSS class; the original had only `low`/`medium`/`high`) |
| `score` | 0-100 risk score (100 for confirmed threats) |
| `confidence` **(new)** | `high`, `medium`, `low` |
| `flags` | list of plain-language explanation strings (original field) |
| `signals` **(new)** | detailed evidence: `[{id, severity, weight, title, explanation, matched?}]`, strongest first. `severity` is `info`, `low`, `medium`, `high` or `critical`. Each explains one finding |
| `recommendation`, `disclaimer` | what to do; honest limits of the assessment |
| `domain_age` **(new)** | `{status, days, created, threshold_days, message, cached}`. `status`: `ok`, `no_date`, `not_found`, `unsupported_tld`, `error`, `disabled`. `message` is `"Registration age unavailable"` whenever the age is unknown |
| `domain_age_days` **(new)** | integer or `null` |
| `external_reputation` **(new)** | `{overall, sources}`. `overall`: `confirmed_malicious`, `flagged`, `no_known_threat`, `unable_to_verify`, `not_configured`. `sources` has `google_safe_browsing` and `virustotal`, each `{status, confirmed, classification?, threats?, detail?, stats?}`. Source `status`: `not_configured`, `clean`, `flagged`, `malicious`, `not_found`, `stale`, `unavailable`, `rate_limited`, `invalid_response`. API keys are never included |
| `community` **(new)** | `{checked, has_reports, confirmed, status, report_id, report_count, verified_reporters, anonymous_reports, recent_reports_7d, last_reported_at, categories:[{name,count}], votes, upvotes, downvotes, same_host_reports, same_host_confirmed, note}` |
| `evidence` **(new)** | the five categories, as `[{category, label, detail}]`: `confirmed_malicious_external` "Confirmed malicious by external intelligence", `flagged_heuristics` "Flagged by heuristics", `community_reported` "Community reported", `no_known_threat` "No known threat found", `unable_to_verify` "Unable to verify" |
| `official_domain` **(new)** | `{matched, name, domain}` or `null` |
| `analysis_version` **(new)** | `2` |

Notes: an unavailable or unconfigured reputation service appears under `unable_to_verify` and is never reported as
clean. A confirmed external or community result overrides a trusted-domain match and any score.

## `GET /api/reports`

`200 {"reports": [Report, …], "total_reports": 12}` (the 30 most recent).

**Report** object:

| Field | Meaning |
|---|---|
| `id`, `url`, `description`, `category`, `created_at`, `status` | original fields. `description`/`category` are those of the first report |
| `upvotes`, `downvotes` | original fields: totals across verified and anonymous voters (unique voters only) |
| `status` | `Community Reported - Unverified`, `Suspicious (Pending Verification)`, `Confirmed Phishing` |
| `confirmed` **(new)** | boolean |
| `confidence` **(new)** | `high` (confirmed), `medium` (≥1 verified reporter), `low` (anonymous only) |
| `report_count` **(new)** | total reports + evidence |
| `verified_reporters`, `anonymous_reports` **(new)** | distinct verified students / anonymous reports |
| `recent_reports_7d`, `last_reported_at` **(new)** | recent activity |
| `categories` **(new)** | `[{name, count}]` |
| `votes` **(new)** | `{verified_helpful, verified_not_helpful, anonymous_helpful, anonymous_not_helpful}` |

## `GET /api/reports/<id>` (new)

`200 {"report": Report + "evidence": [{description, category, created_at, verified}]}`. Reporter identities are never
exposed. `404` if unknown.

## `POST /api/reports`

Headers: `X-CSRF-Token`. Body:

```json
{"url": "https://billnova.online/fg50k", "description": "Got this by SMS (8-1000 chars)", "category": "Fake giveaway"}
```

`category` is one of `Phishing`, `Fake giveaway`, `Impersonation`, `Payment scam`, `Malware`, `Suspicious website`, `Other`.

* New URL: **201** `{"message", "report": Report, "duplicate": false, "evidence_added": true}`.
* URL already reported (after normalisation): **200** with `"duplicate": true`. Your text is added as evidence on the
  existing report.
* Same reporter again for the same URL: **409** `already_reported` (nobody can inflate a report).

The report's status is computed on the server; see the README "Community trust model". Anonymous reports are
accepted (unless `ALLOW_ANONYMOUS_REPORTS=0`) but never count toward confirmation.

## `POST /api/reports/<id>/evidence` (new)

Headers: `X-CSRF-Token`. Body: `{"description": "...", "category": "..."}`. Returns `200` with the updated report, or
`404` / `409` as above.

## `POST /api/reports/<id>/vote`

Headers: `X-CSRF-Token`. Body: `{"value": 1}` (helpful) or `{"value": -1}` (not helpful). One vote per voter per report;
voting again changes the vote. Returns `200 {"report": Report}`; `400` for other values, `404` if unknown.
Verified and anonymous votes are tracked separately in `votes`. Votes never erase a confirmed threat.

---

## Verified student accounts (new)

Available only for addresses in `VERIFIED_EMAIL_DOMAINS` (default `binghamuni.edu.ng` and its subdomains). Requires
configured SMTP (`SMTP_HOST`, `SMTP_FROM_EMAIL`, and normally `SMTP_USERNAME`/`SMTP_PASSWORD`); see the README.

### `POST /api/auth/request-code`

Headers: `X-CSRF-Token`. Body: `{"email": "name@binghamuni.edu.ng"}`. Sends a 6-digit code valid for
`AUTH_CODE_MINUTES` (10). `202 {"message", "expires_minutes"}`. `400 email_domain_not_allowed` for other domains,
`429 code_recently_sent` within 60 seconds of the previous code. **`202` is returned only after the mail server accepted the message.** Otherwise: `503 email_delivery_unavailable` (SMTP not configured), `503 email_delivery_failed`, or `502 email_rejected`; a failed attempt stores no code and starts no cooldown. The code is never included in any response.

### `POST /api/auth/verify`

Headers: `X-CSRF-Token`. Body: `{"email": "...", "code": "123456"}`. After 5 wrong attempts a code is invalidated.
`200 {"verified": true, "csrf_token": "<new token>", "message"}`: the session is replaced and the CSRF token rotated, so
use the returned token from now on. `400 invalid_code` otherwise (the same message for wrong, expired and used codes).

### `POST /api/auth/logout`

Headers: `X-CSRF-Token`. `200 {"verified": false}`. Call `GET /api/session` afterwards for a fresh token.
