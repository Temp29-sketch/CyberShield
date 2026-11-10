# Campus CyberShield

URL phishing and scam detection for university students (built for Bingham University, Nigeria). It combines
offline heuristics, trusted-domain / lookalike detection, domain registration age (RDAP), optional external
reputation services, and student-powered community reports.

> **Read "What is and isn't verified" below before deploying.** Some features need credentials or infrastructure,
> and a few things could not be exercised in the environment this was built in.

## Contents

1. [Quick start (development)](#quick-start-development)
   * [Email setup with Gmail](#email-setup-with-gmail-app-password)
   * [Where the database lives](#where-the-database-lives)
2. [How a scan decides](#how-a-scan-decides)
3. [Community trust model](#community-trust-model)
4. [Configuration](#configuration)
5. [Production deployment](#production-deployment)
6. [Database, migrations and PostgreSQL](#database-migrations-and-postgresql)
7. [Moderation](#moderation)
8. [Testing](#testing)
9. [What is and isn't verified](#what-is-and-isnt-verified)
10. [Known limitations](#known-limitations)

API reference: [docs/API.md](docs/API.md).

## Quick start (development)

**macOS / Linux**

```bash
cd campus-cybershield
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env              # then edit .env (see "Email setup with Gmail" below)
python -m cybershield.doctor      # optional: checks the database and email settings, prints no secrets
python app.py                     # http://127.0.0.1:5000
```

**Windows (PowerShell)**

```powershell
cd campus-cybershield
py -m venv .venv ; .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
Copy-Item .env.example .env       # then edit .env
python -m cybershield.doctor
python app.py
```

`app.py` reads `./.env` automatically (variables already set in your real environment win). No API keys are needed to
start. Without keys the scanner uses heuristics, trusted domains, RDAP (if the server can reach the internet) and
community reports; external reputation shows "not configured".

**Student verification emails are only ever sent by real SMTP.** Verification codes are never printed to the terminal
and never returned by the API. If email is not configured, "request a code" answers `503 email_delivery_unavailable`
with a clear message, and the page shows that student verification is unavailable. The app logs a warning at
startup saying exactly which settings are missing.

### Email setup with Gmail (App Password)

Gmail does not accept your normal password over SMTP. You need an **App Password**:

1. Sign in to the Google account that will *send* the mail (a dedicated account such as `cybershield.yourschool@gmail.com`
   is best). Turn on **2-Step Verification** at <https://myaccount.google.com/security>. App Passwords are not offered
   without it, and some Google Workspace or Advanced Protection accounts have them disabled by an administrator.
2. Open <https://myaccount.google.com/apppasswords>, name it `Campus CyberShield`, and click **Create**. Google shows a
   16-character password in four groups, for example `abcd efgh ijkl mnop`. Copy it now; Google will not show it again.
   (Google changes these screens from time to time; if the page differs, search for "Sign in with app passwords".)
3. Put these in `.env`, typing the App Password **without spaces**:

   ```
   SMTP_HOST=smtp.gmail.com
   SMTP_PORT=587
   SMTP_USE_TLS=true
   SMTP_USE_SSL=false
   SMTP_USERNAME=cybershield.yourschool@gmail.com
   SMTP_PASSWORD=abcdefghijklmnop
   SMTP_FROM_EMAIL=cybershield.yourschool@gmail.com
   ```

   `SMTP_FROM_EMAIL` must be the same address as `SMTP_USERNAME` (Gmail rewrites other From addresses).
   Alternative: port 465 with `SMTP_PORT=465`, `SMTP_USE_TLS=false`, `SMTP_USE_SSL=true`. TLS and SSL must never both be
   true; the app refuses to start if they are, and refuses to send a password with both off.
4. Test it **before** relying on it:

   ```bash
   python -m cybershield.doctor --send-test you@binghamuni.edu.ng
   ```

   It prints `ACCEPTED by the mail server` on success, or the reason for failure (the log line names the problem, for
   example "authentication failed (server code 535)", and never contains the password).
5. Start the app and request a code from the page. Check the spam folder the first time: mail from a new Gmail sender to a
   university mailbox is sometimes filtered.

What the app does on failure (it never answers `202` unless the mail server accepted the message):

| Situation | HTTP | `code` |
|---|---|---|
| SMTP not configured / `MAIL_BACKEND=disabled` | 503 | `email_delivery_unavailable` |
| Wrong App Password, timeout, cannot connect, TLS problem | 503 | `email_delivery_failed` |
| Mail server rejected the recipient/sender/message | 502 | `email_rejected` |

A failed attempt stores no code and starts no cooldown, so the student can simply try again. Gmail limits how much a
single account may send per day (roughly 500 messages for a personal account); for a large campus use a transactional
email provider with the same `SMTP_*` settings.

### Where the database lives

Exactly one absolute path is computed at startup and used by the startup check, the migrations and every request:

* `DATABASE_PATH` unset: `<project>/data/cybershield.db`. If an older `<project>/cybershield.db` already exists it keeps
  being used, so existing data is never silently abandoned.
* `DATABASE_PATH` absolute: used as given (`~` is expanded). Recommended in production.
* `DATABASE_PATH` relative (for example `./data/cybershield.db`): relative to the **project folder**, never to the
  directory you launched from. If a database from the old launch-directory-relative behaviour exists and the
  project-relative file does not, that existing file is used.

The folder is created automatically. At startup the app verifies the folder is writable and performs a real write
transaction, and stops with a plain explanation if it cannot. The startup log prints `Database file: <path>`, and
`python -m cybershield.doctor` shows the path, whether it is writable, and the number of reports/votes/students in it.
Request connections never create a database: if the file disappears while the app is running, requests fail with
`503 database_unavailable` (details in the server log only) instead of silently starting an empty database.

**What was wrong before:** a relative `DATABASE_PATH` (the old `.env.example` suggested `./cybershield.db`) was kept as a
relative string and resolved against whatever the working directory was at each connection, while the folder was only
created once at startup. If the working directory differed between startup and a later request, SQLite raised
`unable to open database file` (reproduced here before the fix, with the same traceback you saw). Another common cause is
a database or its `-wal`/`-shm` files owned by a different user (for example after running once with `sudo`); the startup
check now reports that case explicitly.

Your original routes (`/`, `/api/analyze`, `/api/reports`, `/api/reports/<id>/vote`, `/api/health`) still work with
the same fields; new fields were added alongside. The existing database is upgraded in place on first start
(a backup copy is written first).

## How a scan decides

`POST /api/analyze` never fetches the submitted URL. It gathers evidence, scores it, and applies a verdict.

| Evidence | Source | Notes |
|---|---|---|
| URL structure & wording | `heuristics.py` | raw/obfuscated IPs, `user@host` tricks, shorteners, punycode and mixed scripts, deep subdomains, risky TLDs, odd encoding, no HTTPS (minor), high-risk and suspicious terms (matched in domain, path and query), keyword *combinations* |
| Lookalikes | `impersonation.py` | compares the **registrable domain** (Public-Suffix aware) to the trusted registry: typos (length-guarded edit distance), homoglyphs, `brand-login.com`, brand as subdomain, official domain embedded in another domain, same name with a different suffix |
| Domain age | `rdap.py` | RDAP via the IANA bootstrap; cached (success and failure); stronger penalty if the site claims to be an institution/grant |
| External reputation | `intel.py` | Google Safe Browsing, VirusTotal (both optional) |
| Community | `community.py` | exact-URL and same-hostname reports, with verified vs unverified counts |

Verdicts (`verdict`, also copied to the legacy `risk_level`):

* **Confirmed Phishing** / **Malicious**: confirmed by external intelligence, or (phishing) confirmed by verified
  student reports. Overrides everything, including a trusted-domain match and any number of "not helpful" votes.
* **High Risk** (score ≥ 40) and **Suspicious** (score ≥ 20).
* **No Known Threat Detected**: only with positive evidence: an official-registry domain, or a clean external
  result on a domain older than `DOMAIN_AGE_DAYS`.
* **Unknown / Unverified**: everything else. The scanner never says "Safe" just because no rule matched, and an
  unavailable service is never treated as a clean result.

Scores come from `scoring.py` using the weights in `config.py` (all overridable, see below). Signals in the same
group (for example three impersonation signals) are combined with diminishing returns so correlated evidence is
not double-counted. A single common word such as `login` adds almost nothing; it takes several independent signals,
or one very specific scam phrase (like `fg50k`) plus supporting structure, to reach High Risk.

### Adding trusted domains

Edit `cybershield/data/trusted_domains.json`, or set `TRUSTED_DOMAINS_EXTRA=unilag.edu.ng,other.gov.ng` for a quick
add. Entries use the registrable domain; subdomains are trusted automatically. If a real, unrelated domain looks like
an official one (for example `binghamton.edu`) and ever gets flagged, add it to `IMPERSONATION_ALLOWLIST`.

### Tuning weights and keywords

Point `SCORING_CONFIG_FILE` at a JSON file. Anything you omit keeps its default:

```json
{
  "weights": {"shortener": 15, "domain_age_strong": 35},
  "high_risk_terms": {"nitro-drop": 28, "fg50k": [28, true]},
  "suspicious_tlds": ["xyz", "top"],
  "suspicious_min": 20, "high_risk_min": 40
}
```

`high_risk_terms` values are a weight, or `[weight, claims_official_programme]`.

## Community trust model

Reports and votes come from two kinds of identity:

* **Verified student**: proved control of a campus mailbox (`VERIFIED_EMAIL_DOMAINS`) with a 6-digit emailed code.
  Their identity is a keyed hash of the canonical address, so clearing cookies cannot create a second identity.
* **Anonymous**: just a session cookie, trivially resettable. Stored and displayed, but a **lower-confidence signal
  that never counts toward confirmation**.

Status progression (all thresholds configurable):

| Status | When |
|---|---|
| Community Reported - Unverified | first report with no suspicious indicators |
| Suspicious (Pending Verification) | the heuristics flagged the URL, **or** `PENDING_MIN_VERIFIED_REPORTS` (1) verified report |
| Confirmed Phishing | `CONFIRM_MIN_VERIFIED_REPORTERS` (3) distinct verified students, unless verified "not helpful" votes outnumber verified supporters (reporters + helpful votes) |

Confirmation is sticky: votes can never automatically erase it. URLs on an official domain are never confirmed
automatically by the crowd (an anti-defamation safeguard). Reports are de-duplicated by normalised URL (case, default
ports, fragments, tracking parameters and trailing slashes are ignored); a new report for a known URL becomes
evidence on the existing report, and one person can only contribute once per URL.

## Configuration

Every setting is an environment variable; see `.env.example` for the full annotated list. `app.py` reads `./.env` if
it exists (real environment variables always win; useful locally). In production prefer your process manager
(systemd `EnvironmentFile`, `docker --env-file`) and keep comments on their own lines, never after a value.

`APP_ENV=production` refuses to start unless: `SECRET_KEY` is 32+ characters, `COOKIE_SECURE` is on, debug is off,
and the database folder is writable. `MAIL_BACKEND=console` no longer exists and is rejected. Misconfiguration fails at startup with a clear message.

Key RDAP settings: `ENABLE_RDAP=1`, `DOMAIN_AGE_DAYS=30` (set 7 or 14 to be stricter), `RDAP_TIMEOUT=5`.
Under 7 days is a strong warning, under `DOMAIN_AGE_DAYS` an additional one. Older is never automatically safe.

## Production deployment

Requirements: Python 3.10+, a reverse proxy with HTTPS, and (for more than one worker) Redis.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

export APP_ENV=production
export SECRET_KEY="$(python -c 'import secrets;print(secrets.token_hex(32))')"   # store it; do not regenerate
export DATABASE_PATH=/var/lib/cybershield/cybershield.db
export TRUSTED_PROXY_COUNT=1            # one reverse proxy in front
export REDIS_URL=redis://localhost:6379/0
export SMTP_HOST=smtp.gmail.com SMTP_PORT=587 SMTP_USE_TLS=true SMTP_USE_SSL=false
export SMTP_USERNAME=... SMTP_PASSWORD=... SMTP_FROM_EMAIL=...   # see "Email setup with Gmail"
# optional: GOOGLE_SAFE_BROWSING_API_KEY, VIRUSTOTAL_API_KEY

gunicorn -w 4 --threads 4 -b 127.0.0.1:8000 "app:app"
```

Importing `app` builds the application and applies pending migrations; several workers starting together are safe.

nginx in front (TLS via certbot or your platform):

```nginx
location / {
    proxy_pass http://127.0.0.1:8000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

Checklist:

* Serve **only** over HTTPS (cookies are `Secure` + `__Host-` prefixed in production, HSTS is sent).
* Set `TRUSTED_PROXY_COUNT` to the true number of proxies. Too high lets clients spoof their IP and evade rate limits;
  `0` makes everyone behind the proxy share one IP.
* Use Redis whenever you run more than one worker. Without `REDIS_URL` limits are per process (the app logs a warning).
* Keep `SECRET_KEY` (and `IDENTITY_PEPPER` if set) stable. Rotating them logs everyone out, and rotating the pepper
  changes every student's identity.
* Back up the SQLite file (`sqlite3 cybershield.db ".backup backup.db"`). The app also copies it before each upgrade.
* Outbound access needed: `data.iana.org` and registry RDAP servers (RDAP), `safebrowsing.googleapis.com`,
  `www.virustotal.com`, your SMTP host. Block everything else if you can.
* In production, logs do not contain URLs, API keys or email addresses; they carry request ids that match the
  `request_id` returned with any error response. (Verification codes are never logged or printed anywhere.)

### Privacy of external lookups

With a Google Safe Browsing key, scanned URLs are sent to Google (Lookup API). With a VirusTotal key, the URL is sent
to VirusTotal as a **report lookup** only; the app never submits URLs for public scanning. Credentials and fragments are
removed first, and private/IP-literal targets are never sent. Tell students that scanned links may be checked by
these services, and check each provider's terms for your usage (Google's Lookup API is intended for non-commercial use).

## Database, migrations and PostgreSQL

Migrations are versioned (`schema_migrations` table) and run automatically at startup, each inside a transaction:

* **v1 baseline**: the original MVP schema. A database created by the old `app.py` is recognised and stamped, untouched.
* **v2 community**: adds normalised URLs, a unique index, an evidence table, verified users, one-time codes, the RDAP
  cache and indexes. Existing reports and votes are preserved. Reports that are the same URL after normalisation are
  **merged**: the older report is kept and the duplicates' descriptions become evidence on it; votes move across
  (one vote per voter). Legacy votes and reports are marked as anonymous, so they cannot count toward confirmation.
  Old status `Community reported` becomes `Community Reported - Unverified` (or `Suspicious (Pending Verification)`
  if the heuristics flag the URL). Nothing is auto-confirmed by the migration.

A failed migration rolls back completely. Before upgrading a non-empty database a copy is written next to it as
`<db>.bak-<timestamp>` (disable with `MIGRATION_BACKUP=0`).

**PostgreSQL is prepared for, not implemented.** All SQL is parameterised and uses portable constructs
(`ON CONFLICT`, `RETURNING`, partial indexes, ISO timestamps) and all database access goes through `cybershield/db.py`,
but there is no PostgreSQL adapter, and `DATABASE_URL` values other than `sqlite:///...` are rejected at startup rather
than silently ignored. SQLite in WAL mode is appropriate for a campus-scale deployment on one host.

## Moderation

There is no moderation UI. Operators can use SQL (stop the app or rely on SQLite locking):

```sql
-- remove a wrongly confirmed report entirely (its evidence and votes cascade)
DELETE FROM reports WHERE id = 42;
-- or just change its status (note: it is re-evaluated on the next evidence or vote, and re-confirms
-- if it still has enough verified reporters, so deleting is the reliable fix)
UPDATE reports SET status = 'Suspicious (Pending Verification)', confirmed_at = NULL WHERE id = 42;
```

Because identity is "one campus mailbox", a person with several mailboxes counts as several students. Keep
`CONFIRM_MIN_VERIFIED_REPORTERS` at 3 or higher and review confirmed reports.

## Testing

```bash
pip install -r requirements-dev.txt
python -m pytest            # uses pytest.ini
# or, with no extra packages:
python -m unittest discover -s tests -t .
```

The two file-permission tests are skipped when the suite runs as root (root ignores permission bits); run them as a
normal user.

All tests mock external services: no real network calls are made. Coverage includes legitimate Bingham/JAMB URLs,
lookalikes, IP and nested-subdomain URLs, keyword and fake-grant URLs, new domains, RDAP / Google / VirusTotal
failures, community reports and three-student confirmation, repeated voting, invalid and oversized requests, CSRF,
rate limits (memory and a Redis stand-in), SSRF guards, and migration of a legacy database, plus false-positive checks.

## What is and isn't verified

Run during development of this version: **264 automated tests** (262 ran as root, plus the 2 permission tests run separately as an unprivileged user; all pass) (via `unittest`), every module compiles,
a legacy-schema database was upgraded in a test and its reports/votes checked, and the live server was exercised over
HTTP with curl (page headers, scan, CSRF rejection, report + duplicate, oversize rejection).

| Feature | Status |
|---|---|
| Heuristics, lookalike detection, scoring, verdicts | Fully implemented and tested; no credentials or services needed |
| Community reports, dedupe, voting, thresholds, lookup | Fully implemented and tested |
| Database migration, backup, rollback | Fully implemented and tested |
| CSRF, request limits, security headers, nonce CSP, error hygiene, log redaction | Fully implemented and tested |
| Rate limiting (in-process) | Fully implemented and tested |
| Verified student accounts (email codes) | Real SMTP delivery (STARTTLS 587 / SSL 465) implemented. Tested with fake SMTP objects **and** with real `smtplib` over a localhost socket against an in-process SMTP server (acceptance, rejected recipient, refused connection, silent server/timeout), plus one end-to-end run of the real server process. **Not tested against Gmail itself** (no internet here): your App Password setup is verified only by `python -m cybershield.doctor --send-test`. Without SMTP, verification is unavailable and all reports stay low-confidence |
| RDAP domain age | Implemented and tested against fake transports. **Needs outbound internet.** Never run against the live IANA/RDAP servers here; registry behaviour (especially coverage of `.ng`) is unverified: unsupported TLDs degrade to "Registration age unavailable" |
| Google Safe Browsing | Implemented and tested against fake transports. **Needs `GOOGLE_SAFE_BROWSING_API_KEY`.** Never run against the real API |
| VirusTotal | Implemented and tested against fake transports. **Needs `VIRUSTOTAL_API_KEY`.** Never run against the real API; free-tier limits are respected by a local guard |
| Redis rate limiting | Implemented, tested only against an in-memory stand-in. **Needs a Redis server** (and the `redis` package) |
| Public-Suffix parsing via `tldextract` | The integration is a few lines and was tested with a stand-in; `tldextract` itself could not be installed offline. Without it a smaller built-in suffix table is used (**not** a full PSL). Install the pinned requirements |
| `pytest` | `pytest.ini` is provided, but pytest could not be installed in the build environment; tests are plain `unittest` cases and were run with `python -m unittest`. They are pytest-compatible but pytest itself was not run |
| Front end | Server-rendered and JavaScript syntax-checked; **not exercised in a real browser** |
| `gunicorn`, nginx, HTTPS | Documented, not run here |
| PostgreSQL | Not implemented (architecture only) |
| Moderation UI / admin accounts | Not implemented |

## Known limitations

* Heuristics are rules, not machine learning. Determined attackers can evade them; a brand-new phishing site on a
  clean domain looks "Unknown / Unverified" until reputation services or students catch up.
* "Verified student" means *controls a campus mailbox*, not *is a unique real student* (aliases, shared mailboxes).
* `+tag` aliases are collapsed, but other alias schemes are not detectable.
* RDAP registries differ in coverage and rate limits; failures are cached briefly rather than retried constantly.
* External-result and VirusTotal quota caches are per process.
* Rate limits are fixed-window counters (a client can briefly get up to twice the limit across a window boundary).
* `netsafe.py` validates the destination before connecting, but the HTTP library resolves DNS again afterwards, so a
  hostile DNS server could in theory rebind in between. That cannot be exploited here because no hostname in outbound
  requests is attacker-controlled (fixed API hosts, and RDAP servers from the IANA bootstrap). If you ever add fetching
  of user-submitted URLs, connect to the validated IP directly instead.

## Layout

```
app.py                      entry point (python app.py / gunicorn app:app)
cybershield/
  config.py                 settings, weights, keyword lists, thresholds
  domains.py                URL normalisation, PSL host splitting, trusted registry
  heuristics.py             URL heuristics and keyword combinations
  impersonation.py          lookalike / brand detection
  scoring.py                grouped scoring and verdict rules
  rdap.py  intel.py         domain age, Google Safe Browsing, VirusTotal
  netsafe.py                SSRF-safe outbound HTTP
  community.py              reports, evidence, votes, status progression
  auth.py                   verified students (email codes), mailers
  security.py               CSRF, rate limits, headers, errors, log redaction
  db.py  migrations.py      data access and versioned migrations
  analyzer.py  routes.py    scan orchestration and HTTP routes
templates/index.html        UI (your design, extended)
static/                     favicon files
tests/                      automated tests
```

The trusted-domain registry is `cybershield/data/trusted_domains.json`.
