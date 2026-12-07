# SAST Scanner — OWASP Top 10 with Semgrep

Drop in a folder, a mix of files, or a .zip archive — it is scanned with
Semgrep's OWASP Top 10 ruleset, and findings are grouped by OWASP category
with remediation guidance.

## Stack

- **Frontend:** Next.js 15 (App Router), Tailwind CSS, Lucide icons
- **Backend:** Python 3.11, FastAPI
- **Engine:** Semgrep CLI (`p/owasp-top-ten`) for source patterns, plus OSV
  for vulnerable dependencies

Application dependencies are pinned exactly (`backend/requirements.txt`,
`frontend/package-lock.json`). The Semgrep rulesets are registry references
resolved at scan time, so pin or vendor the rules separately if you need
byte-identical results across registry updates.

## Run with Docker (recommended)

```bash
docker compose up --build
```

- Frontend: http://localhost:3001
- Backend API: http://localhost:8000/api/scan
- Health check: http://localhost:8000/api/health

Docker publishes the dashboard on **3001** because host port 3000 is often
already in use; `npm run dev` (below) still serves the frontend on 3000. Both
origins are allowed by the backend by default.

The first scan downloads the Semgrep ruleset and takes a minute or two;
subsequent scans are faster (rules are cached in the `semgrep_cache` volume).

## Local development

Backend:

```bash
cd backend
pip install -r requirements.txt -r requirements-dev.txt
uvicorn main:app --reload --port 8000
```

Frontend:

```bash
cd frontend
npm install
npm run dev
```

## Tests

```bash
cd backend
pip install -r requirements-dev.txt   # pulls in requirements.txt too
pytest
```

`backend/tests/` covers the autofix rules, upload validation and the zip-bomb
guards, the history store and baseline diffing, SARIF and patch rendering, the
OWASP classifier, the request guards, the pull-request gate, dependency
scanning, and the fixture round-trip. The fixture tests shell out to the
`semgrep` CLI and skip with an explicit reason when it is not installed;
`requirements.txt` pins it, so a plain install runs everything.

## What you can upload

- A **whole folder** — drag & drop it or use "Browse folder"
- **Any mix of individual files** — drag & drop or "Browse files"
- A **.zip archive** — uploaded as-is

Folders and loose files are zipped in the browser (relative paths preserved)
and sent as a single archive, so the backend always receives a plain `.zip`.
Junk folders (`node_modules`, `.git`, `__pycache__`, `.venv`, `venv`, `.next`,
`dist`, `build`, `.idea`, `.vscode`) are skipped automatically. Limits:
5,000 files and 100 MB per upload (matching the backend).

## API

`POST /api/scan` — multipart form field `file` containing a `.zip`, plus an
optional `ruleset` field (`p/owasp-top-ten`, the default, or
`p/security-audit`; anything else is rejected with 400). Folder/file
selections are zipped client-side first, so the archive contract is unchanged.
Returns enriched JSON:

```json
{
  "scan_id": "...",
  "total_findings": 12,
  "severity_counts": { "Critical": 1, "High": 4, "Medium": 5, "Low": 2 },
  "groups": [
    {
      "category": "A03:2021-Injection",
      "title": "A03: Injection",
      "findings": [
        {
          "rule_id": "python.sqlalchemy.sqli",
          "file": "app/db.py",
          "start_line": 42,
          "code_snippet": "...",
          "severity": "Critical",
          "owasp_category": "A03:2021-Injection",
          "remediation": { "title": "...", "summary": "...", "steps": ["..."],
                            "references": [{ "title": "...", "url": "https://..." }] }
        }
      ]
    }
  ]
}
```

`GET /api/remediation` returns the same OWASP knowledge base as a browsable
catalog: `{ "count": 10, "categories": [{ "category": "...", "title": "...",
"summary": "...", "steps": ["..."], "references": [{ "title", "url" }] }] }`.

## Suggested fixes and `/api/fix`

Findings may carry a `suggested_fix` object with a patched snippet, an
explanation and a confidence level:

```json
{
  "suggested_fix": {
    "patched_code": "query = \"SELECT * FROM users WHERE id = ?\"",
    "explanation": "Replaced string concatenation in the SQL statement ...",
    "confidence": "high"
  }
}
```

- `confidence: "high"` — mechanical, safe transform (SQL parameterization,
  `textContent`, Flask `host`/`debug` flags).
- `confidence: "medium"` — needs a human decision (allow-list placeholders,
  PBKDF2 migration, `shlex.split` semantics).

`POST /api/fix` takes the same multipart `.zip` and optional `ruleset` as
`/api/scan` and streams back `fixed-source.zip` with every applicable suggested fix applied. Original
uploads are never modified; the dashboard only ever edits a downloaded copy.
The archive contains a `_FIX_REPORT.json`:

```json
{
  "applied": [
    { "rule_id": "...", "file": "app.py", "start_line": 42,
      "explanation": "...", "confidence": "high" }
  ],
  "unfixed": [
    { "rule_id": "...", "file": "app.py", "start_line": 7,
      "reason": "No automatic fix available." }
  ],
  "total_findings": 12
}
```

The frontend's "Download fixed code" button posts the scanned archive to this
endpoint, saves the zip, reads the report and shows "Applied X of Y".

## Scan history, baselines, SARIF and patches

Every `/api/scan` is stored in SQLite (`SCAN_DB`, default
`/tmp/scans/history.db`; `/data/history.db` under Docker, backed by the
`scan_history` volume) and compared with the most recent scan of the same
target — the same *set of file paths*, so editing code still compares against
the previous run instead of looking like a brand-new project. Only the newest
200 scans are kept.

- `GET /api/scans?limit=50` — newest first, metadata only (label, ruleset,
  timestamp, severity counts, new/fixed counts).
- `GET /api/scans/<scan_id>` — one stored report, in the `/api/scan` shape.
  The History page links to `/scan/<scan_id>`, which renders this payload.

`POST /api/scan` accepts two more optional form fields:

| Field | Default | Meaning |
| --- | --- | --- |
| `label` | upload filename | Name shown in the history list |
| `format` | `json` | `json` for the dashboard payload, `sarif` for a SARIF 2.1.0 log (`scan-report.sarif`) for GitHub code scanning or any other SARIF consumer |

When a previous scan of the same target exists, the payload gains a `baseline`
and every finding gains `is_new`:

```json
"baseline": {
  "previous_scan_id": "…",
  "previous_created_at": 1731081600.0,
  "counts": { "new": 3, "fixed": 5, "unchanged": 12 },
  "new": [{ "rule_id": "…", "file": "app.py", "start_line": 42,
            "severity": "High" }],
  "fixed": []
}
```

Findings are matched on rule + file + code snippet rather than line number, so
edits elsewhere in a file do not make every finding look new.

`POST /api/fix` accepts `format=patch` to return `sast-fixes.patch`, a unified
diff with `a/` and `b/` prefixes that applies with `git apply` from the root of
the checkout the archive was made from. The applied/unfixed counts come back in
the `X-Fixes-Applied` and `X-Fixes-Unfixed` headers. `format=zip` (the default)
is unchanged and also contains `_FIX_REPORT.json`.

## Auto-fix suggestions (how they work)

The autofix engine (`backend/autofix.py`) is a set of conservative,
rule-aware fixers. Each fixer only fires when the flagged code matches the
exact pattern the rule targets; otherwise the finding falls back to plain
remediation guidance.

| Rule family | Fix |
| --- | --- |
| `tainted-sql-string` | Parameterize the query (`?` placeholder + `execute(query, (var,))`) |
| `subprocess-*` with `shell=True` | `shlex.split(...)` + `shell=False`, adds `import shlex` |
| `insecure-hash-algorithms-md5` / `md5-used-as-password` | Passwords → `hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 600_000)` with `salt = os.urandom(16)`; other digests → SHA-256 |
| Flask `host="0.0.0.0"` / `debug=True` | `host="127.0.0.1"` / `debug=False` |
| XSS `innerHTML` writes | `textContent` (renders attacker input as plain text) |
| Express open redirect | URL parse + `ALLOWED_REDIRECT_HOSTS` allow-list, 400 otherwise |
| SSRF `fetch` with echoed body | Host/protocol allow-list gate + `res.type("text/plain")` |

Notes and limits:

- Suggestions are **review-first**: review the green "Suggested fix" block and
  the downloaded diff before committing anything.
- Allow-lists ship with placeholder hosts (`example.com`, `api.example.com`) —
  replace them with your real domains before merging.
- The PBKDF2 fix generates a random salt per call; you must wire salt storage
  (e.g. `salt.hex() + "$" + digest.hex()`) into your database schema and
  password-verification path.
- `?` placeholders target SQLite/MySQL-style drivers; use `%s` for psycopg.
- Try it on `test-fixtures/vulnerable-sample/` — all 7 findings carry
  suggested fixes. `test-fixtures/fixed-sample/` shows the expected result
  (re-scanning it reports no findings).

## Security notes

- Uploads are streamed to disk in bounded chunks and checked for extension,
  size and ZIP magic bytes while writing; an oversized `Content-Length` is
  rejected before the multipart body is parsed.
- Each scan extracts into a unique `/tmp/scans/scan-<uuid>` directory.
- Only files that produced findings are read into memory for autofix; the
  target fingerprint is built from paths without reading source.
- A `finally` block deletes the entire temp directory on success or failure.
- Backend container runs as a non-root user (`appuser`).

## Access control and load protection

`POST /api/scan` spawns a Semgrep subprocess that can run for ten minutes over
500 MB of extracted source, so the API is guarded. All settings are optional
environment variables; the defaults suit local docker-compose.

| Variable | Default | Meaning |
| --- | --- | --- |
| `SAST_API_KEY` | unset | When set, every `/api/*` request (except `/api/health` and CORS preflight) must send `X-API-Key`. Unset leaves the API open. The dashboard's Settings page can store a key for the current tab. |
| `SAST_CORS_ORIGINS` | localhost/127.0.0.1 on 3000 and 3001, `frontend:3000` | Comma-separated browser origins allowed to call the API. |
| `SAST_TRUST_PROXY_HEADERS` | unset | Set to `1` only when a trusted reverse proxy sets `X-Forwarded-For`; otherwise the header is ignored for rate-limit bucketing. |
| `SAST_RATE_LIMIT` | `30` | Requests per client per window. `0` disables limiting. |
| `SAST_RATE_WINDOW` | `60` | Window length in seconds. |
| `SAST_MAX_CONCURRENT_SCANS` | `2` | Simultaneous scans. Extra requests queue, then get `503`. |
| `SAST_SCAN_QUEUE_TIMEOUT` | `30` | Seconds a request waits for a free scan slot. |

`GET /api/health` is exempt from both auth and rate limiting, and reports the
current admission state so a saturated box is visible:

```json
{ "status": "ok", "scans": { "slots": 2, "active": 1, "waiting": 0 } }
```

Rate limiting is in-process, which is correct for the single-container
deployment this ships as. If you run several replicas, move the limiter to a
shared store.

## Dependency scanning (OWASP A06)

Semgrep pattern-matches source, so it cannot see that a pinned `lodash` version
has five published advisories. Every scan therefore also parses the tree's
lockfiles and queries the [OSV](https://osv.dev) database, filling the A06
category that would otherwise be empty.

Supported lockfiles: `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`,
`poetry.lock`, `Pipfile.lock`, `requirements.txt` (exact `==` pins only),
`go.mod`. Only resolved versions are queried — a range like `fastapi>=0.100` is
not a version, and guessing from it is how dependency scanners earn their
reputation for noise.

Findings land in the A06 group with the same shape as any other finding, so the
dashboard renders them without changes. The payload gains a `dependency_scan`
block:

```json
"dependency_scan": {
  "packages_checked": 128,
  "lockfiles": ["package-lock.json", "requirements.txt"],
  "vulnerable_packages": 1,
  "warning": null
}
```

If OSV is unreachable the scan still succeeds: `warning` explains why and the
Semgrep findings are returned unchanged. A scanner that dies when a third party
is down is worse than one that degrades.

## Failing CI only on new findings

`backend/pr_gate.py` turns a scan payload into an exit code, using the same
baseline the dashboard shows. Pre-existing debt never blocks a pull request.

```bash
python backend/pr_gate.py scan.json --fail-on critical,high \
  --markdown sast-report.md --json sast-gate.json
```

Exit codes: `0` pass, `1` new findings at or above the threshold, `2` the
report could not be read. `--fail-on` takes a comma-separated severity list and
can be ratcheted down as debt is paid off.

`.github/workflows/sast.yml` wires this into a real pull-request check: it
scans the checkout, uploads SARIF to GitHub code scanning, comments the report
on the PR, and fails the job only on new blocking findings. The scan history
database is persisted with `actions/cache`, which is what makes "new"
meaningful — without it every run is a first scan. Pull request runs restore
the base branch's history and never save their own, so a finding introduced by
a PR cannot become its own baseline; main-branch pushes record the baseline.
CI also passes the repository slug as a stable target id, so adding or deleting
a file does not reset the comparison. The first run on a repository always
passes, because it establishes the baseline.

`backend/ci_scan.py` is the CI entry point (pack the checkout, scan it, write
`scan.json` and `scan.sarif`); it is a module rather than an inline script so it
can be tested and debugged like the rest of the code. It scans once and renders
SARIF from the same payload the gate evaluates, rather than running Semgrep a
second time. The deliberately vulnerable samples under `test-fixtures/` are
excluded from this self-scan: they are test data the suite exercises, not the
project's own code, and reporting their planted flaws to code scanning would be
pure noise.
