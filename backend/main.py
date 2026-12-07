"""
FastAPI backend for the SAST application.

Accepts a .zip source-code upload, extracts it into a unique temporary
directory, runs `semgrep scan --config p/owasp-top-ten --json`, enriches the
findings with custom OWASP remediation notes plus rule-aware auto-fix
suggestions, merges overlapping findings that point at the same code
location, and returns the result. `POST /api/fix` re-scans the same kind of
upload and streams back a `fixed-source.zip` with the applicable suggested
fixes applied. The temporary directory is destroyed in a `finally` block on
every code path.
"""

import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
import zipfile
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

import store
import sca
from autofix import apply_edits, compute_suggested_fix
from guards import client_id, rate_limiter, require_api_key, scan_gate
from remediation import REMEDIATION_NOTES, get_remediation
from reports import to_sarif, to_unified_diff

app = FastAPI(title="SAST Scanner API", version="1.0.0")

# The Next.js frontend runs in its own container. Docker publishes the
# dashboard on 3001 (3000 is often taken by another local project), while
# `npm run dev` uses 3000, so both are defaults. Deployments with a different
# origin can override the list with a comma-separated SAST_CORS_ORIGINS.
DEFAULT_CORS_ORIGINS = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:3001",
    "http://127.0.0.1:3001",
    "http://frontend:3000",
]
CORS_ORIGINS = [
    origin.strip()
    for origin in os.environ.get("SAST_CORS_ORIGINS", "").split(",")
    if origin.strip()
] or DEFAULT_CORS_ORIGINS


@app.middleware("http")
async def guard_requests(request, call_next):
    """Apply API-key auth and per-client rate limiting to every /api route.

    Health checks are exempt so a container orchestrator's probe is never
    rate limited or locked out by a missing key. CORS preflight requests are
    exempt too: they carry no API key by design, and the CORS middleware must
    be allowed to answer them.

    The guards raise ``HTTPException``; it is converted to a response here
    because an exception raised in middleware sits outside FastAPI's exception
    handlers and would otherwise surface as a 500.
    """
    path = request.url.path
    guarded = path.startswith("/api") and path != "/api/health"
    if guarded and request.method != "OPTIONS":
        # Reject an oversized upload from its Content-Length header, before
        # Starlette has parsed (and spooled) the whole multipart body.
        if path in ("/api/scan", "/api/fix") and request.method == "POST":
            length = request.headers.get("content-length", "")
            if length.isdigit() and int(length) > MAX_UPLOAD_BYTES + 1024 * 1024:
                return JSONResponse(
                    status_code=413,
                    content={"detail": "Upload exceeds the 100 MB limit."},
                )
        try:
            # Rate-limit first so a client cannot brute-force the API key for
            # free; a failed key attempt still consumes a slot.
            rate_limiter.check(client_id(request))
            require_api_key(request)
        except HTTPException as exc:
            return JSONResponse(
                status_code=exc.status_code,
                content={"detail": exc.detail},
                headers=exc.headers,
            )
    return await call_next(request)


# Added after the guard so CORS is the outermost middleware: its headers must
# also be present on the guard's 401/429 responses, or the browser reports a
# CORS failure instead of the real error.
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_methods=["*"],
    allow_headers=["*"],
    # Fix and patch responses report counts in headers; a cross-origin browser
    # can only read headers that are explicitly exposed.
    expose_headers=["X-Fixes-Applied", "X-Fixes-Unfixed", "Content-Disposition"],
)

SCAN_DIR = Path(os.environ.get("SCAN_DIR", "/tmp/scans"))
MAX_UPLOAD_BYTES = 100 * 1024 * 1024  # 100 MB, compressed
MAX_UNCOMPRESSED_BYTES = 500 * 1024 * 1024  # 500 MB once extracted
# Keep in sync with MAX_FILES in frontend/lib/collectFiles.ts.
MAX_ARCHIVE_FILES = 5_000
# Reject entries that inflate more than 200x (zip-bomb guard).
MAX_COMPRESSION_RATIO = 200
# Files larger than this are skipped when collecting source for autofix; the
# same ceiling is used for the target fingerprint so existing history chains
# keep matching.
MAX_FIX_FILE_BYTES = 1_000_000
ALLOWED_EXTENSIONS = {".zip"}
ALLOWED_SCAN_FORMATS = {"json", "sarif"}
ALLOWED_FIX_FORMATS = {"zip", "patch"}

# Report file written into the fixed archive. It is our own output, not the
# user's source, so it must never be scanned, counted in the target
# fingerprint, or re-shipped inside the next fixed archive -- otherwise
# "verify fixed code" re-uploads it and the target looks like a new project.
FIX_REPORT_NAME = "_FIX_REPORT.json"

# Semgrep configs a client may ask for. Must stay in sync with
# frontend/lib/api.ts — never pass an arbitrary string to `--config`.
ALLOWED_RULESETS = {
    "p/owasp-top-ten": "OWASP Top 10",
    "p/security-audit": "Semgrep security-audit",
}
DEFAULT_RULESET = "p/owasp-top-ten"

# Semgrep severity -> dashboard severity bucket.
SEVERITY_MAP = {
    "ERROR": "Critical",
    "WARNING": "High",
    "INFO": "Medium",
}

# Tokens that appear in Semgrep rule-id namespaces and carry no category
# signal. Nearly every rule id contains `.security.` and many contain
# `.audit.`, so matching those as keywords made almost every finding look
# like A09 (log|monitor|audit) or A03 before its real category was reached.
# Deliberately excludes any token a category pattern below relies on.
NAMESPACE_NOISE = frozenset({
    "python", "javascript", "typescript", "java", "golang", "ruby", "php",
    "csharp", "rust", "kotlin", "scala", "swift", "dockerfile", "terraform",
    "generic", "regex", "lang", "security", "audit", "rules", "rule", "oss",
    "community", "p", "sast", "semgrep", "detected", "detect", "avoid", "use",
    "using", "insecure", "unsafe", "dangerous", "bad", "direct", "raw",
    "missing", "improper", "insufficient", "check", "scan", "finding", "test",
    "express", "flask", "django", "sqlalchemy", "node", "jquery", "react",
    "angular", "spring", "rails", "laravel", "fastapi", "nextjs", "enabled",
    "algorithm", "param", "run", "app", "true", "false", "utils", "util",
})

# (category, token sequences). A sequence matches when its tokens appear
# contiguously in the tokenised rule id. Order matters: the specific,
# unambiguous families come first so a broad pattern like A03 cannot claim
# them. A03 is last because "sql"/"script"/"template" appear in the ids of
# rules that belong to other categories.
CATEGORY_RULES: list[tuple[str, tuple[tuple[str, ...], ...]]] = [
    ("A08:2021-Software and Data Integrity Failures", (
        ("pickle",), ("deserial",), ("deserialization",), ("yaml", "load"),
        ("integrity",), ("unsigned",), ("marshal",),
    )),
    ("A10:2021-Server-Side Request Forgery (SSRF)", (
        ("ssrf",), ("url", "fetch"), ("urllib",), ("request", "forgery"),
    )),
    ("A01:2021-Broken Access Control", (
        ("access", "control"), ("idor",), ("authorization",),
        ("authorisation",), ("permission",), ("path", "traversal"),
        ("open", "redirect"), ("redirect",), ("privilege",), ("csrf",),
        ("traversal",),
    )),
    ("A06:2021-Vulnerable and Outdated Components", (
        ("outdated",), ("cve",), ("dependency",), ("dependencies",),
        ("lockfile",), ("unpinned",),
    )),
    ("A02:2021-Cryptographic Failures", (
        ("crypto",), ("cryptographic",), ("hash",), ("md5",), ("sha1",),
        ("password",), ("secret",), ("tls",), ("ssl",), ("cipher",),
        ("encrypt",), ("encryption",), ("random",), ("entropy",), ("key",),
        ("transport",), ("hardcode",), ("hardcoded",),
    )),
    ("A07:2021-Identification and Authentication Failures", (
        ("auth",), ("authentication",), ("session",), ("jwt",), ("token",),
        ("login",), ("cookie",), ("credential",), ("mfa",), ("otp",),
    )),
    ("A04:2021-Insecure Design", (
        ("design",), ("race",), ("rate", "limit"), ("throttl",),
    )),
    ("A09:2021-Security Logging and Monitoring Failures", (
        ("logging",), ("log",), ("monitor",),
    )),
    ("A05:2021-Security Misconfiguration", (
        ("config",), ("configuration",), ("debug",), ("cors",), ("header",),
        ("misconfig",), ("exposure",), ("permissive",), ("host",),
    )),
    ("A03:2021-Injection", (
        ("inject",), ("injection",), ("sql",), ("sqli",), ("xss",),
        ("script",), ("eval",), ("command",), ("format", "string"),
        ("template",), ("shell",), ("ldap",), ("xpath",), ("nosql",),
        ("mark", "safe"), ("response", "write"), ("system",), ("exec",),
        ("popen",), ("spawn",), ("code", "execution"),
    )),
]

_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")


def _tokens(text: str) -> list[str]:
    """Lowercase alphanumeric tokens, e.g. 'avoid-yaml-load' -> [yaml, load]."""
    return [t for t in _TOKEN_SPLIT.split(text.lower()) if t]


def _rule_tokens(rule_id: str) -> list[str]:
    """Rule-id tokens with the namespace noise removed."""
    return [t for t in _tokens(rule_id) if t not in NAMESPACE_NOISE]


def _matches(tokens: list[str], sequences: tuple[tuple[str, ...], ...]) -> bool:
    """True when any token sequence appears contiguously in `tokens`."""
    for seq in sequences:
        width = len(seq)
        for i in range(len(tokens) - width + 1):
            if tuple(tokens[i : i + width]) == seq:
                return True
    return False


def classify_owasp(rule_id: str, message: str) -> str:
    """Map a Semgrep finding to an OWASP Top 10 category.

    Matches the rule id's meaningful tokens first, then falls back to the
    message. Token matching (rather than a substring haystack) is what keeps
    the ``.security.`` / ``.audit.`` namespace segments in every rule id from
    deciding the category.
    """
    for tokens in (_rule_tokens(rule_id), _tokens(message)):
        if not tokens:
            continue
        for category, sequences in CATEGORY_RULES:
            if _matches(tokens, sequences):
                return category
    return "A05:2021-Security Misconfiguration"


def save_upload(upload: UploadFile, dest: Path) -> None:
    """Stream an upload to ``dest`` with a hard size and magic-byte check.

    Reading the whole file into memory first meant a huge (or slow) upload was
    accepted by Starlette before the 100 MB limit could reject it. This copies
    from the already-spooled temp file in bounded chunks, so memory use stays
    flat and the limit is enforced while writing.
    """
    filename = upload.filename or ""
    if not filename or Path(filename).suffix.lower() not in ALLOWED_EXTENSIONS:
        raise HTTPException(status_code=400, detail="Only .zip uploads are accepted.")

    total = 0
    try:
        with dest.open("wb") as out:
            while True:
                chunk = upload.file.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail="Upload exceeds the 100 MB limit.",
                    )
                out.write(chunk)
    except Exception:
        dest.unlink(missing_ok=True)
        raise

    if total == 0:
        dest.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    with dest.open("rb") as check:
        valid_magic = check.read(4) == b"PK\x03\x04"
    if not valid_magic:
        dest.unlink(missing_ok=True)
        raise HTTPException(
            status_code=400, detail="File is not a valid zip archive."
        )


def normalize_rel_path(path: str) -> str:
    """Normalize a Semgrep-reported path to one inside the extracted tree.

    Strips the absolute container prefix up to ``/source/`` and a leading
    ``./``. Only the ``./`` *sequence* is removed: ``lstrip("./")`` would also
    eat the leading dot of ``.env`` or ``.github/workflows/ci.yml``.
    """
    normalized = path.replace("\\", "/")
    marker = "/source/"
    if marker in normalized:
        normalized = normalized.split(marker, 1)[1]
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized.lstrip("/")


def extract_zip(zip_path: Path, extract_dir: Path) -> None:
    """Extract ``zip_path`` after rejecting bombs and unsafe member paths.

    ``zipfile`` already sanitizes absolute paths and ``..`` components, but it
    does not bound decompressed size, so a small upload can expand to many
    gigabytes. Every member is checked before a single byte is written.
    """
    try:
        with zipfile.ZipFile(zip_path) as archive:
            members = archive.infolist()
            if len(members) > MAX_ARCHIVE_FILES:
                raise HTTPException(
                    status_code=413,
                    detail=f"Archive contains more than {MAX_ARCHIVE_FILES:,} entries.",
                )
            total = sum(member.file_size for member in members)
            if total > MAX_UNCOMPRESSED_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail="Archive expands beyond the 500 MB extraction limit.",
                )
            root = extract_dir.resolve()
            for member in members:
                if (
                    member.file_size > 1024 * 1024
                    and member.compress_size
                    and member.file_size / member.compress_size > MAX_COMPRESSION_RATIO
                ):
                    raise HTTPException(
                        status_code=413,
                        detail="Archive entry has an implausible compression ratio.",
                    )
                target = (extract_dir / member.filename).resolve()
                if not target.is_relative_to(root):
                    raise HTTPException(
                        status_code=400,
                        detail="Archive contains an unsafe path.",
                    )
            archive.extractall(extract_dir)
    except zipfile.BadZipFile as exc:
        raise HTTPException(status_code=400, detail="Corrupt zip archive.") from exc


def validate_ruleset(ruleset: str) -> str:
    """Allow only known Semgrep configs; anything else is a client bug."""
    if ruleset not in ALLOWED_RULESETS:
        allowed = ", ".join(sorted(ALLOWED_RULESETS))
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported ruleset. Choose one of: {allowed}.",
        )
    return ruleset


def validate_format(value: str, allowed: set[str], default: str) -> str:
    """Allow only known response formats; anything else is a client bug."""
    fmt = (value or default).strip().lower()
    if fmt not in allowed:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported format. Choose one of: {', '.join(sorted(allowed))}.",
        )
    return fmt


def run_semgrep(source_dir: Path, ruleset: str = DEFAULT_RULESET) -> dict:
    """Run Semgrep against the extracted source and return parsed JSON results.

    The command runs from ``source_dir`` and targets ``.``, so Semgrep never
    sees the upload archive or its own output file, and reported paths are
    relative to the extracted tree.
    """
    results_path = source_dir.parent / "results.json"
    command = [
        "semgrep", "scan",
        "--config", ruleset,
        "--json",
        "--output", str(results_path),
        ".",
    ]
    try:
        process = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=600,
            cwd=str(source_dir),
            env={**os.environ, "SEMGREP_SEND_METRICS": "off"},
        )
    except subprocess.TimeoutExpired as exc:
        raise HTTPException(status_code=504, detail="Semgrep scan timed out.") from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=500, detail="Semgrep binary not found in container.") from exc

    if not results_path.exists():
        raise HTTPException(
            status_code=500,
            detail=f"Semgrep produced no results. stderr: {process.stderr[-500:]}",
        )
    try:
        return json.loads(results_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=500, detail="Could not parse Semgrep output.") from exc


def enrich(raw: dict, file_lines: dict[str, list[str]] | None = None) -> dict:
    """Turn raw Semgrep JSON into the enriched, grouped dashboard payload.

    `file_lines` maps relative paths (posix-style, as Semgrep reports them)
    to the file's source lines. When provided, every finding gains a nullable
    `suggested_fix` with a rule-aware code repair from the autofix engine.
    """
    severity_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

    findings: list[dict] = []
    for result in raw.get("results", []):
        rule_id = result.get("check_id", "unknown-rule")
        message = result.get("extra", {}).get("message", "")
        severity_raw = result.get("extra", {}).get("severity", "INFO")
        severity = SEVERITY_MAP.get(severity_raw.upper(), "Low")
        category = classify_owasp(rule_id, message)
        remediation = get_remediation(category)

        lines = result.get("start", {}).get("line", 0), result.get("end", {}).get("line", 0)

        # Semgrep may report absolute container paths (…/scan-<uuid>/source/
        # app.py); normalize to the path inside the extracted tree so the
        # dashboard shows clean names and autofix can find the file.
        raw_path = result.get("path", "")
        path = normalize_rel_path(raw_path)

        suggested_fix = None
        fix_lines = (file_lines or {}).get(path)
        if fix_lines is None and file_lines:
            # Suffix fallback for unexpected path shapes.
            norm = raw_path.replace("\\", "/")
            for key, candidate in file_lines.items():
                if norm.endswith(key):
                    fix_lines = candidate
                    break
        if fix_lines:
            fix = compute_suggested_fix(rule_id, message, lines[0], lines[1], fix_lines)
            if fix:
                suggested_fix = {
                    "patched_code": fix.patched_code,
                    "explanation": fix.explanation,
                    "confidence": fix.confidence,
                    "edits": [[s, e, r] for s, e, r in fix.edits],
                }

        findings.append({
            "id": f"{rule_id}:{path}:{result.get('start', {}).get('line')}",
            "rule_id": rule_id,
            "message": message,
            "file": path or "unknown",
            "start_line": lines[0],
            "end_line": lines[1],
            "code_snippet": result.get("extra", {}).get("lines", "").rstrip("\n"),
            "severity": severity,
            "owasp_category": category,
            "remediation": remediation,
            "suggested_fix": suggested_fix,
        })

    # Merge findings that point at the same code location. Rulesets such as
    # p/owasp-top-ten contain overlapping rules that flag the same line; keep
    # the most severe as the primary finding and list the others as related
    # rules so the dashboard shows one card per location without losing info.
    by_location: dict[tuple[str, int, int], list[dict]] = {}
    for finding in findings:
        key = (finding["file"], finding["start_line"], finding["end_line"])
        by_location.setdefault(key, []).append(finding)

    merged: list[dict] = []
    for loc_findings in by_location.values():
        loc_findings.sort(key=lambda f: severity_rank.get(f["severity"], 9))
        primary = loc_findings[0]
        primary["related_rules"] = sorted({f["rule_id"] for f in loc_findings[1:]})
        merged.append(primary)

    # Group findings by OWASP category for the dashboard.
    grouped: dict[str, dict] = {}
    for finding in merged:
        cat = finding["owasp_category"]
        group = grouped.setdefault(cat, {
            "category": cat,
            "title": remediation_title(cat),
            "findings": [],
        })
        group["findings"].append(finding)

    groups = sorted(grouped.values(), key=lambda g: min(
        (severity_rank.get(f["severity"], 9) for f in g["findings"]), default=9
    ))

    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in merged:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    return {
        "scan_id": str(uuid.uuid4()),
        "total_findings": len(merged),
        "severity_counts": counts,
        "groups": groups,
        "errors": raw.get("errors", []),
    }


def _read_file_lines(path: Path) -> list[str] | None:
    """Read one source file for autofix, or None when it is not usable."""
    try:
        if path.stat().st_size > MAX_FIX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None


def collect_file_lines(
    root: Path, only: set[str] | None = None
) -> dict[str, list[str]]:
    """Read source files into {relative_posix_path: [lines]} for autofix.

    Pass ``only`` with the paths Semgrep actually reported to avoid reading the
    entire extracted tree: a large repository can be hundreds of megabytes of
    source, and the web process should not materialise all of it in RAM.

    Our own ``_FIX_REPORT.json`` is skipped: it is generated output, and
    including it would feed a re-scanned fixed archive a file that was never
    part of the user's project.
    """
    out: dict[str, list[str]] = {}
    if only is not None:
        root_resolved = root.resolve()
        for rel in sorted(only):
            path = (root / rel).resolve()
            if not path.is_relative_to(root_resolved) or not path.is_file():
                continue
            lines = _read_file_lines(path)
            if lines is not None:
                out[rel] = lines
        return out

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if path.name == FIX_REPORT_NAME:
            continue
        lines = _read_file_lines(path)
        if lines is not None:
            out[path.relative_to(root).as_posix()] = lines
    return out


def collect_source_paths(root: Path) -> list[str]:
    """Relative paths of the files that identify a scan target.

    Used for the history fingerprint. It stats each file but never reads it,
    and applies the same size ceiling as the autofix collector so existing
    history chains keep matching after the memory fix.
    """
    paths: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.name == FIX_REPORT_NAME:
            continue
        try:
            if path.stat().st_size > MAX_FIX_FILE_BYTES:
                continue
        except OSError:
            continue
        paths.append(path.relative_to(root).as_posix())
    return paths


def scan_extracted(
    extract_dir: Path,
    ruleset: str = DEFAULT_RULESET,
    file_lines: dict[str, list[str]] | None = None,
) -> dict:
    """Scan an extracted tree and return the enriched dashboard payload.

    Only files that produced findings are read for autofix. ``file_lines`` may
    be a dict the caller wants populated (``/api/fix`` uses it later to patch
    the same files) or may be pre-populated to avoid a second read.
    """
    raw = run_semgrep(extract_dir, ruleset)
    lines = file_lines if file_lines is not None else {}
    needed = {
        normalize_rel_path(result.get("path", ""))
        for result in raw.get("results", [])
        if result.get("path")
    }
    missing = {rel for rel in needed if rel and rel not in lines}
    if missing:
        lines.update(collect_file_lines(extract_dir, only=missing))
    payload = enrich(raw, lines)
    return merge_dependency_findings(payload, extract_dir)


def merge_dependency_findings(payload: dict, extract_dir: Path) -> dict:
    """Add vulnerable-dependency findings (OWASP A06) to a payload.

    Semgrep only pattern-matches source, so A06 was empty by construction.
    The dependency scan fills it from the tree's lockfiles. A network failure
    is recorded as a warning rather than failing the scan -- a partial report
    beats no report.
    """
    try:
        findings, meta = sca.scan_dependencies(extract_dir)
    except Exception as exc:  # noqa: BLE001 - never let SCA break a scan
        payload.setdefault("errors", []).append(
            {"type": "dependency-scan", "message": str(exc)}
        )
        return payload

    payload["dependency_scan"] = meta
    return sca.merge_into_payload(payload, findings)


def remediation_title(category: str) -> str:
    return get_remediation(category)["title"]


@app.get("/api/health")
def health() -> dict:
    """Liveness plus the current scan-admission state.

    Exempt from auth and rate limiting so a container healthcheck keeps
    answering while the box is saturated -- that is exactly when an operator
    needs to see ``active`` and ``waiting``.
    """
    return {"status": "ok", "scans": scan_gate.stats()}


@app.get("/api/remediation")
def remediation_catalog() -> dict:
    """Browsable OWASP Top 10 knowledge base for the /remediation page.

    Exposes the same notes that are attached to individual findings, so the
    frontend does not have to duplicate the guidance.
    """
    categories = [
        {"category": category, **note}
        for category, note in REMEDIATION_NOTES.items()
    ]
    categories.sort(key=lambda entry: entry["category"])
    return {"count": len(categories), "categories": categories}


@app.post("/api/scan")
def scan(
    file: UploadFile = File(...),
    ruleset: str = Form(DEFAULT_RULESET),
    label: str = Form(""),
    format: str = Form("json"),
    target: str = Form(""),
) -> Response:
    """Scan an upload and return the enriched dashboard payload.

    Declared ``def`` on purpose: FastAPI then runs the handler in a worker
    thread, so the blocking Semgrep subprocess and file I/O never stall the
    event loop (health checks keep answering while a scan runs).

    Every scan is stored in the history database and compared with the most
    recent previous scan of the same target (same set of file paths), so the
    response carries a ``baseline`` of new / fixed / unchanged findings.
    ``format=sarif`` returns a SARIF 2.1.0 log instead of the dashboard JSON.

    ``target`` overrides the history identity. The dashboard leaves it empty
    and gets the default path-set fingerprint; CI passes a stable repository
    id so adding or deleting a file does not turn every run into a first scan.
    """
    validate_ruleset(ruleset)
    output_format = validate_format(format, ALLOWED_SCAN_FORMATS, "json")
    target_label = (label or file.filename or "upload.zip").strip()[:200]
    target_id = target.strip()[:200]

    # Admission control: the Semgrep subprocess is the expensive part, so only
    # a bounded number may run at once. Excess requests queue briefly, then
    # get a 503 rather than dragging the whole box down.
    with scan_gate:
        return _run_scan(
            file, ruleset, target_label, output_format, target_id
        )


def _run_scan(
    upload: UploadFile,
    ruleset: str,
    target_label: str,
    output_format: str,
    target_id: str = "",
) -> Response:
    """The scan body, run inside the admission gate."""
    # Unique temp directory per scan; never reuse, never predictable.
    scan_dir = SCAN_DIR / f"scan-{uuid.uuid4().hex}"
    scan_dir.mkdir(parents=True, exist_ok=True)

    try:
        # 1. Stream the upload to disk, then extract it safely.
        zip_path = scan_dir / "upload.zip"
        save_upload(upload, zip_path)
        extract_dir = scan_dir / "source"
        extract_dir.mkdir()
        extract_zip(zip_path, extract_dir)

        # 2. Scan. Only files with findings are read for autofix.
        payload = scan_extracted(extract_dir, ruleset)

        # 3. Compare with the previous scan of this target, then record it.
        # The default fingerprint needs paths only, not file contents. CI can
        # supply a stable id so a new or deleted file does not reset history.
        if target_id:
            fingerprint = store.fingerprint_of([f"target:{target_id}"])
        else:
            fingerprint = store.fingerprint_of(collect_source_paths(extract_dir))
        previous = store.latest_for(fingerprint, exclude_scan_id=payload["scan_id"])
        if previous is not None:
            store.annotate_baseline(payload, previous)
        store.save_scan(
            scan_id=payload["scan_id"],
            label=target_label,
            ruleset=ruleset,
            fingerprint=fingerprint,
            payload=payload,
        )

        if output_format == "sarif":
            return Response(
                content=json.dumps(to_sarif(payload), indent=2),
                media_type="application/sarif+json",
                headers={
                    "Content-Disposition": 'attachment; filename="scan-report.sarif"'
                },
            )
        return JSONResponse(payload)
    finally:
        # Aggressive cleanup: the temp directory never outlives this request.
        shutil.rmtree(scan_dir, ignore_errors=True)


@app.post("/api/fix")
def fix(
    file: UploadFile = File(...),
    ruleset: str = Form(DEFAULT_RULESET),
    format: str = Form("zip"),
) -> Response:
    """Re-scan an upload and stream back fixed-source.zip with fixes applied.

    Same zip validation as /api/scan. The response archive contains the
    patched source tree plus a `_FIX_REPORT.json` listing which findings were
    auto-fixed and which were left untouched (with reasons). Original uploads
    are never modified.

    ``format=patch`` returns a unified diff (``git apply``-able) instead of
    the archive, with the applied/unfixed counts in ``X-Fixes-`` headers.
    """
    validate_ruleset(ruleset)
    fix_format = validate_format(format, ALLOWED_FIX_FORMATS, "zip")

    # Same admission control as /api/scan: /api/fix runs a full Semgrep scan
    # before it can apply anything.
    with scan_gate:
        return _run_fix(file, ruleset, fix_format)


def _run_fix(upload: UploadFile, ruleset: str, fix_format: str) -> Response:
    """The fix body, run inside the admission gate."""
    scan_dir = SCAN_DIR / f"fix-{uuid.uuid4().hex}"
    scan_dir.mkdir(parents=True, exist_ok=True)

    try:
        zip_path = scan_dir / "upload.zip"
        save_upload(upload, zip_path)
        extract_dir = scan_dir / "source"
        extract_dir.mkdir()
        extract_zip(zip_path, extract_dir)

        # scan_extracted fills this with the files that produced findings --
        # exactly the files this endpoint may need to patch.
        file_lines: dict[str, list[str]] = {}
        payload = scan_extracted(extract_dir, ruleset, file_lines)

        # Group candidate fixes per file in report order.
        applied: list[dict] = []
        unfixed: list[dict] = []
        candidates: dict[str, list[tuple[dict, list[tuple[int, int, str]], dict]]] = {}
        for group in payload["groups"]:
            for finding in group["findings"]:
                base = {
                    "id": finding["id"],
                    "rule_id": finding["rule_id"],
                    "file": finding["file"],
                    "start_line": finding["start_line"],
                }
                sf = finding.get("suggested_fix")
                rel = finding["file"]
                if rel not in file_lines:
                    rel = normalize_rel_path(rel)
                if not sf or rel not in file_lines:
                    unfixed.append({**base, "reason": "No automatic fix available."})
                    continue
                edits = [(e[0], e[1], e[2]) for e in sf["edits"]]
                candidates.setdefault(rel, []).append((base, edits, sf))

        # Merge edits per file. Two fixers may legitimately anchor the same
        # line (e.g. two `import` insertions after the same import statement);
        # those are combined. Any other overlap rolls the later finding back
        # and reports it as unfixed instead of applying edits on top of stale
        # line numbers.
        file_edits: dict[str, list[tuple[int, int, str]]] = {}
        for rel, entries in candidates.items():
            merged: dict[tuple[int, int], str] = {}
            for base, edits, sf in entries:
                touched: list[tuple[tuple[int, int], str | None]] = []
                collision = False
                for s, e, r in edits:
                    key = (s, e)
                    if key not in merged:
                        touched.append((key, None))
                        merged[key] = r
                        continue
                    existing = merged[key]
                    # Mergeable when the replacement keeps the same anchor
                    # line and only appends new lines, or when both edits are
                    # zero-width insertions at the same point (two fixers
                    # adding an import after the same import block).
                    if s == e + 1:
                        mergeable = True
                    else:
                        mergeable = (
                            len(r.split("\n")) > 1
                            and r.split("\n")[0] == existing.split("\n")[0]
                        )
                    if not mergeable:
                        collision = True
                        break
                    touched.append((key, existing))
                    existing_lines = existing.split("\n")
                    extra = [ln for ln in r.split("\n")
                             if ln not in existing_lines]
                    if extra:
                        merged[key] = existing + "\n" + "\n".join(extra)
                if collision:
                    for key, prev in touched:
                        if prev is None:
                            merged.pop(key, None)
                        else:
                            merged[key] = prev
                    unfixed.append({
                        **base,
                        "reason": "Overlaps another applied fix; skipped.",
                    })
                else:
                    applied.append({
                        **base,
                        "explanation": sf["explanation"],
                        "confidence": sf["confidence"],
                    })
            file_edits[rel] = [(s, e, r) for (s, e), r in merged.items()]

        # Apply every edit bottom-up per file (apply_edits sorts internally).
        patched = {
            rel: "\n".join(apply_edits(file_lines[rel], edits)) + "\n"
            for rel, edits in file_edits.items()
        }

        # A patch is applied to the user's own checkout, so it has to be
        # relative to the repo root (`a/path`, `b/path`) like git writes it.
        if fix_format == "patch":
            return Response(
                content=to_unified_diff(
                    {rel: "\n".join(file_lines[rel]) + "\n" for rel in patched},
                    patched,
                ),
                media_type="text/x-patch; charset=utf-8",
                headers={
                    "Content-Disposition": 'attachment; filename="sast-fixes.patch"',
                    "X-Fixes-Applied": str(len(applied)),
                    "X-Fixes-Unfixed": str(len(unfixed)),
                },
            )

        for rel, text in patched.items():
            target = extract_dir / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")

        report = {
            "applied": applied,
            "unfixed": unfixed,
            "total_findings": payload["total_findings"],
        }

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
            for path in sorted(extract_dir.rglob("*")):
                if not path.is_file():
                    continue
                rel = path.relative_to(extract_dir).as_posix()
                if rel == FIX_REPORT_NAME:
                    # Never ship a stale report from a previous fix pass, and
                    # never let one re-enter the tree a re-scan reads.
                    continue
                zf.write(path, rel)
            # Written straight into the archive rather than onto disk, so the
            # report is delivered to the user without ever becoming a file
            # that a later scan could mistake for their source.
            zf.writestr(FIX_REPORT_NAME, json.dumps(report, indent=2))
        return Response(
            content=buffer.getvalue(),
            media_type="application/zip",
            headers={
                "Content-Disposition": 'attachment; filename="fixed-source.zip"',
                "X-Fixes-Applied": str(len(applied)),
                "X-Fixes-Unfixed": str(len(unfixed)),
            },
        )
    finally:
        shutil.rmtree(scan_dir, ignore_errors=True)


@app.get("/api/scans")
def scan_history(limit: int = 50) -> dict:
    """Most recent scans, newest first — metadata only, no payloads."""
    limit = max(1, min(limit, store.MAX_STORED_SCANS))
    scans = store.list_scans(limit=limit)
    return {"count": len(scans), "scans": scans}


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str) -> dict:
    """One stored report, in the exact shape /api/scan returns."""
    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(
            status_code=404, detail="Scan not found or no longer stored."
        )
    return scan


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
