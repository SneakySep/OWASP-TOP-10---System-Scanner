"""SQLite-backed scan history and baseline comparison.

Scans are stored as JSON in a single SQLite file: the deployment stays one
container with no extra service, and the stored payload is exactly what
``/api/scan`` returned, so a permalink renders from the same shape as a live
scan. History is a convenience, not an archive — only the newest
``MAX_STORED_SCANS`` rows are kept.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from collections import Counter
from collections.abc import Iterable
from contextlib import closing
from pathlib import Path

# Kept outside the per-request temp dirs that /api/scan deletes; under Docker
# SCAN_DB points at the `scan_history` volume.
DB_PATH = Path(os.environ.get("SCAN_DB", "/tmp/scans/history.db"))

MAX_STORED_SCANS = 200

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id         TEXT PRIMARY KEY,
    label           TEXT NOT NULL,
    ruleset         TEXT NOT NULL,
    fingerprint     TEXT NOT NULL,
    created_at      REAL NOT NULL,
    total_findings  INTEGER NOT NULL,
    severity_counts TEXT NOT NULL,
    new_findings    INTEGER NOT NULL DEFAULT 0,
    fixed_findings  INTEGER NOT NULL DEFAULT 0,
    payload         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS scans_by_target ON scans (fingerprint, created_at DESC);
"""


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.executescript(_SCHEMA)
    return connection


def fingerprint_of(paths: Iterable[str]) -> str:
    """Stable identity for a scanned target.

    The fingerprint covers the *set of file paths*, not their contents:
    content changes constantly — that is exactly when a baseline is wanted —
    while a path set still separates two different uploads. Order does not
    matter, so a re-packaged archive keeps its history chain.
    """
    joined = "\n".join(sorted(set(paths)))
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


def finding_key(finding: dict) -> str:
    """Identity of a finding that survives line shifts.

    Line numbers move whenever code above the sink changes, so the key uses
    the rule, the file and the whitespace-normalised snippet instead.
    """
    snippet = " ".join((finding.get("code_snippet") or "").split())
    return "\x00".join(
        [finding.get("rule_id") or "", finding.get("file") or "", snippet]
    )


_SEVERITY_ALIASES = {
    "critical": "Critical",
    "high": "High",
    "moderate": "Medium",
    "medium": "Medium",
    "low": "Low",
    # Semgrep and pre-enrichment payloads used different labels.
    "error": "High",
    "warning": "Medium",
    "info": "Low",
}
_SEVERITY_NAMES = ("Critical", "High", "Medium", "Low")


def _text(value: object, default: str = "") -> str:
    return value if isinstance(value, str) else default


def _integer(value: object, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return default
    return default


def _number(value: object, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return default
    return default


def _severity(value: object) -> str:
    return _SEVERITY_ALIASES.get(_text(value).strip().lower(), "Low")


def _normalize_reference(value: object) -> dict | None:
    if isinstance(value, str):
        title = value.strip()
        return {"title": title} if title else None
    if not isinstance(value, dict):
        return None
    url = value.get("url")
    if not isinstance(url, str) or not url.lower().startswith(("http://", "https://")):
        url = None
    title = _text(value.get("title")).strip() or url
    if not title:
        return None
    reference = {"title": title}
    if url:
        reference["url"] = url
    return reference


def _normalize_remediation(value: object, category: str) -> dict:
    data = value if isinstance(value, dict) else {}
    raw_steps = data.get("steps")
    steps = (
        [step for step in raw_steps if isinstance(step, str) and step.strip()]
        if isinstance(raw_steps, list)
        else []
    )
    raw_references = data.get("references")
    references: list[dict] = []
    if isinstance(raw_references, list):
        for item in raw_references:
            reference = _normalize_reference(item)
            if reference is not None:
                references.append(reference)
    return {
        "title": _text(data.get("title")).strip() or category,
        "summary": _text(data.get("summary")).strip(),
        "steps": steps,
        "references": references,
    }


def _normalize_suggested_fix(value: object) -> dict | None:
    if not isinstance(value, dict):
        return None
    patched = _text(value.get("patched_code"))
    if not patched:
        return None
    confidence = _text(value.get("confidence")).lower()
    if confidence not in ("high", "medium"):
        confidence = "medium"
    return {
        "patched_code": patched,
        "explanation": _text(value.get("explanation")),
        "confidence": confidence,
    }


def _normalize_finding(value: object, category: str, index: int) -> dict | None:
    if not isinstance(value, dict):
        return None
    rule_id = _text(value.get("rule_id")).strip() or "unknown-rule"
    file = _text(value.get("file")).strip() or "unknown"
    start = max(1, _integer(value.get("start_line"), 1))
    end = max(start, _integer(value.get("end_line"), start))
    finding_category = _text(value.get("owasp_category")).strip() or category
    identifier = _text(value.get("id")).strip()
    if not identifier:
        identifier = f"{rule_id}:{file}:{start}:{index}"

    raw_related = value.get("related_rules")
    related: list[str] = []
    if isinstance(raw_related, list):
        for item in raw_related:
            name = _text(item).strip()
            if name and name not in related:
                related.append(name)

    finding = {
        "id": identifier,
        "rule_id": rule_id,
        "message": _text(value.get("message")),
        "file": file,
        "start_line": start,
        "end_line": end,
        "code_snippet": _text(value.get("code_snippet")),
        "severity": _severity(value.get("severity")),
        "owasp_category": finding_category,
        "remediation": _normalize_remediation(
            value.get("remediation"), finding_category
        ),
        "suggested_fix": _normalize_suggested_fix(value.get("suggested_fix")),
        "related_rules": related,
    }
    is_new = value.get("is_new")
    if isinstance(is_new, bool):
        finding["is_new"] = is_new
    return finding


def _normalize_summary(value: object) -> dict | None:
    if not isinstance(value, dict):
        return None
    return {
        "id": _text(value.get("id")),
        "rule_id": _text(value.get("rule_id")),
        "file": _text(value.get("file")),
        "start_line": _integer(value.get("start_line"), 0),
        "severity": _severity(value.get("severity")),
    }


def _normalize_summaries(value: object) -> list[dict]:
    if not isinstance(value, list):
        return []
    return [
        summary
        for item in value
        if (summary := _normalize_summary(item)) is not None
    ]


def normalize_payload(value: object) -> dict:
    """Coerce a stored payload into the shape today's frontend expects.

    History outlives code: rows written by an older release may lack fields
    that later reports added (``related_rules``, ``suggested_fix``, structured
    remediation references, ...). Reading such a row must not crash the report
    page, so missing or malformed parts are replaced with safe defaults.
    """
    payload = value if isinstance(value, dict) else {}
    groups: list[dict] = []
    all_findings: list[dict] = []

    raw_groups = payload.get("groups")
    if isinstance(raw_groups, list):
        for raw_group in raw_groups:
            if not isinstance(raw_group, dict):
                continue
            category = _text(raw_group.get("category")).strip() or "Uncategorized"
            findings: list[dict] = []
            raw_findings = raw_group.get("findings")
            if isinstance(raw_findings, list):
                for raw_finding in raw_findings:
                    finding = _normalize_finding(
                        raw_finding, category, len(findings)
                    )
                    if finding is not None:
                        findings.append(finding)
            groups.append(
                {
                    "category": category,
                    "title": _text(raw_group.get("title")).strip() or category,
                    "findings": findings,
                }
            )
            all_findings.extend(findings)
    elif isinstance(payload.get("findings"), list):
        # Very old payloads stored a flat finding list instead of OWASP groups.
        grouped: dict[str, dict] = {}
        for raw_finding in payload["findings"]:
            category = (
                _text(raw_finding.get("owasp_category")).strip()
                if isinstance(raw_finding, dict)
                else ""
            ) or "Uncategorized"
            finding = _normalize_finding(
                raw_finding, category, len(all_findings)
            )
            if finding is None:
                continue
            group = grouped.setdefault(
                category,
                {"category": category, "title": category, "findings": []},
            )
            group["findings"].append(finding)
            all_findings.append(finding)
        groups = list(grouped.values())

    counts = {name: 0 for name in _SEVERITY_NAMES}
    for finding in all_findings:
        counts[finding["severity"]] += 1

    raw_errors = payload.get("errors")
    errors = list(raw_errors) if isinstance(raw_errors, list) else []

    normalized = {
        "scan_id": _text(payload.get("scan_id")),
        "total_findings": len(all_findings),
        "severity_counts": counts,
        "groups": groups,
        "errors": errors,
    }

    raw_baseline = payload.get("baseline")
    if isinstance(raw_baseline, dict):
        previous_scan_id = _text(raw_baseline.get("previous_scan_id")).strip()
        if previous_scan_id:
            raw_counts = raw_baseline.get("counts")
            baseline_counts = raw_counts if isinstance(raw_counts, dict) else {}
            new = _normalize_summaries(raw_baseline.get("new"))
            fixed = _normalize_summaries(raw_baseline.get("fixed"))
            unchanged = _integer(
                baseline_counts.get("unchanged"),
                _integer(raw_baseline.get("unchanged")),
            )
            normalized["baseline"] = {
                "previous_scan_id": previous_scan_id,
                "previous_created_at": _number(
                    raw_baseline.get("previous_created_at")
                ),
                "new": new,
                "fixed": fixed,
                "unchanged": unchanged,
                "counts": {
                    "new": _integer(baseline_counts.get("new"), len(new)),
                    "fixed": _integer(baseline_counts.get("fixed"), len(fixed)),
                    "unchanged": unchanged,
                },
            }

    raw_dependency = payload.get("dependency_scan")
    if isinstance(raw_dependency, dict):
        raw_lockfiles = raw_dependency.get("lockfiles")
        dependency = {
            "packages_checked": _integer(
                raw_dependency.get("packages_checked")
            ),
            "lockfiles": (
                [item for item in raw_lockfiles if isinstance(item, str)]
                if isinstance(raw_lockfiles, list)
                else []
            ),
            "warning": _text(raw_dependency.get("warning")).strip() or None,
        }
        if "vulnerable_packages" in raw_dependency:
            dependency["vulnerable_packages"] = _integer(
                raw_dependency.get("vulnerable_packages")
            )
        normalized["dependency_scan"] = dependency
    elif raw_dependency is None and "dependency_scan" in payload:
        normalized["dependency_scan"] = None

    return normalized


def _decode_payload(raw: object) -> dict | None:
    if not isinstance(raw, (str, bytes)):
        return None
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def _finding_summary(finding: dict) -> dict:
    return {
        "id": finding.get("id"),
        "rule_id": finding.get("rule_id"),
        "file": finding.get("file"),
        "start_line": finding.get("start_line"),
        "severity": finding.get("severity"),
    }


def save_scan(
    *,
    scan_id: str,
    label: str,
    ruleset: str,
    fingerprint: str,
    payload: dict,
    created_at: float | None = None,
) -> None:
    """Insert or replace one scan and prune the oldest rows."""
    baseline_counts = (payload.get("baseline") or {}).get("counts") or {}
    with closing(_connect()) as connection, connection:
        connection.execute(
            "INSERT OR REPLACE INTO scans (scan_id, label, ruleset, fingerprint,"
            " created_at, total_findings, severity_counts, new_findings,"
            " fixed_findings, payload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                scan_id,
                label,
                ruleset,
                fingerprint,
                time.time() if created_at is None else created_at,
                int(payload.get("total_findings") or 0),
                json.dumps(payload.get("severity_counts") or {}),
                int(baseline_counts.get("new") or 0),
                int(baseline_counts.get("fixed") or 0),
                json.dumps(payload),
            ),
        )
        connection.execute(
            "DELETE FROM scans WHERE scan_id NOT IN (SELECT scan_id FROM scans"
            " ORDER BY created_at DESC, rowid DESC LIMIT ?)",
            (MAX_STORED_SCANS,),
        )


def _summary_from_row(row: sqlite3.Row) -> dict:
    try:
        stored_counts = json.loads(row["severity_counts"])
    except (TypeError, ValueError):
        stored_counts = {}
    if not isinstance(stored_counts, dict):
        stored_counts = {}
    counts = {
        name: _integer(stored_counts.get(name)) for name in _SEVERITY_NAMES
    }
    return {
        "scan_id": row["scan_id"],
        "label": row["label"],
        "ruleset": row["ruleset"],
        "created_at": row["created_at"],
        "total_findings": row["total_findings"],
        "severity_counts": counts,
        "new_findings": row["new_findings"],
        "fixed_findings": row["fixed_findings"],
    }


def list_scans(limit: int = 50) -> list[dict]:
    """Scan metadata, newest first. Payloads are deliberately not included."""
    with closing(_connect()) as connection:
        rows = connection.execute(
            "SELECT scan_id, label, ruleset, created_at, total_findings,"
            " severity_counts, new_findings, fixed_findings FROM scans"
            " ORDER BY created_at DESC, rowid DESC LIMIT ?",
            (max(0, int(limit)),),
        ).fetchall()
    return [_summary_from_row(row) for row in rows]


def get_scan(scan_id: str) -> dict | None:
    """One stored scan, metadata plus payload — the permalink shape."""
    with closing(_connect()) as connection:
        row = connection.execute(
            "SELECT * FROM scans WHERE scan_id = ?", (scan_id,)
        ).fetchone()
    if row is None:
        return None
    stored_payload = _decode_payload(row["payload"])
    if stored_payload is None:
        return None
    scan = _summary_from_row(row)
    scan["fingerprint"] = row["fingerprint"]
    payload = normalize_payload(stored_payload)
    if not payload["scan_id"]:
        payload["scan_id"] = row["scan_id"]
    scan["payload"] = payload
    return scan


def latest_for(fingerprint: str, exclude_scan_id: str | None = None) -> dict | None:
    """Most recent usable stored scan of the same target, payload included.

    A handful of candidate rows are inspected rather than just one: a row
    written by an older release may contain payload JSON this release cannot
    decode. Skipping it is preferable to losing the baseline entirely.
    """
    query = "SELECT scan_id, created_at, payload FROM scans WHERE fingerprint = ?"
    params: list[object] = [fingerprint]
    if exclude_scan_id:
        query += " AND scan_id != ?"
        params.append(exclude_scan_id)
    query += " ORDER BY created_at DESC, rowid DESC LIMIT 10"
    with closing(_connect()) as connection:
        rows = connection.execute(query, params).fetchall()
    for row in rows:
        payload = _decode_payload(row["payload"])
        if payload is None:
            continue
        return {
            "scan_id": row["scan_id"],
            "created_at": row["created_at"],
            "payload": normalize_payload(payload),
        }
    return None


def annotate_baseline(payload: dict, previous: dict) -> dict:
    """Attach ``baseline`` and per-finding ``is_new`` to ``payload`` in place.

    Findings are matched by :func:`finding_key`, so editing code elsewhere in
    the file does not make every finding look new. Duplicate keys (the same
    rule flagging identical code twice in one file) are matched by count
    rather than collapsed.
    """
    previous_payload = previous.get("payload")
    previous_groups = (
        previous_payload.get("groups")
        if isinstance(previous_payload, dict)
        else None
    )
    if not isinstance(previous_groups, list):
        previous_groups = []
    previous_findings = [
        finding
        for group in previous_groups
        if isinstance(group, dict)
        for finding in group.get("findings") or []
        if isinstance(finding, dict)
    ]
    previous_counts = Counter(finding_key(f) for f in previous_findings)
    by_key: dict[str, list[dict]] = {}
    for finding in previous_findings:
        by_key.setdefault(finding_key(finding), []).append(finding)

    current_groups = payload.get("groups")
    if not isinstance(current_groups, list):
        current_groups = []
    current_counts: Counter[str] = Counter()
    seen: Counter[str] = Counter()
    new_findings: list[dict] = []
    unchanged = 0
    for group in current_groups:
        if not isinstance(group, dict):
            continue
        for finding in group.get("findings") or []:
            if not isinstance(finding, dict):
                continue
            key = finding_key(finding)
            current_counts[key] += 1
            seen[key] += 1
            # Occurrence-aware: only the extra copies beyond the previous
            # count are new.
            finding["is_new"] = seen[key] > previous_counts.get(key, 0)
            if finding["is_new"]:
                new_findings.append(_finding_summary(finding))
            else:
                unchanged += 1

    fixed_findings = [
        _finding_summary(finding)
        for key, matches in by_key.items()
        for finding in matches[current_counts.get(key, 0) :]
    ]

    payload["baseline"] = {
        "previous_scan_id": previous["scan_id"],
        "previous_created_at": previous["created_at"],
        "new": new_findings,
        "fixed": fixed_findings,
        "unchanged": unchanged,
        "counts": {
            "new": len(new_findings),
            "fixed": len(fixed_findings),
            "unchanged": unchanged,
        },
    }
    return payload
