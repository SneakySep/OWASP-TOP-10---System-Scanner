"""Dependency scanning (OWASP A06: Vulnerable and Outdated Components).

Semgrep is a pattern matcher: it cannot see that the ``lodash`` version in a
lockfile has five published advisories. That left A06 empty by construction, so
the product advertised an OWASP Top 10 it could only ever fill nine of.

This module closes that gap. It parses the lockfiles a repository actually
ships, asks the OSV database (Google's aggregated advisory feed -- npm, PyPI,
Go, Maven, and more) about each pinned version, and returns findings in the
same shape the dashboard already renders, so they slot into the A06 group
without any frontend changes.

Design notes:

* **Lockfiles only.** A version range in ``package.json`` or
  ``requirements.txt`` is not a resolved version; guessing from it produces
  false positives. Only exact pins are queried.
* **Network failures never break a scan.** If OSV is unreachable the scan
  still returns Semgrep's findings plus a warning, because a scanner that
  dies when a third party is down is worse than one that degrades.
* **Bounded.** A hard cap on queries per scan keeps a large monorepo from
  turning one scan into thousands of HTTP calls.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"

# The batch endpoint returns only ``{id, modified}`` per advisory -- no
# severity, no summary, no fixed versions. Those live on the per-advisory
# detail endpoint, so every hit has to be hydrated before it is worth showing.
# Hydration is capped and cached because a big lockfile can hit the same
# advisory many times.
MAX_HYDRATIONS = 120

# Hard ceiling on packages queried per scan. A monorepo with 3,000 deps would
# otherwise make one scan into thousands of requests.
MAX_PACKAGES = 400

# Advisories only matter if they can actually be reached; OSV reports the
# fixed versions, which is what the remediation text points at.
REQUEST_TIMEOUT = 20

# Lockfile names we understand -> parser key.
LOCKFILES = {
    "package-lock.json": "npm",
    "yarn.lock": "yarn",
    "pnpm-lock.yaml": "pnpm",
    "poetry.lock": "poetry",
    "Pipfile.lock": "pipfile",
    "requirements.txt": "requirements",
    "go.mod": "gomod",
}

# OSV ecosystem names.
ECOSYSTEMS = {
    "npm": "npm",
    "yarn": "npm",
    "pnpm": "npm",
    "poetry": "PyPI",
    "pipfile": "PyPI",
    "requirements": "PyPI",
    "gomod": "Go",
}


@dataclass
class Package:
    """One resolved dependency."""

    name: str
    version: str
    ecosystem: str
    source: str  # the lockfile it came from


@dataclass
class DependencyFinding:
    """A vulnerable dependency, shaped like a Semgrep finding."""

    package: str
    version: str
    ecosystem: str
    source: str
    vuln_id: str
    summary: str
    severity: str
    fixed_versions: list[str] = field(default_factory=list)
    references: list[dict] = field(default_factory=list)

    def to_finding(self) -> dict:
        """Render in the dashboard's finding shape (A06 group)."""
        fixed = ", ".join(self.fixed_versions) if self.fixed_versions else "no fixed version listed"
        steps = [
            f"Upgrade {self.package} from {self.version} to {fixed}.",
            "Run your test suite after upgrading; check the advisory for "
            "breaking changes and any required migration.",
            "If the upgrade cannot happen yet, check whether the vulnerable "
            "code path is reachable in your application and mitigate there.",
        ]
        return {
            "id": f"osv:{self.vuln_id}:{self.package}@{self.version}",
            "rule_id": f"osv.{self.vuln_id}",
            "message": self.summary or f"{self.package} {self.version} has a known vulnerability",
            "file": self.source,
            "start_line": 1,
            "end_line": 1,
            "code_snippet": f"{self.package}=={self.version}",
            "severity": self.severity,
            "owasp_category": "A06:2021-Vulnerable and Outdated Components",
            "remediation": {
                "title": "A06: Vulnerable and Outdated Components",
                "summary": (
                    f"{self.package} {self.version} is affected by {self.vuln_id}"
                    f"{': ' + self.summary if self.summary else ''}."
                ),
                "steps": steps,
                "references": self.references
                or [{"title": self.vuln_id, "url": f"https://osv.dev/vulnerability/{self.vuln_id}"}],
            },
            "suggested_fix": None,
            "related_rules": [],
        }


# --- lockfile parsing -----------------------------------------------------


def _parse_package_lock(path: Path) -> list[Package]:
    """npm ``package-lock.json`` (v2/v3 use ``packages``, v1 uses ``dependencies``)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []

    out: list[Package] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, meta in packages.items():
            if not key or not isinstance(meta, dict):
                continue  # "" is the root project itself
            version = meta.get("version")
            if not version:
                continue
            # Key looks like "node_modules/lodash" or "node_modules/a/node_modules/b".
            name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
            if not name or meta.get("link"):
                continue
            out.append(Package(name, version, "npm", path.name))
        return out

    for name, meta in (data.get("dependencies") or {}).items():
        if isinstance(meta, dict) and meta.get("version"):
            out.append(Package(name, meta["version"], "npm", path.name))
    return out


_YARN_ENTRY = re.compile(r'^"?(?P<name>[^@\s"]+(?:/[^@\s"]+)?)@[^:]+:\s*$')
_YARN_VERSION = re.compile(r'^\s+version:?\s+"?(?P<version>[^"\s]+)"?\s*$')


def _parse_yarn_lock(path: Path) -> list[Package]:
    """yarn v1 ``yarn.lock`` (the indentation-based format)."""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []

    out: list[Package] = []
    current: str | None = None
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            match = _YARN_ENTRY.match(line)
            current = match.group("name") if match else None
            continue
        if current:
            match = _YARN_VERSION.match(line)
            if match:
                out.append(Package(current, match.group("version"), "npm", path.name))
                current = None
    return out


_POETRY_ENTRY = re.compile(r'^\[\[package\]\]')


def _parse_poetry_lock(path: Path) -> list[Package]:
    """``poetry.lock`` -- TOML, but only two keys per block are needed."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    out: list[Package] = []
    for block in text.split("[[package]]")[1:]:
        name = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        version = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        if name and version:
            out.append(Package(name.group(1), version.group(1), "PyPI", path.name))
    return out


def _parse_pipfile_lock(path: Path) -> list[Package]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []

    out: list[Package] = []
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            if isinstance(meta, dict) and meta.get("version"):
                # Pipfile.lock pins look like "==1.2.3".
                version = str(meta["version"]).lstrip("=")
                if version:
                    out.append(Package(name, version, "PyPI", path.name))
    return out


_REQ_PIN = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*(?P<version>[A-Za-z0-9._+!-]+)\s*(?:;.*)?$"
)


def _parse_requirements(path: Path) -> list[Package]:
    """``requirements.txt`` -- only exact ``==`` pins are resolved versions.

    A range like ``fastapi>=0.100`` is not a version, so it is skipped rather
    than guessed at; guessing is how dependency scanners earn their reputation
    for noise.
    """
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []

    out: list[Package] = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "-", "git+", "http")):
            continue
        # Strip an inline comment before matching: "flask==2.3.2  # pinned" is
        # a perfectly normal requirements line.
        stripped = stripped.split(" #", 1)[0].strip()
        match = _REQ_PIN.match(stripped)
        if match:
            out.append(
                Package(match.group("name"), match.group("version"), "PyPI", path.name)
            )
    return out


_GO_REQUIRE = re.compile(r"^\s*(?P<name>[\w.\-/]+)\s+v(?P<version>[\w.\-+]+)")


def _parse_go_mod(path: Path) -> list[Package]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    out: list[Package] = []
    in_block = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("require ("):
            in_block = True
            continue
        if in_block and stripped == ")":
            in_block = False
            continue
        if stripped.startswith("require ") and "(" not in stripped:
            stripped = stripped[len("require ") :]
        elif not in_block:
            continue
        match = _GO_REQUIRE.match(stripped)
        if match:
            out.append(
                Package(match.group("name"), match.group("version"), "Go", path.name)
            )
    return out


def _parse_pnpm_lock(path: Path) -> list[Package]:
    """``pnpm-lock.yaml`` -- only the ``/name/version`` keys are needed."""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []

    out: list[Package] = []
    entry = re.compile(r"^\s{2,}/?(?P<name>(?:@[^/\s]+/)?[^/\s@]+)/(?P<version>[^:\s]+):?\s*$")
    for line in lines:
        match = entry.match(line)
        if match:
            out.append(
                Package(match.group("name"), match.group("version"), "npm", path.name)
            )
    return out


PARSERS = {
    "npm": _parse_package_lock,
    "yarn": _parse_yarn_lock,
    "pnpm": _parse_pnpm_lock,
    "poetry": _parse_poetry_lock,
    "pipfile": _parse_pipfile_lock,
    "requirements": _parse_requirements,
    "gomod": _parse_go_mod,
}


def discover_packages(root: Path, max_packages: int = MAX_PACKAGES) -> list[Package]:
    """Find and parse every supported lockfile under `root`.

    ``node_modules`` and virtualenvs are skipped: their lockfiles describe
    transitive installs, not what the project declares.
    """
    skip = {"node_modules", ".git", ".venv", "venv", "__pycache__", ".next", "dist", "build"}
    packages: list[Package] = []
    seen: set[tuple[str, str, str]] = set()

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in skip for part in path.relative_to(root).parts):
            continue
        parser_key = LOCKFILES.get(path.name)
        if not parser_key:
            continue
        for package in PARSERS[parser_key](path):
            key = (package.name, package.version, package.ecosystem)
            if key in seen:
                continue
            seen.add(key)
            packages.append(package)
            if len(packages) >= max_packages:
                return packages
    return packages


# --- OSV lookup -----------------------------------------------------------


def _severity_from_osv(vuln: dict) -> str:
    """Map an OSV record onto the dashboard's four buckets.

    OSV exposes severity as a CVSS vector/score in ``severity`` and sometimes
    as a database-specific label in ``database_specific.severity``. Prefer the
    label, fall back to the CVSS base score, and default to High: an advisory
    with no scoring is not something to quietly downgrade.
    """
    label = (vuln.get("database_specific") or {}).get("severity")
    if isinstance(label, str):
        mapping = {
            "CRITICAL": "Critical",
            "HIGH": "High",
            "MODERATE": "Medium",
            "MEDIUM": "Medium",
            "LOW": "Low",
        }
        if label.upper() in mapping:
            return mapping[label.upper()]

    for entry in vuln.get("severity") or []:
        score = entry.get("score") or ""
        # CVSS v3/v4 vectors carry the base score after the prefix.
        match = re.search(r"(\d+\.\d+)$", score)
        if match:
            value = float(match.group(1))
            if value >= 9.0:
                return "Critical"
            if value >= 7.0:
                return "High"
            if value >= 4.0:
                return "Medium"
            return "Low"
    return "High"


def _fixed_versions(vuln: dict, package: Package) -> list[str]:
    """Versions that resolve the advisory, from the affected ranges."""
    out: list[str] = []
    for affected in vuln.get("affected") or []:
        pkg = affected.get("package") or {}
        if pkg.get("name") and pkg["name"].lower() != package.name.lower():
            continue
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                fixed = event.get("fixed")
                if fixed and fixed not in out:
                    out.append(fixed)
    return out


def _fetch_vuln_detail(vuln_id: str, timeout: int = REQUEST_TIMEOUT) -> dict:
    """Fetch one advisory's full record (severity, summary, fixed versions)."""
    request = urllib.request.Request(
        OSV_VULN_URL.format(vuln_id=vuln_id), method="GET"
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def query_osv(packages: list[Package], timeout: int = REQUEST_TIMEOUT) -> list[DependencyFinding]:
    """Ask OSV about each package. Raises OSError/URLError on network failure."""
    if not packages:
        return []

    queries = [
        {"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version}
        for p in packages
    ]
    body = json.dumps({"queries": queries}).encode("utf-8")
    request = urllib.request.Request(
        OSV_BATCH_URL,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.loads(response.read().decode("utf-8"))

    # Hydrate each distinct advisory once. A failed detail fetch degrades that
    # one finding to the batch stub rather than losing the whole scan.
    detail_cache: dict[str, dict] = {}
    for result in payload.get("results") or []:
        for stub in (result or {}).get("vulns") or []:
            vuln_id = stub.get("id")
            if not vuln_id or vuln_id in detail_cache:
                continue
            if len(detail_cache) >= MAX_HYDRATIONS:
                break
            try:
                detail_cache[vuln_id] = _fetch_vuln_detail(vuln_id, timeout=timeout)
            except (urllib.error.URLError, OSError, json.JSONDecodeError, TimeoutError):
                detail_cache[vuln_id] = stub

    findings: list[DependencyFinding] = []
    results = payload.get("results") or []
    for package, result in zip(packages, results):
        for stub in (result or {}).get("vulns") or []:
            vuln_id = stub.get("id") or "OSV-UNKNOWN"
            vuln = detail_cache.get(vuln_id, stub)
            references = [
                {"title": ref.get("type", "reference"), "url": ref["url"]}
                for ref in (vuln.get("references") or [])
                if ref.get("url")
            ][:5]
            findings.append(
                DependencyFinding(
                    package=package.name,
                    version=package.version,
                    ecosystem=package.ecosystem,
                    source=package.source,
                    vuln_id=vuln_id,
                    summary=(vuln.get("summary") or "").strip(),
                    severity=_severity_from_osv(vuln),
                    fixed_versions=_fixed_versions(vuln, package),
                    references=references,
                )
            )
    return findings


def merge_into_payload(payload: dict, findings: list[dict]) -> dict:
    """Add dependency findings to a scan payload, in place.

    Reuses the dashboard's existing grouping so the frontend needs no changes:
    the A06 group either already exists (Semgrep found something there) or is
    created here. Group order is re-sorted most-severe-first to match what
    ``enrich`` produces.
    """
    if not findings:
        return payload

    category = "A06:2021-Vulnerable and Outdated Components"
    group = next(
        (g for g in payload.get("groups", []) if g.get("category") == category),
        None,
    )
    if group is None:
        group = {
            "category": category,
            "title": "A06: Vulnerable and Outdated Components",
            "findings": [],
        }
        payload.setdefault("groups", []).append(group)

    group["findings"].extend(findings)
    payload["total_findings"] = payload.get("total_findings", 0) + len(findings)
    counts = payload.setdefault(
        "severity_counts", {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    )
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1

    rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    payload["groups"].sort(
        key=lambda g: min(
            (rank.get(f.get("severity"), 9) for f in g.get("findings", [])), default=9
        )
    )
    return payload


def scan_dependencies(root: Path, timeout: int = REQUEST_TIMEOUT) -> tuple[list[dict], dict]:
    """Scan a tree's lockfiles and return (findings, meta).

    Never raises for network problems: the caller gets an empty finding list
    plus a ``warning`` in ``meta`` so the rest of the scan still succeeds.
    """
    packages = discover_packages(root)
    meta: dict = {
        "packages_checked": len(packages),
        "lockfiles": sorted({p.source for p in packages}),
        "warning": None,
    }
    if not packages:
        meta["warning"] = "No supported lockfile found; dependency scan skipped."
        return [], meta

    try:
        findings = query_osv(packages, timeout=timeout)
    except (urllib.error.URLError, OSError, json.JSONDecodeError, TimeoutError) as exc:
        meta["warning"] = f"Dependency scan unavailable (OSV lookup failed: {exc})."
        return [], meta

    meta["vulnerable_packages"] = len({f.package for f in findings})
    return [f.to_finding() for f in findings], meta
