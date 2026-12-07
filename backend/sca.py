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
import time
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
# advisory many times. The wall-clock budget matters more than the count: 120
# sequential fetches with a 20 s timeout could otherwise hold a scan slot for
# the better part of an hour.
MAX_HYDRATIONS = 120
HYDRATION_BUDGET_SECONDS = 45
DETAIL_TIMEOUT = 5

# Hard ceiling on packages queried per scan. A monorepo with 3,000 deps would
# otherwise make one scan into thousands of requests.
MAX_PACKAGES = 400

# Advisories only matter if they can actually be reached; OSV reports the
# fixed versions, which is what the remediation text points at.
REQUEST_TIMEOUT = 10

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


_GO_REQUIRE = re.compile(
    r"^(?P<name>[\w.\-/]+)\s+v(?P<version>[\w.\-+]+)(?:\s|$)"
)
_GO_BLOCK = re.compile(r"^(require|replace|exclude)\s*\(\s*(?://.*)?$")
_GO_SINGLE = re.compile(r"^(require|replace|exclude)\s+(.+)$")


def _go_without_comment(line: str) -> str:
    return re.split(r"\s+//", line, maxsplit=1)[0].strip()


def _go_directives(text: str):
    """Yield (keyword, body) for require/replace/exclude, block or single."""
    block: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        if block is not None:
            if line.startswith(")"):
                block = None
                continue
            body = _go_without_comment(line)
            if body:
                yield block, body
            continue

        block_match = _GO_BLOCK.match(line)
        if block_match:
            block = block_match.group(1)
            continue
        single_match = _GO_SINGLE.match(line)
        if single_match:
            body = _go_without_comment(single_match.group(2))
            if body:
                yield single_match.group(1), body


def _parse_go_mod(path: Path) -> list[Package]:
    """Parse ``go.mod`` require directives and apply exclude/replace rules.

    A plain ``require`` line is not always what the build uses: ``replace`` can
    point at a fork or a local directory, and ``exclude`` removes a version.
    Querying the original version would produce false positives (or false
    negatives) for both cases, so they are resolved before OSV sees anything.
    """
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    requires: list[tuple[str, str]] = []
    replacements: list[tuple[str, str | None, str, str | None, bool]] = []
    excludes: set[tuple[str, str]] = set()

    for directive, body in _go_directives(text):
        if directive == "require":
            match = _GO_REQUIRE.match(body)
            if match:
                requires.append((match.group("name"), match.group("version")))
        elif directive == "exclude":
            match = _GO_REQUIRE.match(body)
            if match:
                excludes.add((match.group("name"), match.group("version")))
        elif "=>" in body:
            old, new = body.split("=>", 1)
            old_parts = old.split()
            new_parts = new.split()
            if not old_parts or not new_parts:
                continue
            old_name = old_parts[0]
            old_version = old_parts[1] if len(old_parts) > 1 else None
            if old_version and old_version.startswith("v"):
                # Match the version form captured from require lines.
                old_version = old_version[1:]
            new_name = new_parts[0]
            new_version = new_parts[1] if len(new_parts) > 1 else None
            if new_version and new_version.startswith("v"):
                # Package versions are stored without the leading "v", same as
                # require lines, so OSV gets one consistent form.
                new_version = new_version[1:]
            # No version on the right-hand side means a local directory
            # replacement; its version is whatever is checked out locally.
            local = new_version is None
            replacements.append(
                (old_name, old_version, new_name, new_version, local)
            )

    out: list[Package] = []
    seen: set[tuple[str, str]] = set()
    for name, version in requires:
        if (name, version) in excludes:
            continue
        replacement = next(
            (
                rule
                for rule in reversed(replacements)
                if rule[0] == name
                and (rule[1] is None or rule[1] == version)
            ),
            None,
        )
        if replacement is not None:
            _, _, replacement_name, replacement_version, local = replacement
            if local:
                continue
            name = replacement_name
            version = replacement_version or version
        key = (name, version)
        if key in seen:
            continue
        seen.add(key)
        out.append(Package(name, version, "Go", path.name))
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


_SEVERITY_LABELS = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MODERATE": "Medium",
    "MEDIUM": "Medium",
    "LOW": "Low",
}


def _round_up(value: float) -> float:
    """CVSS v3's round-up rule: smallest one-decimal number >= value."""
    scaled = int(value * 100000 + 0.5)
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (scaled // 10000 + 1) / 10.0


def _vector_metrics(score: str) -> dict[str, str]:
    parts = score.strip().split("/")
    if parts and parts[0].upper().startswith("CVSS:"):
        parts = parts[1:]
    metrics: dict[str, str] = {}
    for part in parts:
        if ":" not in part:
            continue
        name, value = part.split(":", 1)
        metrics[name.strip().upper()] = value.strip().upper()
    return metrics


def _cvss3_base_score(score: str) -> float | None:
    """Compute a CVSS v3.x base score from its vector.

    OSV stores the vector, not the numeric score, so extracting the last
    decimal in the string (the old behaviour) never worked for real records.
    """
    metrics = _vector_metrics(score)
    scope_changed = metrics.get("S") == "C"
    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}.get(metrics.get("AV", ""))
    ac = {"L": 0.77, "H": 0.44}.get(metrics.get("AC", ""))
    ui = {"N": 0.85, "R": 0.62}.get(metrics.get("UI", ""))
    pr = (
        {"N": 0.85, "L": 0.68, "H": 0.5}
        if scope_changed
        else {"N": 0.85, "L": 0.62, "H": 0.27}
    ).get(metrics.get("PR", ""))
    cia = {"H": 0.56, "L": 0.22, "N": 0.0}
    confidentiality = cia.get(metrics.get("C", ""))
    integrity = cia.get(metrics.get("I", ""))
    availability = cia.get(metrics.get("A", ""))
    if metrics.get("S") not in ("U", "C") or None in (
        av,
        ac,
        pr,
        ui,
        confidentiality,
        integrity,
        availability,
    ):
        return None

    isc_base = 1 - (
        (1 - confidentiality) * (1 - integrity) * (1 - availability)
    )
    if scope_changed:
        impact = 7.52 * (isc_base - 0.029) - 3.25 * (isc_base - 0.02) ** 15
    else:
        impact = 6.42 * isc_base
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope_changed:
        return _round_up(min(1.08 * (impact + exploitability), 10))
    return _round_up(min(impact + exploitability, 10))


def _cvss2_base_score(score: str) -> float | None:
    """Compute a CVSS v2 base score for advisories that still use it."""
    metrics = _vector_metrics(score)
    av = {"L": 0.395, "A": 0.646, "N": 1.0}.get(metrics.get("AV", ""))
    ac = {"H": 0.35, "M": 0.61, "L": 0.71}.get(metrics.get("AC", ""))
    authentication = {"M": 0.45, "S": 0.56, "N": 0.704}.get(
        metrics.get("AU", "")
    )
    cia = {"N": 0.0, "P": 0.275, "C": 0.66}
    confidentiality = cia.get(metrics.get("C", ""))
    integrity = cia.get(metrics.get("I", ""))
    availability = cia.get(metrics.get("A", ""))
    if None in (
        av,
        ac,
        authentication,
        confidentiality,
        integrity,
        availability,
    ):
        return None

    impact = 10.41 * (
        1 - (1 - confidentiality) * (1 - integrity) * (1 - availability)
    )
    exploitability = 20 * av * ac * authentication
    f_impact = 0.0 if impact == 0 else 1.176
    base = ((0.6 * impact) + (0.4 * exploitability) - 1.5) * f_impact
    # CVSS v2 rounds to the nearest tenth rather than rounding up.
    return max(0.0, min(10.0, int(base * 10 + 0.5) / 10))


def _cvss_base_score(entry: dict) -> float | None:
    score = entry.get("score")
    if isinstance(score, (int, float)) and not isinstance(score, bool):
        value = float(score)
        return value if 0.0 <= value <= 10.0 else None
    if not isinstance(score, str) or not score.strip():
        return None
    text = score.strip()
    try:
        value = float(text)
    except ValueError:
        value = None
    if value is not None:
        return value if 0.0 <= value <= 10.0 else None

    upper = text.upper()
    cvss_type = str(entry.get("type") or "").upper()
    if "CVSS_V4" in cvss_type or upper.startswith("CVSS:4"):
        # v4's macrovector scoring table is substantially larger; leave it
        # unscored here and let the label/default path handle it.
        return None
    if "CVSS_V2" in cvss_type or "AU:" in upper:
        return _cvss2_base_score(text)
    if (
        "CVSS_V3" in cvss_type
        or upper.startswith("CVSS:3")
        or "AV:" in upper
    ):
        return _cvss3_base_score(text)
    return None


def _score_to_severity(value: float) -> str:
    if value >= 9.0:
        return "Critical"
    if value >= 7.0:
        return "High"
    if value >= 4.0:
        return "Medium"
    return "Low"


def _label_severity(vuln: dict) -> str | None:
    for source in (vuln, *(vuln.get("affected") or [])):
        if not isinstance(source, dict):
            continue
        for key in ("database_specific", "ecosystem_specific"):
            details = source.get(key)
            if not isinstance(details, dict):
                continue
            label = details.get("severity")
            if isinstance(label, str):
                mapped = _SEVERITY_LABELS.get(label.strip().upper())
                if mapped:
                    return mapped
    return None


def _severity_from_osv(vuln: dict) -> str:
    """Map an OSV record onto the dashboard's four buckets.

    OSV exposes severity as a database-specific label and/or a CVSS vector.
    Prefer the label, then compute the CVSS base score from the vector, and
    default to High: an advisory with no usable scoring is not something to
    quietly downgrade.
    """
    label = _label_severity(vuln)
    if label:
        return label

    for entry in vuln.get("severity") or []:
        if not isinstance(entry, dict):
            continue
        value = _cvss_base_score(entry)
        if value is not None:
            return _score_to_severity(value)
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


def _fetch_vuln_detail(vuln_id: str, timeout: float = DETAIL_TIMEOUT) -> dict:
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

    # Hydrate each distinct advisory once, within an overall wall-clock budget.
    # A failed or skipped detail fetch degrades that one finding to the batch
    # stub rather than losing the whole scan or holding the slot indefinitely.
    detail_cache: dict[str, dict] = {}
    deadline = time.monotonic() + HYDRATION_BUDGET_SECONDS
    for result in payload.get("results") or []:
        for stub in (result or {}).get("vulns") or []:
            vuln_id = stub.get("id")
            if not vuln_id or vuln_id in detail_cache:
                continue
            if len(detail_cache) >= MAX_HYDRATIONS:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                detail_cache[vuln_id] = _fetch_vuln_detail(
                    vuln_id, timeout=max(1, min(DETAIL_TIMEOUT, remaining))
                )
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
