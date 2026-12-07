"""CI entry point: scan a checked-out repository and write the reports.

Kept as a real module rather than an inline heredoc in the workflow so it can
be tested, read and debugged like the rest of the code. It deliberately drives
the same ``/api/scan`` code path the dashboard uses, so the baseline logic that
decides what counts as "new" is identical in CI and in the UI.

Outputs (in the current working directory):
    scan.json    the enriched dashboard payload
    scan.sarif   SARIF 2.1.0, for GitHub code scanning

Exit codes: ``0`` scanned, ``2`` the scan could not be completed.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
import zipfile
from pathlib import Path

from reports import to_sarif

# Directories that are never source and would only slow the scan down.
#
# `test-fixtures` holds a deliberately vulnerable sample and its fixed twin.
# Scanning them would post the planted vulnerabilities to code scanning as if
# they were the project's own, so they are excluded from the repo's self-scan;
# they are exercised by the test suite instead.
SKIP_DIRS = {
    ".git", "node_modules", ".next", "__pycache__", ".venv", "venv",
    "dist", "build", ".sast-cache", ".pytest_cache", ".perch", ".freebuff",
    "coverage", ".mypy_cache", ".ruff_cache", "test-fixtures",
}

# Matches the backend's per-file autofix ceiling; larger files are skipped.
MAX_FILE_BYTES = 1_000_000


def pack_repository(root: Path) -> tuple[bytes, int]:
    """Zip a checkout in memory, preserving relative paths.

    Returns the archive bytes and how many files went in. The archive is built
    in memory so the scan sees exactly what an upload would see, without
    writing a temporary file into the user's tree.
    """
    buffer = io.BytesIO()
    count = 0
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            relative = path.relative_to(root)
            if any(part in SKIP_DIRS for part in relative.parts):
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            archive.write(path, relative.as_posix())
            count += 1
    return buffer.getvalue(), count


def scan(root: Path, ruleset: str, label: str, target: str = "") -> dict:
    """Run the real scan endpoint against `root` and return the JSON payload.

    ``target`` is the stable history identity for this repository. Passing it
    keeps baselines comparable when a pull request adds or deletes a file; the
    default path-set fingerprint would otherwise treat that as a new project.
    """
    from fastapi.testclient import TestClient

    import main

    archive, count = pack_repository(root)
    print(f"packed {count} file(s) from {root}")
    if count == 0:
        raise RuntimeError("no scannable files found; check the checkout path")

    client = TestClient(main.app)
    response = client.post(
        "/api/scan",
        files={"file": ("repo.zip", archive, "application/zip")},
        data={"ruleset": ruleset, "label": label, "target": target},
    )
    if response.status_code != 200:
        raise RuntimeError(
            f"scan failed with HTTP {response.status_code}: {response.text[:400]}"
        )
    return response.json()


def main_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan a checkout for CI.")
    parser.add_argument(
        "--root",
        default=os.environ.get("GITHUB_WORKSPACE") or os.getcwd(),
        help="Repository root to scan (default: $GITHUB_WORKSPACE or cwd).",
    )
    parser.add_argument(
        "--ruleset",
        default=os.environ.get("RULESET", "p/owasp-top-ten"),
        help="Semgrep ruleset to use.",
    )
    parser.add_argument("--label", default="", help="Label for the scan history row.")
    parser.add_argument(
        "--target",
        default=os.environ.get("GITHUB_REPOSITORY", ""),
        help=(
            "Stable history identity (default: $GITHUB_REPOSITORY). "
            "Keeps the baseline chain when files are added or deleted."
        ),
    )
    parser.add_argument("--json-out", default="scan.json")
    parser.add_argument("--sarif-out", default="scan.sarif")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    label = args.label or f"ci-{os.environ.get('GITHUB_SHA', 'local')[:8]}"
    target = args.target.strip() or f"ci:{root}"

    try:
        payload = scan(root, args.ruleset, label, target)
        Path(args.json_out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"findings: {payload.get('total_findings', 0)}")

        # Build SARIF from the same payload instead of running Semgrep twice.
        # /api/scan uses this exact converter, so the log is identical while
        # the second scan (and its duplicate history row) disappears.
        sarif = json.dumps(to_sarif(payload), indent=2)
        Path(args.sarif_out).write_text(sarif, encoding="utf-8")
        print(f"wrote {args.json_out} and {args.sarif_out}")
    except Exception as exc:  # noqa: BLE001 - reported as a CI infrastructure error
        print(f"CI scan failed: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main_cli())
