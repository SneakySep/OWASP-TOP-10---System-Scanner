"""Pull-request gate: fail a build only on *new* findings.

A scanner that reports "47 findings" on every pull request gets ignored within
a week. The backend already stores scan history and annotates each finding with
``is_new`` against the previous scan of the same target, so the useful signal
already exists -- this turns it into an exit code and a readable report.

Design notes:

* The gate is driven by ``baseline.counts.new`` and per-finding ``is_new``,
  never by ``total_findings``. Pre-existing debt must not block a PR.
* Severity thresholds are configurable so a team can start at ``critical``
  and ratchet down to ``medium`` as they pay the debt off.
* The report is written as both Markdown (for a PR comment) and JSON (for
  anything downstream), and the summary line is printed to stdout so it shows
  up in CI logs without any extra plumbing.

Usage::

    python pr_gate.py scan.json --fail-on critical,high
    python pr_gate.py scan.json --fail-on critical --markdown report.md

Exit codes: ``0`` pass, ``1`` new findings at or above the threshold,
``2`` the input could not be read.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

SEVERITIES = ("Critical", "High", "Medium", "Low")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}

# Findings at or above this rank are considered blocking when the caller does
# not specify a threshold.
DEFAULT_FAIL_ON = ("Critical", "High")


@dataclass
class GateResult:
    """Outcome of evaluating one scan report against the gate."""

    passed: bool
    new_findings: list[dict] = field(default_factory=list)
    blocking: list[dict] = field(default_factory=list)
    fixed_count: int = 0
    unchanged_count: int = 0
    total_findings: int = 0
    has_baseline: bool = False
    threshold: tuple[str, ...] = DEFAULT_FAIL_ON

    def summary_line(self) -> str:
        if not self.has_baseline:
            return (
                f"No previous scan of this target: {self.total_findings} finding(s) "
                "recorded as a new baseline. Nothing to compare yet."
            )
        blocking = len(self.blocking)
        if self.passed:
            return (
                f"PASS: {len(self.new_findings)} new finding(s), none at or above "
                f"{'/'.join(self.threshold)}. {self.fixed_count} fixed, "
                f"{self.unchanged_count} unchanged."
            )
        names = ", ".join(_describe(f) for f in self.blocking[:5])
        more = "" if blocking <= 5 else f" (+{blocking - 5} more)"
        return (
            f"FAIL: {blocking} new finding(s) at or above "
            f"{'/'.join(self.threshold)}: {names}{more}"
        )


def _describe(finding: dict) -> str:
    location = finding.get("file") or "unknown"
    line = finding.get("start_line")
    where = f"{location}:{line}" if line else location
    return f"{finding.get('severity', '?')} {finding.get('rule_id', '?')} ({where})"


def _flatten(payload: dict) -> list[dict]:
    groups = payload.get("groups")
    if not isinstance(groups, list):
        return []
    findings: list[dict] = []
    for group in groups:
        if not isinstance(group, dict):
            continue
        items = group.get("findings")
        if isinstance(items, list):
            findings.extend(item for item in items if isinstance(item, dict))
    return findings


def _normalize_threshold(values: list[str] | tuple[str, ...] | None) -> tuple[str, ...]:
    """Parse a severity threshold list, tolerating case and whitespace."""
    if not values:
        return DEFAULT_FAIL_ON
    parsed: list[str] = []
    for raw in values:
        for piece in str(raw).split(","):
            name = piece.strip().capitalize()
            if not name:
                continue
            if name not in SEVERITY_RANK:
                raise ValueError(
                    f"Unknown severity {piece!r}. Choose from: {', '.join(SEVERITIES)}."
                )
            if name not in parsed:
                parsed.append(name)
    return tuple(sorted(parsed, key=SEVERITY_RANK.__getitem__)) or DEFAULT_FAIL_ON


def evaluate(payload: dict, fail_on: tuple[str, ...] = DEFAULT_FAIL_ON) -> GateResult:
    """Decide whether a scan payload should fail the build.

    Only findings the backend marked ``is_new`` are candidates. A payload with
    no ``baseline`` is the first scan of a target: it establishes the baseline
    and never fails the build, because every finding in it is pre-existing by
    definition.
    """
    baseline = payload.get("baseline")
    if not isinstance(baseline, dict):
        baseline = None
    findings = _flatten(payload)
    result = GateResult(
        passed=True,
        total_findings=int(payload.get("total_findings") or len(findings)),
        threshold=fail_on,
        has_baseline=baseline is not None,
    )

    if baseline is None:
        return result

    counts = baseline.get("counts")
    if not isinstance(counts, dict):
        counts = {}
    result.fixed_count = int(counts.get("fixed") or 0)
    result.unchanged_count = int(counts.get("unchanged") or 0)

    # Prefer the per-finding flags (they carry severity and location); fall
    # back to the baseline's own new-findings list if the groups were pruned.
    new_findings = [f for f in findings if f.get("is_new")]
    baseline_new = baseline.get("new")
    if not new_findings and isinstance(baseline_new, list):
        new_findings = [f for f in baseline_new if isinstance(f, dict)]

    result.new_findings = new_findings
    # Exact set membership, not a rank cutoff: a threshold like
    # (Critical, Low) is legitimate and a contiguous-range test would get it
    # wrong.
    blocking_severities = set(fail_on)
    result.blocking = [
        f for f in new_findings if f.get("severity") in blocking_severities
    ]
    result.passed = not result.blocking
    return result


def to_markdown(result: GateResult, title: str = "SAST gate") -> str:
    """Render the result as a PR-comment-friendly Markdown report."""
    icon = "✅" if result.passed else "❌"
    lines = [f"## {icon} {title}", "", result.summary_line(), ""]

    if not result.has_baseline:
        lines.append(
            "This is the first scan of this target, so it is being recorded as "
            "the baseline. Future pull requests will be compared against it."
        )
        return "\n".join(lines) + "\n"

    if result.blocking:
        lines.append(f"### Blocking ({len(result.blocking)})")
        lines.append("")
        lines.append("| Severity | Rule | Location |")
        lines.append("| --- | --- | --- |")
        for finding in result.blocking:
            location = finding.get("file") or "unknown"
            line = finding.get("start_line")
            where = f"`{location}:{line}`" if line else f"`{location}`"
            lines.append(
                f"| {finding.get('severity', '?')} | `{finding.get('rule_id', '?')}` "
                f"| {where} |"
            )
        lines.append("")

    others = [f for f in result.new_findings if f not in result.blocking]
    if others:
        lines.append(f"### New but below the threshold ({len(others)})")
        lines.append("")
        for finding in others:
            lines.append(f"- {_describe(finding)}")
        lines.append("")

    if not result.new_findings:
        lines.append("No new findings in this change.")
        lines.append("")

    lines.append(
        f"_{result.fixed_count} finding(s) fixed, "
        f"{result.unchanged_count} pre-existing unchanged._"
    )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail a build only on new SAST findings."
    )
    parser.add_argument("report", help="Path to a /api/scan JSON payload.")
    parser.add_argument(
        "--fail-on",
        default=",".join(DEFAULT_FAIL_ON),
        help=(
            "Comma-separated severities that block the build "
            f"(default: {','.join(DEFAULT_FAIL_ON)})."
        ),
    )
    parser.add_argument("--markdown", help="Write a Markdown report to this path.")
    parser.add_argument("--json", help="Write the gate result as JSON to this path.")
    parser.add_argument("--title", default="SAST gate", help="Report title.")
    args = parser.parse_args(argv)

    try:
        payload = json.loads(Path(args.report).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Could not read scan report {args.report}: {exc}", file=sys.stderr)
        return 2

    try:
        threshold = _normalize_threshold([args.fail_on])
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    result = evaluate(payload, threshold)
    print(result.summary_line())

    if args.markdown:
        Path(args.markdown).write_text(
            to_markdown(result, args.title), encoding="utf-8"
        )
    if args.json:
        Path(args.json).write_text(
            json.dumps(
                {
                    "passed": result.passed,
                    "threshold": list(result.threshold),
                    "new": len(result.new_findings),
                    "blocking": len(result.blocking),
                    "fixed": result.fixed_count,
                    "unchanged": result.unchanged_count,
                    "has_baseline": result.has_baseline,
                    "findings": result.blocking,
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    return 0 if result.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
