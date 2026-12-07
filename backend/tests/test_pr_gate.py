"""Tests for the pull-request gate.

The gate's whole value is that pre-existing findings do not block a PR. These
tests pin that: only findings the backend marked ``is_new`` can fail a build.
"""

import json

import pytest

from pr_gate import (
    DEFAULT_FAIL_ON,
    _normalize_threshold,
    evaluate,
    main,
    to_markdown,
)


def finding(severity: str, rule: str = "rule.x", line: int = 10, is_new=None) -> dict:
    item = {
        "id": f"{rule}:app.py:{line}",
        "rule_id": rule,
        "message": "m",
        "file": "app.py",
        "start_line": line,
        "end_line": line,
        "code_snippet": "x",
        "severity": severity,
        "owasp_category": "A03:2021-Injection",
        "suggested_fix": None,
    }
    if is_new is not None:
        item["is_new"] = is_new
    return item


def payload(findings: list[dict], baseline: dict | None = None) -> dict:
    return {
        "scan_id": "s1",
        "total_findings": len(findings),
        "severity_counts": {},
        "errors": [],
        "groups": [{"category": "A03:2021-Injection", "title": "t", "findings": findings}],
        "baseline": baseline,
    }


def baseline_with(new: int = 0, fixed: int = 0, unchanged: int = 0) -> dict:
    return {
        "previous_scan_id": "s0",
        "previous_created_at": 1.0,
        "new": [],
        "fixed": [],
        "unchanged": unchanged,
        "counts": {"new": new, "fixed": fixed, "unchanged": unchanged},
    }


# --- the core promise -----------------------------------------------------


def test_first_scan_never_fails_the_build() -> None:
    """No baseline means every finding is pre-existing by definition."""
    result = evaluate(payload([finding("Critical"), finding("High")]))
    assert result.passed
    assert not result.has_baseline
    assert "baseline" in result.summary_line().lower()


def test_preexisting_findings_do_not_block() -> None:
    """The whole point: old debt must not fail a PR."""
    findings = [finding("Critical", is_new=False), finding("High", is_new=False)]
    result = evaluate(payload(findings, baseline_with(unchanged=2)))
    assert result.passed
    assert result.blocking == []


def test_new_critical_blocks() -> None:
    findings = [finding("Critical", is_new=True)]
    result = evaluate(payload(findings, baseline_with(new=1)))
    assert not result.passed
    assert len(result.blocking) == 1


def test_new_low_does_not_block_by_default() -> None:
    findings = [finding("Low", is_new=True)]
    result = evaluate(payload(findings, baseline_with(new=1)))
    assert result.passed
    assert len(result.new_findings) == 1


def test_threshold_is_configurable() -> None:
    findings = [finding("Medium", is_new=True)]
    assert evaluate(payload(findings, baseline_with(new=1))).passed
    strict = evaluate(payload(findings, baseline_with(new=1)), ("Critical", "High", "Medium"))
    assert not strict.passed


def test_only_critical_threshold_lets_high_through() -> None:
    findings = [finding("High", is_new=True)]
    result = evaluate(payload(findings, baseline_with(new=1)), ("Critical",))
    assert result.passed


def test_falls_back_to_baseline_new_list() -> None:
    """When per-finding flags are absent, the baseline's list still gates."""
    baseline = baseline_with(new=1)
    baseline["new"] = [
        {"rule_id": "rule.x", "file": "app.py", "start_line": 10, "severity": "Critical"}
    ]
    result = evaluate(payload([finding("Critical")], baseline))
    assert not result.passed
    assert len(result.blocking) == 1


def test_counts_are_reported() -> None:
    findings = [finding("Critical", is_new=True)]
    result = evaluate(payload(findings, baseline_with(new=1, fixed=4, unchanged=9)))
    assert result.fixed_count == 4
    assert result.unchanged_count == 9


# --- thresholds -----------------------------------------------------------


def test_threshold_parsing_tolerates_case_and_spaces() -> None:
    assert _normalize_threshold(["critical, HIGH "]) == ("Critical", "High")


def test_threshold_rejects_unknown_severity() -> None:
    with pytest.raises(ValueError):
        _normalize_threshold(["catastrophic"])


def test_default_threshold() -> None:
    assert DEFAULT_FAIL_ON == ("Critical", "High")


# --- rendering ------------------------------------------------------------


def test_markdown_lists_blocking_findings() -> None:
    findings = [finding("Critical", rule="python.sqli", line=42, is_new=True)]
    markdown = to_markdown(evaluate(payload(findings, baseline_with(new=1))))
    assert "❌" in markdown
    assert "python.sqli" in markdown
    assert "app.py:42" in markdown


def test_markdown_passes_cleanly() -> None:
    markdown = to_markdown(evaluate(payload([], baseline_with())))
    assert "✅" in markdown


# --- CLI ------------------------------------------------------------------


def test_cli_exit_code_fails_on_new_critical(tmp_path, capsys) -> None:
    report = tmp_path / "scan.json"
    report.write_text(
        json.dumps(payload([finding("Critical", is_new=True)], baseline_with(new=1))),
        encoding="utf-8",
    )
    assert main([str(report)]) == 1


def test_cli_exit_code_passes_on_clean(tmp_path) -> None:
    report = tmp_path / "scan.json"
    report.write_text(json.dumps(payload([], baseline_with())), encoding="utf-8")
    assert main([str(report)]) == 0


def test_cli_writes_markdown_and_json(tmp_path) -> None:
    report = tmp_path / "scan.json"
    report.write_text(
        json.dumps(payload([finding("Critical", is_new=True)], baseline_with(new=1))),
        encoding="utf-8",
    )
    md = tmp_path / "out.md"
    js = tmp_path / "out.json"
    main([str(report), "--markdown", str(md), "--json", str(js)])
    assert "SAST gate" in md.read_text(encoding="utf-8")
    data = json.loads(js.read_text(encoding="utf-8"))
    assert data["passed"] is False
    assert data["blocking"] == 1


def test_cli_returns_2_on_unreadable_report(tmp_path) -> None:
    assert main([str(tmp_path / "missing.json")]) == 2


def test_cli_returns_2_on_bad_threshold(tmp_path) -> None:
    report = tmp_path / "scan.json"
    report.write_text(json.dumps(payload([])), encoding="utf-8")
    assert main([str(report), "--fail-on", "nonsense"]) == 2


def test_malformed_legacy_payload_does_not_crash() -> None:
    result = evaluate(
        {
            "total_findings": 2,
            "groups": {"not": "a list"},
            "baseline": {"counts": [], "new": "not a list"},
        }
    )
    assert result.passed
    assert result.new_findings == []
    # A baseline value from an older shape must not be mistaken for a dict.
    assert evaluate({"groups": [], "baseline": "old"}).passed
