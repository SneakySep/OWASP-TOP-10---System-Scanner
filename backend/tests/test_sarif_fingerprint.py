"""Regression tests for SARIF result fingerprints.

GitHub code scanning uses ``partialFingerprints`` to decide whether a result
is the same one it saw last run. The fingerprint used to be the finding id,
which embeds the line number, so every finding looked new as soon as code
above it shifted. These tests pin the stable behaviour.
"""

from reports import to_sarif


def payload(line: int, snippet: str = 'q = "SELECT" + x') -> dict:
    return {
        "scan_id": "scan-1",
        "total_findings": 1,
        "groups": [
            {
                "category": "A03:2021-Injection",
                "title": "A03: Injection",
                "findings": [
                    {
                        "id": f"python.sqli:app.py:{line}",
                        "rule_id": "python.sqli",
                        "message": "SQL injection",
                        "file": "app.py",
                        "start_line": line,
                        "end_line": line,
                        "code_snippet": snippet,
                        "severity": "High",
                        "owasp_category": "A03:2021-Injection",
                        "suggested_fix": None,
                    }
                ],
            }
        ],
    }


def fingerprint(payload_dict: dict) -> str:
    result = to_sarif(payload_dict)["runs"][0]["results"][0]
    return result["partialFingerprints"]["primaryLocationLineHash"]


def test_fingerprint_is_stable_when_the_line_shifts() -> None:
    """The same finding moved down the file is still the same finding."""
    assert fingerprint(payload(42)) == fingerprint(payload(45))


def test_fingerprint_ignores_whitespace_only_edits() -> None:
    assert fingerprint(payload(42)) == fingerprint(payload(42, 'q =  "SELECT"   + x'))


def test_fingerprint_changes_when_the_code_changes() -> None:
    assert fingerprint(payload(42)) != fingerprint(payload(42, 'q = "SELECT" + y'))


def test_fingerprint_is_a_hash_not_the_finding_id() -> None:
    """Guard against a regression to the id/line-based value."""
    value = fingerprint(payload(42))
    assert value != "python.sqli:app.py:42"
    assert len(value) == 32
    assert all(c in "0123456789abcdef" for c in value)
