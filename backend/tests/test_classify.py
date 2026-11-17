"""Regression tests for the OWASP classifier.

The classifier used to build a haystack from ``rule_id + message`` and return
the first regex that matched. Because every Semgrep rule id contains
``.security.`` and many contain ``.audit.``, the A09 pattern (``log|monitor|
audit``) and the A03 pattern (``inject|...|template``) claimed findings that
belonged to other categories. These tests pin the corrected behaviour.
"""

import pytest

from main import classify_owasp


@pytest.mark.parametrize(
    "rule_id, message, expected",
    [
        # A08: deserialization used to be swallowed by A03's "deserial".
        ("python.lang.security.deserialization.pickle.avoid-pickle", "Avoid using pickle", "A08"),
        ("python.lang.security.deserialization.avoid-yaml-load", "yaml.load is unsafe", "A08"),
        # A09: used to be swallowed by the ".audit." namespace segment.
        ("python.django.security.audit.avoid-mark-safe", "Mark safe bypasses escaping", "A03"),
        # A01: open redirect used to land in A03.
        ("javascript.express.security.audit.express-open-redirect", "Open redirect", "A01"),
        ("javascript.express.security.audit.express-res-sendfile", "path traversal in sendfile", "A01"),
        ("python.django.security.audit.csrf-exempt", "CSRF exempt view", "A01"),
        # The unambiguous families that already worked must keep working.
        ("python.flask.security.audit.debug-enabled.debug-enabled", "Flask debug mode enabled", "A05"),
        ("generic.secrets.security.detected-generic-api-key", "Hardcoded secret", "A02"),
        ("python.lang.security.audit.insecure-hash-algorithms-md5", "MD5 used", "A02"),
        ("python.lang.security.audit.insecure-transport", "Insecure TLS version", "A02"),
        ("python.jwt.security.jwt-hardcode", "Hardcoded JWT secret", "A02"),
        ("generic.ci.security.use-frozen-lockfile", "Dependency not pinned", "A06"),
        ("python.requests.security.no-timeout", "SSRF via requests without timeout", "A10"),
        ("python.lang.security.audit.logging-sensitive-data", "Sensitive data logged", "A09"),
        # A03 families.
        ("python.flask.security.injection.tainted-sql-string", "SQL injection", "A03"),
        ("python.lang.security.audit.subprocess-shell-true", "subprocess with shell=True", "A03"),
        ("python.lang.security.audit.formatted-sql-query", "SQL built with format", "A03"),
        ("javascript.express.security.audit.xss.direct-response-write", "XSS unescaped output", "A03"),
        ("python.lang.security.audit.dangerous-system-call", "os.system call", "A03"),
        ("python.lang.security.audit.eval-detected", "eval on user input", "A03"),
    ],
)
def test_classifies_rule_ids(rule_id: str, message: str, expected: str) -> None:
    assert classify_owasp(rule_id, message).split(":")[0] == expected


def test_namespace_segments_do_not_decide_the_category() -> None:
    """`.security.` and `.audit.` must not steer the result on their own.

    A rule id that is nothing but namespace carries no category signal, so it
    must fall through to the documented default rather than matching A09.
    """
    assert classify_owasp("python.lang.security.audit", "").split(":")[0] != "A09"


def test_message_is_used_when_the_rule_id_is_uninformative() -> None:
    category = classify_owasp("generic.custom-rule", "SQL injection via string concat")
    assert category.split(":")[0] == "A03"


def test_unknown_finding_falls_back_to_misconfiguration() -> None:
    assert classify_owasp("generic.thing", "something odd").split(":")[0] == "A05"
