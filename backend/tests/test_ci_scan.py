"""CI entry point: one scan per run, SARIF derived from its payload."""

import io
import json
import zipfile

import ci_scan


def payload() -> dict:
    return {
        "scan_id": "s1",
        "total_findings": 1,
        "severity_counts": {"Critical": 1, "High": 0, "Medium": 0, "Low": 0},
        "errors": [],
        "groups": [
            {
                "category": "A03:2021-Injection",
                "title": "A03: Injection",
                "findings": [
                    {
                        "id": "rule.a:app.py:1",
                        "rule_id": "rule.a",
                        "message": "flagged",
                        "file": "app.py",
                        "start_line": 1,
                        "end_line": 1,
                        "code_snippet": "x = 1",
                        "severity": "Critical",
                        "owasp_category": "A03:2021-Injection",
                        "suggested_fix": None,
                    }
                ],
            }
        ],
    }


def test_cli_scans_once_and_renders_sarif_from_the_payload(tmp_path, monkeypatch):
    calls = []

    def fake_scan(root, ruleset, label, target):
        calls.append((root, ruleset, label, target))
        return payload()

    monkeypatch.setattr(ci_scan, "scan", fake_scan)
    json_out = tmp_path / "scan.json"
    sarif_out = tmp_path / "scan.sarif"

    code = ci_scan.main_cli(
        [
            "--root",
            str(tmp_path),
            "--target",
            "org/repo",
            "--json-out",
            str(json_out),
            "--sarif-out",
            str(sarif_out),
        ]
    )

    assert code == 0
    assert len(calls) == 1  # the old code ran Semgrep twice
    assert calls[0][3] == "org/repo"
    assert json.loads(json_out.read_text(encoding="utf-8"))["total_findings"] == 1
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 1


def test_cli_defaults_target_to_the_repository_slug(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_REPOSITORY", "org/repo")
    captured = {}

    def fake_scan(root, ruleset, label, target):
        captured["target"] = target
        return payload()

    monkeypatch.setattr(ci_scan, "scan", fake_scan)
    code = ci_scan.main_cli(
        [
            "--root",
            str(tmp_path),
            "--json-out",
            str(tmp_path / "scan.json"),
            "--sarif-out",
            str(tmp_path / "scan.sarif"),
        ]
    )

    assert code == 0
    assert captured["target"] == "org/repo"


def test_pack_repository_excludes_the_vulnerable_test_fixtures(tmp_path):
    """The repo's self-scan must not report its own planted vulnerabilities."""
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    fixtures = tmp_path / "test-fixtures" / "vulnerable-sample"
    fixtures.mkdir(parents=True)
    (fixtures / "vulnerable_app.py").write_text("eval(user_input)\n", encoding="utf-8")

    archive, count = ci_scan.pack_repository(tmp_path)

    assert count == 1
    with zipfile.ZipFile(io.BytesIO(archive)) as opened:
        assert opened.namelist() == ["app.py"]
