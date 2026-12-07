"""Tests for dependency scanning (OWASP A06).

Lockfile parsing and severity mapping are tested offline. The OSV network
calls are exercised against a stubbed transport so the suite stays hermetic.
"""

import json
import urllib.error

import pytest

import sca
from sca import (
    DependencyFinding,
    Package,
    _fixed_versions,
    _parse_go_mod,
    _parse_package_lock,
    _parse_pipfile_lock,
    _parse_poetry_lock,
    _parse_requirements,
    _parse_yarn_lock,
    _severity_from_osv,
    discover_packages,
    merge_into_payload,
    scan_dependencies,
)


# --- lockfile parsing -----------------------------------------------------


def test_parses_package_lock_v3(tmp_path) -> None:
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "root", "version": "1.0.0"},
                    "node_modules/lodash": {"version": "4.17.15"},
                    "node_modules/@scope/pkg": {"version": "2.0.0"},
                },
            }
        ),
        encoding="utf-8",
    )
    packages = _parse_package_lock(tmp_path / "package-lock.json")
    names = {p.name: p.version for p in packages}
    assert names == {"lodash": "4.17.15", "@scope/pkg": "2.0.0"}
    assert all(p.ecosystem == "npm" for p in packages)


def test_parses_package_lock_v1(tmp_path) -> None:
    (tmp_path / "package-lock.json").write_text(
        json.dumps({"lockfileVersion": 1, "dependencies": {"lodash": {"version": "4.17.15"}}}),
        encoding="utf-8",
    )
    packages = _parse_package_lock(tmp_path / "package-lock.json")
    assert [(p.name, p.version) for p in packages] == [("lodash", "4.17.15")]


def test_parses_yarn_lock(tmp_path) -> None:
    (tmp_path / "yarn.lock").write_text(
        'lodash@^4.17.0:\n  version "4.17.15"\n  resolved "https://..."\n',
        encoding="utf-8",
    )
    packages = _parse_yarn_lock(tmp_path / "yarn.lock")
    assert [(p.name, p.version) for p in packages] == [("lodash", "4.17.15")]


def test_parses_poetry_lock(tmp_path) -> None:
    (tmp_path / "poetry.lock").write_text(
        '[[package]]\nname = "requests"\nversion = "2.19.0"\n',
        encoding="utf-8",
    )
    packages = _parse_poetry_lock(tmp_path / "poetry.lock")
    assert [(p.name, p.version, p.ecosystem) for p in packages] == [
        ("requests", "2.19.0", "PyPI")
    ]


def test_parses_pipfile_lock(tmp_path) -> None:
    (tmp_path / "Pipfile.lock").write_text(
        json.dumps({"default": {"requests": {"version": "==2.19.0"}}}),
        encoding="utf-8",
    )
    packages = _parse_pipfile_lock(tmp_path / "Pipfile.lock")
    assert [(p.name, p.version) for p in packages] == [("requests", "2.19.0")]


def test_requirements_only_takes_exact_pins(tmp_path) -> None:
    """A range is not a resolved version; guessing from it is how scanners
    earn their reputation for noise."""
    (tmp_path / "requirements.txt").write_text(
        "requests==2.19.0\n"
        "fastapi>=0.100\n"
        "django~=4.2\n"
        "-r other.txt\n"
        "# comment\n"
        "flask==2.3.2  # pinned\n",
        encoding="utf-8",
    )
    packages = _parse_requirements(tmp_path / "requirements.txt")
    assert {p.name: p.version for p in packages} == {
        "requests": "2.19.0",
        "flask": "2.3.2",
    }


def test_parses_go_mod(tmp_path) -> None:
    (tmp_path / "go.mod").write_text(
        "module example.com/x\n\nrequire (\n\tgithub.com/pkg/errors v0.9.1\n)\n",
        encoding="utf-8",
    )
    packages = _parse_go_mod(tmp_path / "go.mod")
    assert [(p.name, p.version, p.ecosystem) for p in packages] == [
        ("github.com/pkg/errors", "0.9.1", "Go")
    ]


def test_go_mod_applies_excludes_and_replacements(tmp_path) -> None:
    (tmp_path / "go.mod").write_text(
        "module example.com/app\n"
        "\n"
        "go 1.22\n"
        "\n"
        "require (\n"
        "\tgithub.com/old/pkg v1.0.0\n"
        "\tgithub.com/keep/pkg v1.2.3 // indirect\n"
        ")\n"
        "\n"
        "require github.com/single/pkg v0.5.0\n"
        "\n"
        "exclude github.com/old/pkg v1.0.0\n"
        "\n"
        "replace github.com/keep/pkg v1.2.3 => github.com/fork/pkg v1.2.4\n"
        "replace github.com/single/pkg => ../single\n",
        encoding="utf-8",
    )
    packages = _parse_go_mod(tmp_path / "go.mod")
    # The excluded module is not queried, the replaced module is queried under
    # its fork/version, and a local replacement has no published version.
    assert [(p.name, p.version) for p in packages] == [
        ("github.com/fork/pkg", "1.2.4")
    ]


def test_discover_skips_node_modules(tmp_path) -> None:
    (tmp_path / "node_modules" / "dep").mkdir(parents=True)
    (tmp_path / "node_modules" / "dep" / "package-lock.json").write_text(
        json.dumps({"packages": {"node_modules/x": {"version": "1.0.0"}}}),
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.15"}}}),
        encoding="utf-8",
    )
    names = {p.name for p in discover_packages(tmp_path)}
    assert names == {"lodash"}


def test_discover_deduplicates(tmp_path) -> None:
    payload = json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.15"}}})
    (tmp_path / "package-lock.json").write_text(payload, encoding="utf-8")
    (tmp_path / "yarn.lock").write_text(
        'lodash@^4:\n  version "4.17.15"\n', encoding="utf-8"
    )
    packages = discover_packages(tmp_path)
    assert len(packages) == 1


def test_discover_respects_the_cap(tmp_path) -> None:
    packages = {f"node_modules/p{i}": {"version": "1.0.0"} for i in range(50)}
    (tmp_path / "package-lock.json").write_text(
        json.dumps({"packages": packages}), encoding="utf-8"
    )
    assert len(discover_packages(tmp_path, max_packages=10)) == 10


# --- severity mapping -----------------------------------------------------


def test_severity_prefers_database_label() -> None:
    assert _severity_from_osv({"database_specific": {"severity": "CRITICAL"}}) == "Critical"
    assert _severity_from_osv({"database_specific": {"severity": "MODERATE"}}) == "Medium"


def test_severity_falls_back_to_cvss_score() -> None:
    assert _severity_from_osv({"severity": [{"score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/9.8"}]}) == "Critical"
    assert _severity_from_osv({"severity": [{"score": "7.5"}]}) == "High"
    assert _severity_from_osv({"severity": [{"score": "5.0"}]}) == "Medium"
    assert _severity_from_osv({"severity": [{"score": "2.0"}]}) == "Low"


def test_severity_computes_a_real_cvss_v3_vector() -> None:
    """OSV sends the vector, usually without a trailing numeric score."""
    advisory = {
        "severity": [
            {
                "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            }
        ]
    }
    assert _severity_from_osv(advisory) == "Critical"


def test_severity_handles_scope_changed_cvss_v3_vectors() -> None:
    advisory = {
        "severity": [
            {
                "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
            }
        ]
    }
    assert _severity_from_osv(advisory) == "Critical"


def test_severity_handles_cvss_v2_vectors() -> None:
    advisory = {
        "severity": [{"type": "CVSS_V2", "score": "AV:N/AC:L/Au:N/C:P/I:P/A:P"}]
    }
    assert _severity_from_osv(advisory) == "High"


def test_severity_reads_labels_from_affected_records() -> None:
    advisory = {
        "affected": [{"database_specific": {"severity": "MODERATE"}}],
        "severity": [
            {
                "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            }
        ],
    }
    assert _severity_from_osv(advisory) == "Medium"


def test_unscored_advisory_defaults_to_high() -> None:
    """An advisory with no scoring must not be quietly downgraded."""
    assert _severity_from_osv({}) == "High"


# --- fixed versions -------------------------------------------------------


def test_extracts_fixed_versions() -> None:
    vuln = {
        "affected": [
            {
                "package": {"name": "lodash"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
            }
        ]
    }
    assert _fixed_versions(vuln, Package("lodash", "4.17.15", "npm", "x")) == ["4.17.21"]


def test_ignores_fixed_versions_for_other_packages() -> None:
    vuln = {
        "affected": [
            {"package": {"name": "other"}, "ranges": [{"events": [{"fixed": "9.9.9"}]}]}
        ]
    }
    assert _fixed_versions(vuln, Package("lodash", "4.17.15", "npm", "x")) == []


# --- finding shape --------------------------------------------------------


def test_finding_renders_in_dashboard_shape() -> None:
    finding = DependencyFinding(
        package="lodash",
        version="4.17.15",
        ecosystem="npm",
        source="package-lock.json",
        vuln_id="GHSA-xxxx",
        summary="Prototype pollution",
        severity="High",
        fixed_versions=["4.17.21"],
    ).to_finding()
    assert finding["owasp_category"] == "A06:2021-Vulnerable and Outdated Components"
    assert finding["severity"] == "High"
    assert finding["file"] == "package-lock.json"
    assert "4.17.21" in finding["remediation"]["steps"][0]
    assert finding["suggested_fix"] is None


# --- network behaviour ----------------------------------------------------


def test_scan_dependencies_reports_missing_lockfile(tmp_path) -> None:
    findings, meta = scan_dependencies(tmp_path)
    assert findings == []
    assert "No supported lockfile" in meta["warning"]


def test_scan_dependencies_degrades_on_network_failure(tmp_path, monkeypatch) -> None:
    """A third party being down must not break the whole scan."""
    (tmp_path / "package-lock.json").write_text(
        json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.15"}}}),
        encoding="utf-8",
    )

    def boom(*args, **kwargs):
        raise urllib.error.URLError("network down")

    monkeypatch.setattr(sca.urllib.request, "urlopen", boom)
    findings, meta = scan_dependencies(tmp_path)
    assert findings == []
    assert "unavailable" in meta["warning"]


def test_scan_dependencies_hydrates_advisories(tmp_path, monkeypatch) -> None:
    (tmp_path / "package-lock.json").write_text(
        json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.15"}}}),
        encoding="utf-8",
    )

    class FakeResponse:
        def __init__(self, payload: dict) -> None:
            self._body = json.dumps(payload).encode()

        def read(self) -> bytes:
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    batch = {"results": [{"vulns": [{"id": "GHSA-test", "modified": "x"}]}]}
    detail = {
        "id": "GHSA-test",
        "summary": "Prototype pollution in lodash",
        "database_specific": {"severity": "HIGH"},
        "affected": [
            {
                "package": {"name": "lodash"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
            }
        ],
        "references": [{"type": "ADVISORY", "url": "https://example.test/adv"}],
    }

    def fake_urlopen(request, timeout=None):
        url = getattr(request, "full_url", str(request))
        return FakeResponse(detail if "vulns" in url else batch)

    monkeypatch.setattr(sca.urllib.request, "urlopen", fake_urlopen)
    findings, meta = scan_dependencies(tmp_path)

    assert meta["packages_checked"] == 1
    assert len(findings) == 1
    finding = findings[0]
    assert finding["severity"] == "High"
    assert "Prototype pollution" in finding["message"]
    assert "4.17.21" in finding["remediation"]["steps"][0]


# --- payload merge --------------------------------------------------------


def test_merge_creates_the_a06_group() -> None:
    payload = {"total_findings": 0, "severity_counts": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}, "groups": []}
    finding = DependencyFinding(
        "lodash", "4.17.15", "npm", "package-lock.json", "GHSA-x", "s", "High"
    ).to_finding()
    merged = merge_into_payload(payload, [finding])
    assert merged["total_findings"] == 1
    assert merged["severity_counts"]["High"] == 1
    assert merged["groups"][0]["category"].startswith("A06")


def test_merge_extends_an_existing_a06_group() -> None:
    payload = {
        "total_findings": 1,
        "severity_counts": {"Critical": 0, "High": 1, "Medium": 0, "Low": 0},
        "groups": [
            {
                "category": "A06:2021-Vulnerable and Outdated Components",
                "title": "A06",
                "findings": [{"severity": "High"}],
            }
        ],
    }
    finding = DependencyFinding(
        "lodash", "4.17.15", "npm", "package-lock.json", "GHSA-x", "s", "Critical"
    ).to_finding()
    merged = merge_into_payload(payload, [finding])
    assert merged["total_findings"] == 2
    assert len(merged["groups"]) == 1
    assert len(merged["groups"][0]["findings"]) == 2
    assert merged["severity_counts"]["Critical"] == 1
