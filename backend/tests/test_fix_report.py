"""Tests that our own fix report never re-enters the scanned tree.

``/api/fix`` returns a ``_FIX_REPORT.json`` alongside the patched source. The
frontend's "verify fixed code" button re-uploads that archive to ``/api/scan``,
so if the report were written into the tree it would be scanned as source and
counted in the target fingerprint -- making the fixed archive look like a
different project from the original.
"""

import io
import zipfile

from main import FIX_REPORT_NAME, collect_file_lines


def test_collect_file_lines_skips_the_fix_report(tmp_path) -> None:
    (tmp_path / "app.py").write_text("print('hi')\n", encoding="utf-8")
    (tmp_path / FIX_REPORT_NAME).write_text('{"applied": []}', encoding="utf-8")

    lines = collect_file_lines(tmp_path)

    assert "app.py" in lines
    assert FIX_REPORT_NAME not in lines


def test_fix_report_is_present_in_the_archive_but_not_scanned(client, make_zip) -> None:
    """The report must still reach the user, just not the scanner.

    Runs the real /api/fix path, so it needs semgrep. When semgrep is absent
    the fixture tests skip; this assertion is covered by the unit test above.
    """
    import pytest

    from conftest import SEMGREP_AVAILABLE

    if not SEMGREP_AVAILABLE:
        pytest.skip("semgrep CLI not installed")

    response = client.post(
        "/api/fix",
        files={
            "file": (
                "vulnerable-sample.zip",
                make_zip("vulnerable-sample"),
                "application/zip",
            )
        },
        data={"ruleset": "p/owasp-top-ten"},
    )
    assert response.status_code == 200, response.text

    with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
        names = archive.namelist()
        assert FIX_REPORT_NAME in names
        source_names = [n for n in names if n != FIX_REPORT_NAME]
        assert source_names, "the archive should still contain the patched source"
