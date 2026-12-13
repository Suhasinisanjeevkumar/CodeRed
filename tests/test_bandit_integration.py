from unittest.mock import patch
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.main import (
    FRONTEND_DIRECTORY,
    CodeRequest,
    analyze_code,
    analyze_source,
    app,
    read_dashboard,
    read_root,
)


def bandit_result(findings=None, error=None):
    return {
        "error": error,
        "findings": findings or [],
    }


def finding(issue_id, line_number, issue_text="Bandit finding"):
    return {
        "issue_id": issue_id,
        "issue_text": issue_text,
        "severity": "HIGH",
        "confidence": "HIGH",
        "line_number": line_number,
    }


def test_vulnerable_code_verified():
    source = "value = eval(expression)\n"
    scan = bandit_result([
        finding("B307", 1, "Use of possibly insecure function - eval."),
    ])

    with patch("app.main.scan_file", return_value=scan):
        result = analyze_source(source)

    assert result["error"] is None
    assert result["findings"][0]["issue_id"] == "B307"
    assert result["findings"][0]["line_number"] == 1
    assert result["findings"][0]["verification_status"] == "VERIFIED"
    assert result["findings"][0]["test_suggestions"]["status"] == (
        "SUGGESTIONS_GENERATED"
    )
    assert result["findings"][0]["test_suggestions"]["execution_status"] == (
        "NOT_RUN"
    )
    assert result["findings"][0]["remediation"]
    assert result["findings"][0]["patch"]
    assert "# CodeRed Security Review Report" in result["report"]
    assert "`VERIFIED`" in result["report"]


def test_safe_code_has_no_findings():
    with patch(
        "app.main.scan_file",
        return_value=bandit_result(),
    ):
        result = analyze_source("value = 1 + 1\n")

    assert result["error"] is None
    assert result["findings"] == []
    assert "# CodeRed Security Review Report" in result["report"]
    assert "no findings" in result["report"].lower()


def test_false_positive_where_supported():
    source = "import hashlib\nvalue = hashlib.sha256(data)\n"
    scan = bandit_result([
        finding("B324", 2, "MD5 or SHA1 finding"),
    ])

    with patch("app.main.scan_file", return_value=scan):
        result = analyze_source(source)

    assert result["findings"][0]["verification_status"] == "FALSE_POSITIVE"


def test_ambiguous_finding_is_unverified():
    source = "value = print('hello')\n"
    scan = bandit_result([
        finding("B307", 1, "Ambiguous eval finding"),
    ])

    with patch("app.main.scan_file", return_value=scan):
        result = analyze_source(source)

    assert result["findings"][0]["verification_status"] == "UNVERIFIED"


def test_invalid_python_syntax():
    source = "if True print('broken')\n"
    scan = bandit_result([
        finding("B307", 1, "Syntax case finding"),
    ])

    with patch("app.main.scan_file", return_value=scan):
        result = analyze_source(source)

    assert result["findings"][0]["verification_status"] == "UNVERIFIED"


def test_bandit_error_not_reported_as_verified():
    scan = bandit_result(
        error="Bandit returned invalid JSON",
    )

    with patch("app.main.scan_file", return_value=scan):
        result = analyze_source("value = eval(expression)\n")

    assert result["error"] == "Bandit returned invalid JSON"
    assert result["findings"] == []
    assert "`FAILED`" in result["report"]
    assert "Bandit returned invalid JSON" in result["report"]


def test_analyze_endpoint_preserves_response_and_adds_report():
    scan = bandit_result([
        finding("B307", 1, "Use of possibly insecure function - eval."),
    ])

    with patch("app.main.scan_file", return_value=scan):
        response = analyze_code(
            CodeRequest(code="value = eval(expression)\n"),
        )

    assert response["message"] == "Code received successfully"
    assert response["analysis"]["error"] is None
    assert response["analysis"]["findings"][0]["issue_id"] == "B307"
    assert isinstance(response["analysis"]["report"], str)


def test_analyze_endpoint_rejects_empty_source():
    with pytest.raises(ValidationError):
        CodeRequest(code="")


def test_dashboard_assets_are_served_without_changing_existing_root_api():
    root_response = read_root()
    dashboard_response = read_dashboard()
    static_mount = next(
        route for route in app.routes
        if getattr(route, "name", None) == "frontend-assets"
    )

    assert root_response == {"message": "CodeRed API is running"}
    assert Path(dashboard_response.path) == FRONTEND_DIRECTORY / "index.html"
    assert "CodeRed — Python Security Review" in (
        FRONTEND_DIRECTORY / "index.html"
    ).read_text(encoding="utf-8")
    assert static_mount.path == "/assets"
    assert (FRONTEND_DIRECTORY / "assets" / "styles.css").is_file()
    assert ".app-shell" in (
        FRONTEND_DIRECTORY / "assets" / "styles.css"
    ).read_text(encoding="utf-8")


def test_full_analysis_scans_but_does_not_execute_submitted_source():
    source = (
        "raise RuntimeError('submitted source must not execute')\n"
        "import hashlib\n"
        "value = hashlib.md5(b'demo').hexdigest()\n"
    )

    result = analyze_source(source)

    assert result["error"] is None
    assert len(result["findings"]) == 1
    assert result["findings"][0]["issue_id"] == "B324"
    assert result["findings"][0]["verification_status"] == "VERIFIED"
    assert result["findings"][0]["patch"]["status"] == "VALIDATED"
    assert "# CodeRed Security Review Report" in result["report"]
    assert "Syntax validation" in result["report"]


def test_full_analysis_reports_invalid_syntax_as_scan_failure():
    result = analyze_source("if True print('broken')\n")

    assert result["error"] is not None
    assert result["findings"] == []
    assert "`FAILED`" in result["report"]
    assert "Bandit reported no findings" not in result["report"]
