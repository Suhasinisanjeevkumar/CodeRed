from unittest.mock import patch

from app.main import analyze_source
from review_engine.remediation import explain_and_suggest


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


def test_b307_explanation_and_suggestion():
    source = "value = eval(expression)\n"
    recommendation = explain_and_suggest(
        source,
        finding("B307", 1),
    )

    assert "eval()" in recommendation["explanation"]
    assert "arbitrary" in recommendation["danger"]
    assert recommendation["affected_line"] == "value = eval(expression)"
    assert "explicit" in recommendation["suggested_alternative"].lower()
    assert "not a guaranteed-safe fix" in recommendation["recommendation_notice"]


def test_b324_explanation_and_suggestion():
    source = "import hashlib\nvalue = hashlib.md5(data)\n"
    recommendation = explain_and_suggest(
        source,
        finding("B324", 2),
    )

    assert "weak hash" in recommendation["explanation"].lower()
    assert "collision" in recommendation["danger"].lower()
    assert recommendation["affected_line"] == "value = hashlib.md5(data)"
    assert "sha-256" in recommendation["suggested_alternative"].lower()
    assert "password" in recommendation["suggested_alternative"].lower()
    assert "not a guaranteed-safe fix" in recommendation["recommendation_notice"]


def test_unsupported_finding_has_honest_response():
    recommendation = explain_and_suggest(
        "value = 1\n",
        finding("B999", 1),
    )

    assert "no remediation template" in recommendation["explanation"].lower()
    assert recommendation["suggested_alternative"] is None
    assert "not a guaranteed-safe fix" in recommendation["recommendation_notice"]


def test_empty_findings_remain_empty():
    with patch(
        "app.main.scan_file",
        return_value=bandit_result(),
    ):
        result = analyze_source("value = 1 + 1\n")

    assert result["findings"] == []


def test_b307_finding_in_api_includes_remediation():
    source = "value = eval(expression)\n"
    scan = bandit_result([
        finding("B307", 1, "Use of possibly insecure function - eval."),
    ])

    with patch("app.main.scan_file", return_value=scan):
        result = analyze_source(source)

    remediation = result["findings"][0]["remediation"]
    assert remediation["affected_line"] == "value = eval(expression)"
    assert remediation["suggested_alternative"] is not None
