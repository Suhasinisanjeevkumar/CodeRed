from review_engine.report_generator import generate_security_review_report


def finding(
    issue_id="B307",
    severity="HIGH",
    verification_status="VERIFIED",
    **overrides,
):
    result = {
        "issue_id": issue_id,
        "issue_text": "Potentially unsafe operation",
        "severity": severity,
        "confidence": "HIGH",
        "line_number": 12,
        "verification_status": verification_status,
        "remediation": {
            "affected_line": "value = eval(expression)",
            "suggested_alternative": "Use a restricted parser.",
            "why_alternative_helps": "It avoids dynamic evaluation.",
            "recommendation_notice": "Developer review is required.",
        },
        "patch": {
            "status": "UNSUPPORTED",
            "proposed_source": None,
            "proposed_patch": None,
            "syntax_valid": False,
            "bandit_rescan": None,
            "original_finding_removed": False,
            "developer_review_required": True,
        },
        "test_suggestions": {
            "status": "SUGGESTIONS_GENERATED",
            "execution_status": "NOT_RUN",
            "developer_review_required": True,
            "suggestions": [
                {
                    "test_name": "test_rejects_untrusted_expression",
                    "purpose": "Check the security boundary.",
                    "input_or_scenario": "Untrusted expression input.",
                    "expected_behavior": "Reject or parse per contract.",
                    "security_property": "Input is not executed.",
                    "developer_review_required": True,
                },
            ],
        },
    }
    result.update(overrides)
    return result


def analysis(findings, error=None):
    return {
        "error": error,
        "findings": findings,
    }


def test_report_summarizes_multiple_findings_and_verification_statuses():
    report = generate_security_review_report(analysis([
        finding(
            "B307",
            "HIGH",
            "VERIFIED",
        ),
        finding(
            "B324",
            "MEDIUM",
            "UNVERIFIED",
            issue_text="Weak hash finding",
        ),
        finding(
            "B324",
            "LOW",
            "FALSE_POSITIVE",
            issue_text="Safe hash call",
        ),
    ]))

    assert "- **Total findings:** 3" in report
    assert "- **VERIFIED:** 1" in report
    assert "- **UNVERIFIED:** 1" in report
    assert "- **FALSE_POSITIVE:** 1" in report
    assert "### HIGH" in report
    assert "### MEDIUM" in report
    assert "### LOW" in report
    assert "Weak hash finding" in report
    assert "Line number" in report


def test_report_handles_empty_successful_scan_without_security_guarantees():
    report = generate_security_review_report(analysis([]))

    assert "- **Scan status:** `COMPLETED`" in report
    assert "- **Total findings:** 0" in report
    assert "Bandit reported no findings" in report
    assert "not a guarantee" in report


def test_report_handles_missing_optional_fields():
    report = generate_security_review_report(analysis([
        {
            "issue_id": "B999",
            "verification_status": "UNVERIFIED",
        },
    ]))

    assert "`B999`" in report
    assert "**Description:** Not provided" in report
    assert "**Source line:** Not provided" in report
    assert "Patch status: Not provided" in report
    assert "Syntax validation" not in report
    assert "Test suggestions: Not provided" in report


def test_unsupported_patch_is_not_described_as_successful():
    unsupported = finding(
        patch={
            "status": "UNSUPPORTED",
            "proposed_source": None,
            "proposed_patch": "-old\n+new\n",
            "syntax_valid": False,
            "bandit_rescan": None,
            "original_finding_removed": False,
            "developer_review_required": True,
        },
    )

    report = generate_security_review_report(analysis([unsupported]))

    assert "**Patch status:** `UNSUPPORTED`" in report
    assert "**Syntax validation:** Not attempted" in report
    assert "**Bandit rescan:** Not run" in report
    assert "**Original finding remains after rescan:** Not evaluated" in report
    assert "No supported patch was generated" in report
    assert "**Proposed diff:**" not in report
    assert "**Syntax validation:** Failed" not in report


def test_proposed_diff_is_preserved_exactly_in_markdown_code_block():
    proposed_diff = (
        "--- submitted_code.py\n"
        "+++ proposed_code.py\n"
        "@@ -1 +1 @@\n"
        "-value = old\\path()\n"
        "\\ No newline at end of file\n"
        "+value = new\\path()\n"
        "\\ No newline at end of file\n"
    )
    report = generate_security_review_report(analysis([
        finding(
            patch={
                "status": "PATCH_GENERATED",
                "syntax_valid": True,
                "bandit_rescan": {
                    "error": None,
                    "findings": [],
                },
                "original_finding_removed": True,
                "proposed_patch": proposed_diff,
                "developer_review_required": True,
            },
        ),
    ]))

    block_start = report.index("```diff\n") + len("```diff\n")
    block_end = report.index("```", block_start)

    assert report[block_start:block_end] == proposed_diff
    assert "\\ No newline at end of file" in report[block_start:block_end]


def test_validated_patch_reports_check_scope_and_diff():
    validated = finding(
        patch={
            "status": "VALIDATED",
            "proposed_source": "value = hashlib.sha256(data)",
            "proposed_patch": "-hashlib.md5(data)\n+hashlib.sha256(data)\n",
            "syntax_valid": True,
            "bandit_rescan": {
                "error": None,
                "findings": [],
            },
            "original_finding_removed": True,
            "developer_review_required": True,
        },
    )

    report = generate_security_review_report(analysis([validated]))

    assert "**Patch status:** `VALIDATED`" in report
    assert "Syntax validation:** Passed" in report
    assert "Bandit rescan:** Completed; 0 finding(s)" in report
    assert "does not establish behavioral correctness" in report
    assert "**Proposed diff:**" in report
    assert "-hashlib.md5(data)" in report


def test_validation_failed_patch_reports_only_checks_that_were_attempted():
    report = generate_security_review_report(analysis([
        finding(
            patch={
                "status": "VALIDATION_FAILED",
                "syntax_valid": False,
                "bandit_rescan": None,
                "original_finding_removed": False,
                "developer_review_required": True,
            },
        ),
    ]))

    assert "**Syntax validation:** Failed" in report
    assert "**Bandit rescan:** Not run or not reported" in report
    assert "**Original finding remains after rescan:** Not evaluated" in (
        report
    )
    assert "Patch validation failed" in report


def test_validation_failed_patch_can_report_finding_remains_after_rescan():
    report = generate_security_review_report(analysis([
        finding(
            patch={
                "status": "VALIDATION_FAILED",
                "syntax_valid": True,
                "bandit_rescan": {
                    "error": None,
                    "findings": [{"issue_id": "B307"}],
                },
                "original_finding_removed": False,
                "developer_review_required": True,
            },
        ),
    ]))

    assert "**Bandit rescan:** Completed; 1 finding(s)" in report
    assert "**Original finding remains after rescan:** Yes" in report


def test_test_suggestions_are_reported_as_not_run():
    report = generate_security_review_report(analysis([finding()]))

    assert "Execution status:** `NOT_RUN`" in report
    assert "Suggested scenarios (not executed)" in report
    assert "test_rejects_untrusted_expression" in report
    assert "Developer review:** Required" in report


def test_failed_bandit_scan_is_not_reported_as_empty_success():
    report = generate_security_review_report(
        analysis([], error="Bandit could not run"),
    )

    assert "- **Scan status:** `FAILED`" in report
    assert "- **Total findings:** Unavailable (scan failed)" in report
    assert "- **VERIFIED:** Unavailable (scan failed)" in report
    assert "Bandit could not run" in report
    assert "Bandit reported no findings" not in report


def test_malformed_analysis_and_finding_data_are_handled():
    invalid_report = generate_security_review_report(None)
    malformed_report = generate_security_review_report({
        "findings": {
            "unexpected": "shape",
        },
    })
    malformed_error_report = generate_security_review_report({
        "error": [],
        "findings": [],
    })
    malformed_finding_report = generate_security_review_report(
        analysis([None]),
    )
    malformed_status_report = generate_security_review_report(
        analysis([finding(verification_status=["VERIFIED"])]),
    )

    assert "`INCOMPLETE`" in invalid_report
    assert "Analysis input was invalid" in invalid_report
    assert "Findings data is missing or malformed" in malformed_report
    assert "`INCOMPLETE`" in malformed_error_report
    assert "Scan error data is malformed" in malformed_error_report
    assert "Finding 1 - Invalid finding data" in malformed_finding_report
    assert "Other or missing verification status:** 1" in (
        malformed_status_report
    )


def test_markdown_report_safely_formats_user_controlled_text():
    report = generate_security_review_report(analysis([
        finding(
            issue_text="<script>alert('x')</script>",
            remediation={
                "affected_line": "value = `user input`",
            },
        ),
    ]))

    assert "\\<script\\>" in report
    assert "```python\nvalue = `user input`\n```" in report
