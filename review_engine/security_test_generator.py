from review_engine.remediation import get_source_line


def _suggestion(
    test_name,
    purpose,
    input_or_scenario,
    expected_behavior,
    security_property,
    source_context,
):
    return {
        "test_name": test_name,
        "purpose": purpose,
        "input_or_scenario": input_or_scenario,
        "expected_behavior": expected_behavior,
        "security_property": security_property,
        "developer_review_required": True,
        "source_context": source_context,
    }


def _unsupported(message):
    return {
        "status": "UNSUPPORTED",
        "execution_status": "NOT_RUN",
        "developer_review_required": True,
        "suggestions": [],
        "message": message,
    }


def generate_security_test_suggestions(source_code, finding):
    """Generate descriptive test scenarios without executing any code."""
    if not isinstance(source_code, str):
        return _unsupported("Submitted source must be text.")

    if not isinstance(finding, dict):
        return _unsupported("Finding must be a dictionary.")

    issue_id = finding.get("issue_id")
    if not isinstance(issue_id, str) or issue_id not in {"B307", "B324"}:
        return _unsupported(
            "No security test suggestion template is available for this "
            "finding."
        )

    source_context = get_source_line(
        source_code,
        finding.get("line_number"),
    )

    if issue_id == "B307":
        suggestions = [
            _suggestion(
                "test_eval_valid_input_matches_documented_contract",
                "Check that valid input is handled according to the "
                "application's documented input contract.",
                "Provide a valid input in the documented format; use the "
                "finding's source context when choosing the test boundary.",
                "The result should match the documented contract. Define "
                "the expected value before implementing the test.",
                "Valid input is handled deliberately and predictably.",
                source_context,
            ),
            _suggestion(
                "test_eval_invalid_input_is_rejected_safely",
                "Check how malformed input is handled.",
                "Provide malformed input that does not conform to the "
                "documented format.",
                "The application should reject or report the input "
                "according to its documented error behavior.",
                "Malformed input does not trigger unintended evaluation or "
                "an uncontrolled failure.",
                source_context,
            ),
            _suggestion(
                "test_eval_unexpected_input_fails_closed",
                "Check behavior for values outside the expected input "
                "domain.",
                "Provide an unexpected value or type that is not part of "
                "the documented accepted inputs.",
                "The application should fail closed or handle the value "
                "according to an explicitly documented policy.",
                "Unexpected input cannot reach an unsafe dynamic-evaluation "
                "path.",
                source_context,
            ),
            _suggestion(
                "test_eval_input_cannot_execute_arbitrary_code",
                "Confirm that untrusted input is not executed as Python "
                "code.",
                "Use a controlled test input representing an expression "
                "with a side effect, without relying on or executing a "
                "payload in this suggestion.",
                "No side effect occurs from interpreting the input as "
                "Python code; reject it or process it only with a "
                "documented restricted parser.",
                "Untrusted input cannot cause arbitrary code execution.",
                source_context,
            ),
        ]
    else:
        suggestions = [
            _suggestion(
                "test_hash_digest_is_consistent",
                "Check digest repeatability for the application's hashing "
                "contract.",
                "Hash the same byte input repeatedly with the same "
                "algorithm and configuration.",
                "The outputs should match when the documented algorithm "
                "and configuration are identical.",
                "Digest generation is deterministic where the application "
                "requires stable digests.",
                source_context,
            ),
            _suggestion(
                "test_hash_output_matches_documented_format",
                "Check that the digest encoding and shape match the "
                "consumer's requirements.",
                "Pass representative input through the affected hashing "
                "path and inspect its output.",
                "The output should match the application's documented "
                "format; define the required encoding and length before "
                "implementing the assertion.",
                "Consumers receive digests in the expected representation.",
                source_context,
            ),
            _suggestion(
                "test_hash_change_preserves_application_compatibility",
                "Check whether existing stored values or external "
                "integrations depend on the current digest.",
                "Compare behavior against documented compatibility "
                "requirements and representative legacy data or protocol "
                "fixtures.",
                "Preserve, migrate, or deliberately version existing "
                "values according to the application's requirements. "
                "Developer input is required; do not assume SHA-256 is a "
                "compatible replacement.",
                "Hash changes do not silently break persistence, "
                "interoperability, or application-specific security "
                "requirements.",
                source_context,
            ),
        ]

    return {
        "status": "SUGGESTIONS_GENERATED",
        "execution_status": "NOT_RUN",
        "developer_review_required": True,
        "suggestions": suggestions,
        "message": (
            "These are suggested test scenarios only. No test code was "
            "generated or executed, and application-specific expectations "
            "require developer review."
        ),
    }
