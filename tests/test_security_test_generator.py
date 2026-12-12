from review_engine.security_test_generator import (
    generate_security_test_suggestions,
)


def finding(issue_id, line_number):
    return {
        "issue_id": issue_id,
        "line_number": line_number,
    }


def test_b307_generates_security_test_scenarios():
    source = "value = eval(expression)\n"

    result = generate_security_test_suggestions(
        source,
        finding("B307", 1),
    )

    assert result["status"] == "SUGGESTIONS_GENERATED"
    assert result["execution_status"] == "NOT_RUN"
    assert result["developer_review_required"] is True
    assert [item["test_name"] for item in result["suggestions"]] == [
        "test_eval_valid_input_matches_documented_contract",
        "test_eval_invalid_input_is_rejected_safely",
        "test_eval_unexpected_input_fails_closed",
        "test_eval_input_cannot_execute_arbitrary_code",
    ]
    assert all(
        item["source_context"] == "value = eval(expression)"
        for item in result["suggestions"]
    )
    assert all(
        item["developer_review_required"] is True
        for item in result["suggestions"]
    )
    assert "arbitrary code execution" in (
        result["suggestions"][3]["security_property"]
    )
    assert "no test code was generated or executed" in (
        result["message"].lower()
    )


def test_b324_generates_digest_and_compatibility_scenarios():
    source = "import hashlib\nvalue = hashlib.md5(data).hexdigest()\n"

    result = generate_security_test_suggestions(
        source,
        finding("B324", 2),
    )

    assert result["status"] == "SUGGESTIONS_GENERATED"
    assert result["execution_status"] == "NOT_RUN"
    assert [item["test_name"] for item in result["suggestions"]] == [
        "test_hash_digest_is_consistent",
        "test_hash_output_matches_documented_format",
        "test_hash_change_preserves_application_compatibility",
    ]
    assert all(
        item["source_context"] == "value = hashlib.md5(data).hexdigest()"
        for item in result["suggestions"]
    )
    compatibility = result["suggestions"][2]
    assert "developer input is required" in (
        compatibility["expected_behavior"].lower()
    )
    assert "do not assume sha-256" in (
        compatibility["expected_behavior"].lower()
    )


def test_unsupported_finding_has_no_generated_suggestions():
    result = generate_security_test_suggestions(
        "value = 1\n",
        finding("B999", 1),
    )

    assert result["status"] == "UNSUPPORTED"
    assert result["execution_status"] == "NOT_RUN"
    assert result["suggestions"] == []
    assert "no security test suggestion template" in result["message"].lower()


def test_invalid_generator_inputs_return_unsupported_without_crashing():
    assert generate_security_test_suggestions(None, finding("B307", 1))[
        "status"
    ] == "UNSUPPORTED"
    assert generate_security_test_suggestions("value = 1\n", None)[
        "status"
    ] == "UNSUPPORTED"
    assert generate_security_test_suggestions(
        "value = 1\n",
        finding(["B307"], 1),
    )["status"] == "UNSUPPORTED"
