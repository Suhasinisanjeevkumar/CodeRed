import hashlib

import pytest

from review_engine.b307_test_template import (
    B307TestTemplateError,
    classify_b307_execution,
    classify_execution_outcome,
    generate_b307_test_artifact,
)


def finding(line_number=1):
    return {
        "issue_id": "B307",
        "line_number": line_number,
    }


def test_b307_template_is_deterministic_and_hashes_its_evidence():
    source = "value = eval(expression)\n"

    first = generate_b307_test_artifact(source, finding())
    second = generate_b307_test_artifact(source, finding())

    assert first == second
    assert first["finding_id"].startswith("B307-")
    assert len(first["source_sha256"]) == 64
    assert first["source_sha256"] == hashlib.sha256(
        source.encode("utf-8")
    ).hexdigest()
    assert first["test_sha256"] == hashlib.sha256(
        first["test_code"].encode("utf-8")
    ).hexdigest()
    assert "events.append('controlled-eval-executed')" in first["test_code"]
    assert "assert events == []" in first["test_code"]
    assert first["verification"]["status"] == "VERIFIED"
    assert "does not establish that the finding is fixed" in first["behavior"]


def test_b307_template_generates_direct_eval_expression():
    source = "eval(expression)\n"

    artifact = generate_b307_test_artifact(source, finding())

    assert artifact["verification"]["status"] == "VERIFIED"
    assert "exec('eval(expression)', namespace)" in artifact["test_code"]
    assert "submitted_code" not in artifact["test_code"]


@pytest.mark.parametrize(
    "source, line_number",
    [
        ("def run(expression):\n    return eval(expression)\n", 2),
        ("value = eval(expression) + 1\n", 1),
        ("value = eval(expression); other = 1\n", 1),
        ("value = eval(expression, globals())\n", 1),
    ],
)
def test_b307_template_rejects_unreviewed_statement_shapes(
    source,
    line_number,
):
    with pytest.raises(B307TestTemplateError):
        generate_b307_test_artifact(
            source,
            finding(line_number),
        )


def test_b307_template_rejects_unverified_finding():
    with pytest.raises(B307TestTemplateError, match="not AST-verified"):
        generate_b307_test_artifact(
            "value = 1\n",
            finding(),
        )


def test_b307_template_rejects_non_b307_finding():
    with pytest.raises(B307TestTemplateError, match="requires a B307"):
        generate_b307_test_artifact(
            "eval(expression)\n",
            {
                "issue_id": "B324",
                "line_number": 1,
            },
        )


@pytest.mark.parametrize(
    "result, expected",
    [
        ({"status": "COMPLETED", "exit_code": 0}, "PASS"),
        ({"status": "COMPLETED", "exit_code": 1}, "FAIL"),
        ({"status": "TIMED_OUT", "exit_code": None}, "TIMED_OUT"),
        ({"status": "UNKNOWN", "exit_code": 0}, "ERROR"),
        ({"status": "COMPLETED", "exit_code": None}, "ERROR"),
    ],
)
def test_b307_execution_outcome_classification(result, expected):
    assert classify_execution_outcome(result) == expected


@pytest.mark.parametrize(
    "result, expected",
    [
        (
            {
                "status": "COMPLETED",
                "exit_code": 0,
                "stderr": "",
            },
            {
                "execution_status": "COMPLETED",
                "test_result": "PASS",
                "vulnerability_detection": "NOT_DETECTED",
            },
        ),
        (
            {
                "status": "COMPLETED",
                "exit_code": 1,
                "stderr": (
                    "AssertionError: controlled expression was executed "
                    "by the B307 statement\n"
                ),
            },
            {
                "execution_status": "COMPLETED",
                "test_result": "FAIL",
                "vulnerability_detection": "DETECTED",
            },
        ),
        (
            {
                "status": "COMPLETED",
                "exit_code": 1,
                "stderr": "RuntimeError: unrelated failure\n",
            },
            {
                "execution_status": "COMPLETED",
                "test_result": "FAIL",
                "vulnerability_detection": "INCONCLUSIVE",
            },
        ),
        (
            {
                "status": "TIMED_OUT",
                "exit_code": None,
                "stderr": "",
            },
            {
                "execution_status": "TIMED_OUT",
                "test_result": "INCONCLUSIVE",
                "vulnerability_detection": "INCONCLUSIVE",
            },
        ),
        (
            {
                "status": "COMPLETED",
                "exit_code": None,
                "stderr": "",
            },
            {
                "execution_status": "COMPLETED",
                "test_result": "INCONCLUSIVE",
                "vulnerability_detection": "INCONCLUSIVE",
            },
        ),
    ],
)
def test_b307_execution_evidence_classification(result, expected):
    assert classify_b307_execution(result) == expected
