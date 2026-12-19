import secrets
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app.main import (
    CodeRequest,
    ExecutionRequest,
    LLMReviewRequest,
    LLM_TOKEN_ENV_VAR,
    EXECUTION_TOKEN_ENV_VAR,
    analyze_code,
    app,
    execute_security_tests,
    llm_review_code,
)
from execution.docker_executor import (
    ContainerCleanupError,
    ExecutionUnavailableError,
    InvalidExecutionInput,
)
from review_engine.llm_review import (
    LLMReviewInputError,
    LLMReviewResponseError,
    LLMReviewTimeoutError,
    LLMReviewUnavailableError,
)


def execution_request():
    return ExecutionRequest(
        source_code="value = 1\n",
        test_code="assert value == 1\n",
    )


def b307_execution_request():
    return ExecutionRequest(
        source_code="value = eval(expression)\n",
        finding={
            "issue_id": "B307",
            "line_number": 1,
        },
    )


def execution_authorization(monkeypatch):
    token = secrets.token_urlsafe(32)
    monkeypatch.setenv(EXECUTION_TOKEN_ENV_VAR, token)
    return f"Bearer {token}", token


def llm_authorization(monkeypatch):
    token = secrets.token_urlsafe(32)
    monkeypatch.setenv(LLM_TOKEN_ENV_VAR, token)
    return f"Bearer {token}", token


def test_llm_review_route_returns_candidate_evidence(monkeypatch):
    route = next(
        route for route in app.routes
        if getattr(route, "path", None) == "/llm-review"
    )
    assert route.methods == {"POST"}

    review = {
        "model": "qwen2.5-coder:1.5b",
        "source_sha256": "a" * 64,
        "status": "CANDIDATES_GENERATED",
        "candidate_count": 1,
        "findings": [
            {
                "category": "missing_edge_case",
                "line_start": 2,
                "line_end": 2,
                "description": "Division does not handle zero.",
                "evidence": "    return value / divisor",
                "test_scenario": "Call with divisor equal to zero.",
                "confidence": "HIGH",
                "candidate_status": "CANDIDATE",
            },
        ],
        "limitations": (
            "AI-generated review candidates are unverified and require "
            "independent review."
        ),
    }

    with (
        patch("app.main.review_source", return_value=review) as review_call,
        patch("app.main.run_safe_tests") as execute_call,
    ):
        authorization, _ = llm_authorization(monkeypatch)
        response = llm_review_code(
            LLMReviewRequest(code="value = 1\n"),
            authorization=authorization,
        )

    assert response == {
        "message": "LLM review completed",
        "review": review,
    }
    review_call.assert_called_once_with("value = 1\n")
    execute_call.assert_not_called()


@pytest.mark.parametrize(
    "authorization_kind",
    ["missing", "invalid"],
    ids=["missing-token", "invalid-token"],
)
def test_llm_review_rejects_missing_or_invalid_token_before_model(
    authorization_kind,
    monkeypatch,
):
    valid_authorization, configured_token = llm_authorization(monkeypatch)
    authorization = (
        None
        if authorization_kind == "missing"
        else valid_authorization + "-invalid"
    )

    with patch("app.main.review_source") as review_call:
        with pytest.raises(HTTPException) as raised:
            llm_review_code(
                LLMReviewRequest(code="value = 1\n"),
                authorization=authorization,
            )

    assert raised.value.status_code == 401
    assert configured_token not in raised.value.detail
    review_call.assert_not_called()


def test_llm_review_fails_closed_when_server_token_is_unset(monkeypatch):
    monkeypatch.delenv(LLM_TOKEN_ENV_VAR, raising=False)

    with patch("app.main.review_source") as review_call:
        with pytest.raises(HTTPException) as raised:
            llm_review_code(
                LLMReviewRequest(code="value = 1\n"),
                authorization=None,
            )

    assert raised.value.status_code == 503
    review_call.assert_not_called()


@pytest.mark.parametrize(
    "error, status_code, detail",
    [
        (LLMReviewInputError("invalid source"), 422, "Invalid AI review input."),
        (LLMReviewTimeoutError("timeout"), 504, "AI review timed out."),
        (
            LLMReviewUnavailableError("secret-unavailable-detail"),
            503,
            "AI review service is unavailable.",
        ),
        (
            LLMReviewResponseError("malformed"),
            502,
            "AI review response was invalid.",
        ),
    ],
)
def test_llm_review_maps_safe_errors_without_exposing_details(
    error,
    status_code,
    detail,
    monkeypatch,
):
    authorization, _ = llm_authorization(monkeypatch)

    with patch("app.main.review_source", side_effect=error):
        with pytest.raises(HTTPException) as raised:
            llm_review_code(
                LLMReviewRequest(code="value = 1\n"),
                authorization=authorization,
            )

    assert raised.value.status_code == status_code
    assert raised.value.detail == detail
    assert str(error) not in raised.value.detail


def test_llm_review_request_rejects_empty_and_oversized_source():
    with pytest.raises(ValidationError):
        LLMReviewRequest(code="")
    with pytest.raises(ValidationError):
        LLMReviewRequest(code="x" * (32 * 1024 + 1))


def test_execute_tests_returns_docker_result_without_running_on_host(
    monkeypatch,
):
    route = next(
        route for route in app.routes
        if getattr(route, "path", None) == "/execute-tests"
    )
    assert route.methods == {"POST"}

    result = {
        "status": "COMPLETED",
        "exit_code": 0,
        "stdout": "",
        "stderr": "",
        "output_truncated": False,
        "duration_ms": 12,
    }

    with patch("app.main.run_safe_tests", return_value=result) as run:
        authorization, _ = execution_authorization(monkeypatch)
        response = execute_security_tests(
            execution_request(),
            authorization=authorization,
        )

    assert response == {
        "message": "Test execution completed",
        "execution": result,
    }
    run.assert_called_once_with("value = 1\n", "assert value == 1\n")


def test_b307_request_generates_and_links_test_evidence(monkeypatch):
    finding = {
        "issue_id": "B307",
        "issue_text": "Use of possibly insecure function - eval.",
        "severity": "HIGH",
        "confidence": "HIGH",
        "line_number": 1,
    }
    result = {
        "status": "COMPLETED",
        "exit_code": 0,
        "stdout": "",
        "stderr": "",
        "output_truncated": False,
        "duration_ms": 8,
    }

    with (
        patch(
            "app.main.scan_file",
            return_value={"error": None, "findings": [finding]},
        ),
        patch("app.main.run_safe_tests", return_value=result) as run,
    ):
        authorization, _ = execution_authorization(monkeypatch)
        response = execute_security_tests(
            b307_execution_request(),
            authorization=authorization,
        )

    assert response["message"] == "Test execution completed"
    assert response["execution"] == result
    evidence = response["finding_evidence"]
    assert evidence["issue_id"] == "B307"
    assert evidence["line_number"] == 1
    assert evidence["finding_id"].startswith("B307-")
    assert len(evidence["source_sha256"]) == 64
    assert len(evidence["test_sha256"]) == 64
    assert evidence["verification"]["status"] == "VERIFIED"
    assert evidence["outcome"] == "PASS"
    assert evidence["execution_status"] == "COMPLETED"
    assert evidence["test_result"] == "PASS"
    assert evidence["vulnerability_detection"] == "NOT_DETECTED"
    assert evidence["suggestion"]["test_name"] == (
        "test_eval_input_cannot_execute_arbitrary_code"
    )
    assert "events.append('controlled-eval-executed')" in (
        evidence["generated_test_code"]
    )
    run.assert_called_once()
    assert run.call_args.args[0] == "value = eval(expression)\n"
    assert run.call_args.args[1] == evidence["generated_test_code"]


@pytest.mark.parametrize(
    "result, expected_outcome, expected_execution_status,"
    " expected_test_result, expected_detection",
    [
        (
            {"status": "COMPLETED", "exit_code": 7},
            "FAIL",
            "COMPLETED",
            "FAIL",
            "INCONCLUSIVE",
        ),
        (
            {"status": "TIMED_OUT", "exit_code": None},
            "TIMED_OUT",
            "TIMED_OUT",
            "INCONCLUSIVE",
            "INCONCLUSIVE",
        ),
    ],
)
def test_b307_request_classifies_executor_results(
    result,
    expected_outcome,
    expected_execution_status,
    expected_test_result,
    expected_detection,
    monkeypatch,
):
    finding = {
        "issue_id": "B307",
        "issue_text": "Use of possibly insecure function - eval.",
        "severity": "HIGH",
        "confidence": "HIGH",
        "line_number": 1,
    }

    with (
        patch(
            "app.main.scan_file",
            return_value={"error": None, "findings": [finding]},
        ),
        patch("app.main.run_safe_tests", return_value=result),
    ):
        authorization, _ = execution_authorization(monkeypatch)
        response = execute_security_tests(
            b307_execution_request(),
            authorization=authorization,
        )

    assert response["execution"] == result
    evidence = response["finding_evidence"]
    assert evidence["outcome"] == expected_outcome
    assert evidence["execution_status"] == expected_execution_status
    assert evidence["test_result"] == expected_test_result
    assert evidence["vulnerability_detection"] == expected_detection


def test_b307_request_reports_detected_vulnerability(monkeypatch):
    finding = {
        "issue_id": "B307",
        "issue_text": "Use of possibly insecure function - eval.",
        "severity": "HIGH",
        "confidence": "HIGH",
        "line_number": 1,
    }
    result = {
        "status": "COMPLETED",
        "exit_code": 1,
        "stdout": "",
        "stderr": (
            "AssertionError: controlled expression was executed "
            "by the B307 statement\n"
        ),
        "output_truncated": False,
        "duration_ms": 8,
    }

    with (
        patch(
            "app.main.scan_file",
            return_value={"error": None, "findings": [finding]},
        ),
        patch("app.main.run_safe_tests", return_value=result),
    ):
        authorization, _ = execution_authorization(monkeypatch)
        response = execute_security_tests(
            b307_execution_request(),
            authorization=authorization,
        )

    evidence = response["finding_evidence"]
    assert evidence["execution_status"] == "COMPLETED"
    assert evidence["test_result"] == "FAIL"
    assert evidence["vulnerability_detection"] == "DETECTED"


def test_b307_infrastructure_error_is_linked_as_error_evidence(monkeypatch):
    finding = {
        "issue_id": "B307",
        "issue_text": "Use of possibly insecure function - eval.",
        "severity": "HIGH",
        "confidence": "HIGH",
        "line_number": 1,
    }

    with (
        patch(
            "app.main.scan_file",
            return_value={"error": None, "findings": [finding]},
        ),
        patch(
            "app.main.run_safe_tests",
            side_effect=ExecutionUnavailableError("Docker unavailable"),
        ),
    ):
        authorization, _ = execution_authorization(monkeypatch)
        with pytest.raises(HTTPException) as raised:
            execute_security_tests(
                b307_execution_request(),
                authorization=authorization,
            )

    assert raised.value.status_code == 503
    assert raised.value.detail["outcome"] == "ERROR"
    evidence = raised.value.detail["finding_evidence"]
    assert evidence["finding_id"].startswith("B307-")
    assert evidence["outcome"] == "ERROR"
    assert evidence["execution_status"] == "ERROR"
    assert evidence["test_result"] == "INCONCLUSIVE"
    assert evidence["vulnerability_detection"] == "INCONCLUSIVE"
    assert evidence["error"] == "Docker unavailable"


def test_b307_unexpected_executor_error_is_linked_as_error_evidence(
    monkeypatch,
):
    finding = {
        "issue_id": "B307",
        "issue_text": "Use of possibly insecure function - eval.",
        "severity": "HIGH",
        "confidence": "HIGH",
        "line_number": 1,
    }

    with (
        patch(
            "app.main.scan_file",
            return_value={"error": None, "findings": [finding]},
        ),
        patch(
            "app.main.run_safe_tests",
            side_effect=OSError("Workspace creation failed"),
        ),
    ):
        authorization, _ = execution_authorization(monkeypatch)
        with pytest.raises(HTTPException) as raised:
            execute_security_tests(
                b307_execution_request(),
                authorization=authorization,
            )

    assert raised.value.status_code == 500
    assert raised.value.detail["outcome"] == "ERROR"
    evidence = raised.value.detail["finding_evidence"]
    assert evidence["finding_id"].startswith("B307-")
    assert evidence["outcome"] == "ERROR"
    assert evidence["execution_status"] == "ERROR"
    assert evidence["test_result"] == "INCONCLUSIVE"
    assert evidence["vulnerability_detection"] == "INCONCLUSIVE"
    assert evidence["error"] == "Workspace creation failed"


def test_b307_request_requires_the_confirmed_bandit_finding(monkeypatch):
    with (
        patch(
            "app.main.scan_file",
            return_value={"error": None, "findings": []},
        ),
        patch("app.main.run_safe_tests") as run,
    ):
        authorization, _ = execution_authorization(monkeypatch)
        with pytest.raises(HTTPException) as raised:
            execute_security_tests(
                b307_execution_request(),
                authorization=authorization,
            )

    assert raised.value.status_code == 422
    run.assert_not_called()


def test_b307_request_requires_authorization_before_scanning(monkeypatch):
    execution_authorization(monkeypatch)

    with (
        patch("app.main.scan_file") as scan,
        patch("app.main.run_safe_tests") as run,
    ):
        with pytest.raises(HTTPException) as raised:
            execute_security_tests(
                b307_execution_request(),
                authorization=None,
            )

    assert raised.value.status_code == 401
    scan.assert_not_called()
    run.assert_not_called()


def test_execute_tests_reports_timeout_as_an_execution_result(monkeypatch):
    result = {
        "status": "TIMED_OUT",
        "exit_code": None,
        "stdout": "",
        "stderr": "",
        "output_truncated": False,
        "duration_ms": 1000,
    }

    with patch("app.main.run_safe_tests", return_value=result):
        authorization, _ = execution_authorization(monkeypatch)
        response = execute_security_tests(
            execution_request(),
            authorization=authorization,
        )

    assert response["message"] == "Test execution timed out"
    assert response["execution"] == result


@pytest.mark.parametrize(
    "error, status_code",
    [
        (ExecutionUnavailableError("Docker daemon unavailable"), 503),
        (ContainerCleanupError("Container cleanup failed"), 500),
        (InvalidExecutionInput("Test exceeds byte limit"), 422),
    ],
)
def test_execute_tests_maps_infrastructure_and_input_errors(
    error,
    status_code,
    monkeypatch,
):
    authorization, _ = execution_authorization(monkeypatch)
    with patch("app.main.run_safe_tests", side_effect=error):
        with pytest.raises(HTTPException) as raised:
            execute_security_tests(
                execution_request(),
                authorization=authorization,
            )

    assert raised.value.status_code == status_code
    assert str(error) == raised.value.detail


@pytest.mark.parametrize(
    "authorization_kind",
    ["missing", "invalid"],
    ids=["missing-token", "invalid-token"],
)
def test_execute_tests_rejects_missing_or_invalid_token_before_docker(
    authorization_kind,
    monkeypatch,
):
    valid_authorization, configured_token = execution_authorization(monkeypatch)
    authorization = (
        None
        if authorization_kind == "missing"
        else valid_authorization + "-invalid"
    )

    with patch("app.main.run_safe_tests") as run:
        with pytest.raises(HTTPException) as raised:
            execute_security_tests(
                execution_request(),
                authorization=authorization,
            )

    assert raised.value.status_code == 401
    assert configured_token not in raised.value.detail
    run.assert_not_called()


def test_execute_tests_fails_closed_when_token_is_not_configured(monkeypatch):
    monkeypatch.delenv(EXECUTION_TOKEN_ENV_VAR, raising=False)

    with patch("app.main.run_safe_tests") as run:
        with pytest.raises(HTTPException) as raised:
            execute_security_tests(
                execution_request(),
                authorization=None,
            )

    assert raised.value.status_code == 503
    run.assert_not_called()


def test_execution_request_rejects_empty_or_oversized_inputs():
    with pytest.raises(ValidationError):
        ExecutionRequest(source_code="", test_code="assert True")
    with pytest.raises(ValidationError):
        ExecutionRequest(source_code="source", test_code="")
    with pytest.raises(ValidationError):
        ExecutionRequest(
            source_code="x" * (128 * 1024 + 1),
            test_code="assert True",
        )


def test_analyze_endpoint_response_shape_remains_unchanged():
    analysis = {
        "error": None,
        "findings": [],
        "report": "# Existing report",
    }

    with (
        patch("app.main.analyze_source", return_value=analysis),
        patch("app.main.run_safe_tests") as run,
    ):
        response = analyze_code(CodeRequest(code="value = 1"))

    assert response == {
        "message": "Code received successfully",
        "analysis": analysis,
    }
    run.assert_not_called()
