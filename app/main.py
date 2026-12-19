import os
import secrets
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from analyzers.bandit_analyzer import scan_file
from execution.docker_executor import (
    ContainerCleanupError,
    ExecutionUnavailableError,
    InvalidExecutionInput,
    execute_tests as run_safe_tests,
)
from review_engine.patch_generator import generate_and_validate_patch
from review_engine.remediation import explain_and_suggest
from review_engine.security_test_generator import (
    generate_security_test_suggestions,
)
from review_engine.report_generator import generate_security_review_report
from review_engine.llm_review import (
    LLMReviewInputError,
    LLMReviewResponseError,
    LLMReviewTimeoutError,
    LLMReviewUnavailableError,
    review_source,
)
from review_engine.b307_test_template import (
    B307TestTemplateError,
    classify_b307_execution,
    classify_execution_outcome,
    generate_b307_test_artifact,
)
from verification.finding_verifier import verify_finding


# Create the FastAPI application with a title shown in the API documentation.
app = FastAPI(title="CodeRed API")
EXECUTION_TOKEN_ENV_VAR = "CODERED_EXECUTION_TOKEN"
LLM_TOKEN_ENV_VAR = "CODERED_LLM_TOKEN"
FRONTEND_DIRECTORY = Path(__file__).resolve().parent.parent / "frontend"
app.mount(
    "/assets",
    StaticFiles(directory=FRONTEND_DIRECTORY / "assets"),
    name="frontend-assets",
)


class CodeRequest(BaseModel):
    code: str = Field(..., min_length=1)


class LLMReviewRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=32 * 1024)


class ExecutionRequest(BaseModel):
    source_code: str = Field(..., min_length=1, max_length=128 * 1024)
    test_code: str | None = Field(
        default=None,
        min_length=1,
        max_length=128 * 1024,
    )
    finding: "B307FindingReference | None" = None


class B307FindingReference(BaseModel):
    issue_id: Literal["B307"]
    line_number: int = Field(..., ge=1)


def _scan_source(source_code):
    with TemporaryDirectory(prefix="codered-") as temporary_directory:
        temporary_file = Path(temporary_directory) / "submitted_code.py"
        temporary_file.write_text(source_code, encoding="utf-8")
        return scan_file(str(temporary_file))


def analyze_source(source_code):
    """Scan source with Bandit and attach independent AST verification."""
    scan_result = _scan_source(source_code)

    if scan_result["error"] is not None:
        analysis = {
            "error": scan_result["error"],
            "findings": [],
        }
        analysis["report"] = generate_security_review_report(analysis)
        return analysis

    combined_findings = []

    for finding in scan_result["findings"]:
        verification = verify_finding(source_code, finding)
        remediation = explain_and_suggest(source_code, finding)
        test_suggestions = generate_security_test_suggestions(
            source_code,
            finding,
        )
        patch_result = generate_and_validate_patch(
            source_code,
            finding,
            scanner=scan_file,
        )

        combined_findings.append({
            "issue_id": finding.get("issue_id"),
            "issue_text": finding.get("issue_text"),
            "severity": finding.get("severity"),
            "confidence": finding.get("confidence"),
            "line_number": finding.get("line_number"),
            "verification_status": verification["status"],
            "remediation": remediation,
            "test_suggestions": test_suggestions,
            "patch": patch_result,
        })

    analysis = {
        "error": None,
        "findings": combined_findings,
    }
    analysis["report"] = generate_security_review_report(analysis)
    return analysis


@app.get("/")
def read_root():
    # This endpoint confirms that the API is running.
    return {"message": "CodeRed API is running"}


@app.get("/dashboard", include_in_schema=False)
def read_dashboard():
    return FileResponse(FRONTEND_DIRECTORY / "index.html")


@app.get("/health")
def health_check():
    # This endpoint provides a simple health status for monitoring.
    return {"status": "healthy"}


@app.post("/analyze")
def analyze_code(request: CodeRequest):
    # Pydantic validates request.code before this function runs.
    analysis = analyze_source(request.code)

    return {
        "message": "Code received successfully",
        "analysis": analysis,
    }


def _require_execution_authorization(authorization: str | None) -> None:
    configured_token = os.environ.get(EXECUTION_TOKEN_ENV_VAR)
    if not configured_token:
        raise HTTPException(
            status_code=503,
            detail="Execution authorization is not configured.",
        )

    scheme, separator, supplied_token = (authorization or "").partition(" ")
    if (
        scheme.lower() != "bearer"
        or not separator
        or not supplied_token
        or not secrets.compare_digest(
            supplied_token.encode("utf-8"),
            configured_token.encode("utf-8"),
        )
    ):
        raise HTTPException(
            status_code=401,
            detail="Missing or invalid execution authorization.",
            headers={"WWW-Authenticate": "Bearer"},
        )


def _require_llm_authorization(authorization: str | None) -> None:
    configured_token = os.environ.get(LLM_TOKEN_ENV_VAR)
    if not configured_token:
        raise HTTPException(
            status_code=503,
            detail="LLM review authorization is not configured.",
        )

    scheme, separator, supplied_token = (authorization or "").partition(" ")
    if (
        scheme.lower() != "bearer"
        or not separator
        or not supplied_token
        or not secrets.compare_digest(
            supplied_token.encode("utf-8"),
            configured_token.encode("utf-8"),
        )
    ):
        raise HTTPException(
            status_code=401,
            detail="Missing or invalid LLM review authorization.",
            headers={"WWW-Authenticate": "Bearer"},
        )


@app.post("/llm-review")
def llm_review_code(
    request: LLMReviewRequest,
    authorization: str | None = Header(default=None),
):
    _require_llm_authorization(authorization)

    try:
        review = review_source(request.code)
    except LLMReviewInputError as error:
        raise HTTPException(
            status_code=422,
            detail="Invalid AI review input.",
        ) from error
    except LLMReviewTimeoutError as error:
        raise HTTPException(
            status_code=504,
            detail="AI review timed out.",
        ) from error
    except LLMReviewUnavailableError as error:
        raise HTTPException(
            status_code=503,
            detail="AI review service is unavailable.",
        ) from error
    except LLMReviewResponseError as error:
        raise HTTPException(
            status_code=502,
            detail="AI review response was invalid.",
        ) from error

    return {
        "message": "LLM review completed",
        "review": review,
    }


def _b307_finding_evidence(
    artifact,
    suggestion,
    outcome,
    execution_status,
    test_result,
    vulnerability_detection,
    error=None,
):
    evidence = {
        "finding_id": artifact["finding_id"],
        "issue_id": artifact["issue_id"],
        "line_number": artifact["line_number"],
        "source_sha256": artifact["source_sha256"],
        "test_sha256": artifact["test_sha256"],
        "verification": artifact["verification"],
        "suggestion": suggestion,
        "generated_test_code": artifact["test_code"],
        "behavior_tested": artifact["behavior"],
        "outcome": outcome,
        "execution_status": execution_status,
        "test_result": test_result,
        "vulnerability_detection": vulnerability_detection,
    }
    if error is not None:
        evidence["error"] = str(error)
    return evidence


def _raise_b307_execution_error(error, status_code, artifact, suggestion):
    evidence = _b307_finding_evidence(
        artifact,
        suggestion,
        "ERROR",
        "ERROR",
        "INCONCLUSIVE",
        "INCONCLUSIVE",
        error,
    )
    raise HTTPException(
        status_code=status_code,
        detail={
            "outcome": "ERROR",
            "finding_evidence": evidence,
            "error": str(error),
        },
    ) from error


@app.post("/execute-tests")
def execute_security_tests(
    request: ExecutionRequest,
    authorization: str | None = Header(default=None),
):
    _require_execution_authorization(authorization)

    if (request.finding is None) == (request.test_code is None):
        raise HTTPException(
            status_code=422,
            detail=(
                "Provide either test_code or a B307 finding reference, "
                "but not both."
            ),
        )

    if request.finding is None:
        try:
            result = run_safe_tests(
                request.source_code,
                request.test_code,
            )
        except InvalidExecutionInput as error:
            raise HTTPException(
                status_code=422,
                detail=str(error),
            ) from error
        except ExecutionUnavailableError as error:
            raise HTTPException(
                status_code=503,
                detail=str(error),
            ) from error
        except ContainerCleanupError as error:
            raise HTTPException(
                status_code=500,
                detail=str(error),
            ) from error

        message = (
            "Test execution timed out"
            if result["status"] == "TIMED_OUT"
            else "Test execution completed"
        )
        return {
            "message": message,
            "execution": result,
        }

    scan_result = _scan_source(request.source_code)
    if scan_result["error"] is not None:
        raise HTTPException(
            status_code=503,
            detail="Bandit could not confirm the requested B307 finding.",
        )
    finding = next(
        (
            candidate
            for candidate in scan_result["findings"]
            if candidate.get("issue_id") == "B307"
            and candidate.get("line_number") == request.finding.line_number
        ),
        None,
    )
    if finding is None:
        raise HTTPException(
            status_code=422,
            detail="No B307 finding was found at the requested line.",
        )

    try:
        artifact = generate_b307_test_artifact(
            request.source_code,
            finding,
        )
    except B307TestTemplateError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error

    suggestion_result = generate_security_test_suggestions(
        request.source_code,
        finding,
    )
    suggestion = next(
        (
            item
            for item in suggestion_result.get("suggestions", [])
            if item.get("test_name")
            == "test_eval_input_cannot_execute_arbitrary_code"
        ),
        None,
    )
    if suggestion is None:
        raise HTTPException(
            status_code=422,
            detail="The B307 security test suggestion is unavailable.",
        )

    try:
        result = run_safe_tests(
            request.source_code,
            artifact["test_code"],
        )
    except InvalidExecutionInput as error:
        _raise_b307_execution_error(error, 422, artifact, suggestion)
    except ExecutionUnavailableError as error:
        _raise_b307_execution_error(error, 503, artifact, suggestion)
    except ContainerCleanupError as error:
        _raise_b307_execution_error(error, 500, artifact, suggestion)
    except Exception as error:
        _raise_b307_execution_error(error, 500, artifact, suggestion)

    message = (
        "Test execution timed out"
        if result["status"] == "TIMED_OUT"
        else "Test execution completed"
    )
    classification = classify_b307_execution(result)
    return {
        "message": message,
        "execution": result,
        "finding_evidence": _b307_finding_evidence(
            artifact,
            suggestion,
            classify_execution_outcome(result),
            classification["execution_status"],
            classification["test_result"],
            classification["vulnerability_detection"],
        ),
    }
