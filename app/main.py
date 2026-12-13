from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi import FastAPI
from pydantic import BaseModel, Field
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from analyzers.bandit_analyzer import scan_file
from review_engine.patch_generator import generate_and_validate_patch
from review_engine.remediation import explain_and_suggest
from review_engine.security_test_generator import (
    generate_security_test_suggestions,
)
from review_engine.report_generator import generate_security_review_report
from verification.finding_verifier import verify_finding


# Create the FastAPI application with a title shown in the API documentation.
app = FastAPI(title="CodeRed API")
FRONTEND_DIRECTORY = Path(__file__).resolve().parent.parent / "frontend"
app.mount(
    "/assets",
    StaticFiles(directory=FRONTEND_DIRECTORY / "assets"),
    name="frontend-assets",
)


class CodeRequest(BaseModel):
    code: str = Field(..., min_length=1)


def analyze_source(source_code):
    """Scan source with Bandit and attach independent AST verification."""
    with TemporaryDirectory(prefix="codered-") as temporary_directory:
        temporary_file = Path(temporary_directory) / "submitted_code.py"
        temporary_file.write_text(source_code, encoding="utf-8")
        scan_result = scan_file(str(temporary_file))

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
