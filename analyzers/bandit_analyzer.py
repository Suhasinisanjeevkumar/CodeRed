import json
import subprocess
import sys
from pathlib import Path


BANDIT_TIMEOUT_SECONDS = 30


def _stream_text(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").strip()
    if isinstance(value, str):
        return value.strip()
    return ""


def scan_file(file_path):
    """Run Bandit on a Python file and return structured findings."""
    path = Path(file_path)

    if not path.is_file():
        return {
            "error": f"File not found: {file_path}",
            "findings": [],
        }

    command = [
        sys.executable,
        "-m",
        "bandit",
        "-f",
        "json",
        str(path),
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            shell=False,
            timeout=BANDIT_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as error:
        detail = _stream_text(error.stderr) or _stream_text(error.stdout)
        message = (
            f"Bandit timed out after {BANDIT_TIMEOUT_SECONDS} seconds."
        )
        if detail:
            message = f"{message} {detail}"
        return {
            "error": message,
            "findings": [],
        }
    except OSError as error:
        return {
            "error": f"Could not run Bandit: {error}",
            "findings": [],
        }

    if result.returncode not in (0, 1):
        error_text = _stream_text(result.stderr)
        return {
            "error": error_text or (
                f"Bandit failed with return code {result.returncode}"
            ),
            "findings": [],
        }

    if not isinstance(result.stdout, str):
        return {
            "error": "Bandit returned invalid JSON",
            "findings": [],
        }

    try:
        bandit_report = json.loads(result.stdout)
    except json.JSONDecodeError:
        error_text = _stream_text(result.stderr)
        return {
            "error": error_text or "Bandit returned invalid JSON",
            "findings": [],
        }

    if not isinstance(bandit_report, dict):
        error_text = _stream_text(result.stderr)
        return {
            "error": error_text or "Bandit returned invalid JSON",
            "findings": [],
        }

    results = bandit_report.get("results")
    if not isinstance(results, list):
        return {
            "error": "Bandit report is missing a valid results list.",
            "findings": [],
        }

    errors = bandit_report.get("errors", [])
    if not isinstance(errors, list):
        return {
            "error": "Bandit report contains malformed error data.",
            "findings": [],
        }
    if errors:
        details = "; ".join(
            _stream_text(issue.get("reason"))
            or _stream_text(issue.get("error"))
            or "Unknown Bandit scan error"
            for issue in errors
            if isinstance(issue, dict)
        )
        return {
            "error": details or "Bandit reported scan errors.",
            "findings": [],
        }

    findings = []
    for issue in results:
        if not isinstance(issue, dict):
            return {
                "error": "Bandit report contains a malformed finding.",
                "findings": [],
            }
        required_fields = (
            "test_id",
            "issue_text",
            "issue_severity",
            "issue_confidence",
            "line_number",
        )
        if any(field not in issue for field in required_fields):
            return {
                "error": "Bandit report contains an incomplete finding.",
                "findings": [],
            }
        if (
            not isinstance(issue["test_id"], str)
            or not isinstance(issue["issue_text"], str)
            or not isinstance(issue["issue_severity"], str)
            or not isinstance(issue["issue_confidence"], str)
            or not isinstance(issue["line_number"], int)
            or isinstance(issue["line_number"], bool)
            or issue["line_number"] < 1
        ):
            return {
                "error": "Bandit report contains invalid finding fields.",
                "findings": [],
            }
        findings.append(
            {
                "issue_id": issue.get("test_id"),
                "issue_text": issue.get("issue_text"),
                "severity": issue.get("issue_severity"),
                "confidence": issue.get("issue_confidence"),
                "line_number": issue.get("line_number"),
            }
        )

    return {
        "error": None,
        "findings": findings,
    }
