import ast
import hashlib
from typing import Any

from verification.finding_verifier import verify_finding


B307_MARKER_ASSERTION_MESSAGE = (
    "controlled expression was executed by the B307 statement"
)
B307_TEST_BEHAVIOR = (
    "A completed test with exit code 0 establishes that the controlled "
    "in-memory marker remained absent. A specific controlled marker assertion "
    "establishes detection. Other nonzero exits are inconclusive. This probe "
    "does not establish that the finding is fixed or that other input paths "
    "are safe."
)


class B307TestTemplateError(ValueError):
    """The B307 finding is not supported by the reviewed test template."""


def generate_b307_test_artifact(
    source_code: str,
    finding: dict[str, Any],
) -> dict[str, Any]:
    if finding.get("issue_id") != "B307":
        raise B307TestTemplateError(
            "The test template requires a B307 finding."
        )

    verification = verify_finding(source_code, finding)
    if verification["status"] != "VERIFIED":
        raise B307TestTemplateError(
            "The supplied B307 finding is not AST-verified."
        )

    line_number = finding["line_number"]
    try:
        syntax_tree = ast.parse(source_code)
    except SyntaxError as error:
        raise B307TestTemplateError(
            "The source could not be parsed for the B307 test template."
        ) from error

    statements = [
        statement
        for statement in syntax_tree.body
        if statement.lineno <= line_number <= statement.end_lineno
    ]
    if (
        len(statements) != 1
        or statements[0].lineno != line_number
        or statements[0].end_lineno != line_number
    ):
        raise B307TestTemplateError(
            "The B307 template supports only a single top-level statement "
            "on the finding line."
        )

    statement = statements[0]
    if isinstance(statement, ast.Assign):
        if (
            len(statement.targets) != 1
            or not isinstance(statement.targets[0], ast.Name)
        ):
            raise B307TestTemplateError(
                "The B307 template supports only a simple assignment target."
            )
        call = statement.value
    elif isinstance(statement, ast.Expr):
        call = statement.value
    else:
        raise B307TestTemplateError(
            "The B307 template supports only a direct expression or "
            "assignment."
        )

    if (
        not isinstance(call, ast.Call)
        or call.lineno != line_number
        or not isinstance(call.func, ast.Name)
        or call.func.id != "eval"
        or len(call.args) != 1
        or not isinstance(call.args[0], ast.Name)
        or call.args[0].id != "expression"
        or call.keywords
    ):
        raise B307TestTemplateError(
            "The B307 template supports only eval(expression) with the "
            "built-in eval."
        )

    statement_text = source_code.splitlines()[line_number - 1].strip()
    test_code = (
        "events = []\n"
        "namespace = {\n"
        "    \"expression\": \"events.append('controlled-eval-executed')\",\n"
        "    \"events\": events,\n"
        "}\n"
        "try:\n"
        f"    exec({statement_text!r}, namespace)\n"
        "except Exception:\n"
        "    pass\n"
        "assert events == [], "
        f'"{B307_MARKER_ASSERTION_MESSAGE}"\n'
    )

    source_sha256 = hashlib.sha256(source_code.encode("utf-8")).hexdigest()
    test_sha256 = hashlib.sha256(test_code.encode("utf-8")).hexdigest()
    identity = f"B307\0{line_number}\0{source_sha256}"
    finding_id = "B307-" + hashlib.sha256(
        identity.encode("ascii")
    ).hexdigest()

    return {
        "finding_id": finding_id,
        "issue_id": "B307",
        "line_number": line_number,
        "source_sha256": source_sha256,
        "test_sha256": test_sha256,
        "verification": verification,
        "test_code": test_code,
        "behavior": B307_TEST_BEHAVIOR,
    }


def classify_execution_outcome(result: dict[str, Any]) -> str:
    if not isinstance(result, dict):
        return "ERROR"
    if result.get("status") == "TIMED_OUT":
        return "TIMED_OUT"
    if result.get("status") == "COMPLETED":
        exit_code = result.get("exit_code")
        if isinstance(exit_code, int) and not isinstance(exit_code, bool):
            return "PASS" if exit_code == 0 else "FAIL"
    return "ERROR"


def classify_b307_execution(result: dict[str, Any]) -> dict[str, str]:
    classification = {
        "execution_status": "ERROR",
        "test_result": "INCONCLUSIVE",
        "vulnerability_detection": "INCONCLUSIVE",
    }
    if not isinstance(result, dict):
        return classification

    status = result.get("status")
    if status == "TIMED_OUT":
        classification["execution_status"] = "TIMED_OUT"
        return classification
    if status != "COMPLETED":
        return classification

    classification["execution_status"] = "COMPLETED"
    exit_code = result.get("exit_code")
    if (
        not isinstance(exit_code, int)
        or isinstance(exit_code, bool)
    ):
        return classification

    if exit_code == 0:
        classification["test_result"] = "PASS"
        classification["vulnerability_detection"] = "NOT_DETECTED"
        return classification

    classification["test_result"] = "FAIL"
    stderr = result.get("stderr")
    if (
        isinstance(stderr, str)
        and B307_MARKER_ASSERTION_MESSAGE in stderr
    ):
        classification["vulnerability_detection"] = "DETECTED"
    return classification
