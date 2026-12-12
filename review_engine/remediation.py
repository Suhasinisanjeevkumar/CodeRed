def get_source_line(source_code, line_number):
    """Return the exact source line for a finding without executing source."""
    lines = source_code.splitlines()

    if not isinstance(line_number, int):
        return None

    if 1 <= line_number <= len(lines):
        return lines[line_number - 1]

    return None


def explain_and_suggest(source_code, finding):
    """Create a simple remediation recommendation for a finding."""
    issue_id = finding.get("issue_id")
    line_number = finding.get("line_number")
    affected_line = get_source_line(source_code, line_number)

    recommendation_notice = (
        "Review required: this is a recommendation, "
        "not a guaranteed-safe fix."
    )

    if issue_id == "B307":
        return {
            "explanation": (
                "The finding identifies a call to eval(), which executes "
                "Python code represented by a string."
            ),
            "danger": (
                "Untrusted input passed to eval() can execute arbitrary "
                "Python code and create serious security risks."
            ),
            "affected_line": affected_line,
            "suggested_alternative": (
                "Replace eval() with explicit data parsing or a controlled "
                "allow-list of supported operations."
            ),
            "why_alternative_helps": (
                "Explicit parsing or dispatch limits input to known values "
                "and does not execute arbitrary Python code."
            ),
            "recommendation_notice": recommendation_notice,
        }

    if issue_id == "B324":
        return {
            "explanation": (
                "The finding identifies a weak hash algorithm such as MD5 "
                "or SHA1."
            ),
            "danger": (
                "Weak hashes have collision weaknesses and are not suitable "
                "for security-sensitive verification."
            ),
            "affected_line": affected_line,
            "suggested_alternative": (
                "Choose a replacement based on the use case. For non-password "
                "integrity checks, consider an approved modern digest such "
                "as SHA-256 if it is compatible. For password storage, use "
                "a dedicated password-hashing scheme rather than a fast "
                "general-purpose digest."
            ),
            "why_alternative_helps": (
                "A modern digest can improve collision resistance for "
                "integrity use, while password hashing requires a "
                "purpose-built scheme and application-specific parameters."
            ),
            "recommendation_notice": recommendation_notice,
        }

    return {
        "explanation": (
            f"No remediation template is available yet for issue {issue_id}."
        ),
        "danger": (
            "The finding may need additional review because Bandit found "
            "a potential security concern."
        ),
        "affected_line": affected_line,
        "suggested_alternative": None,
        "why_alternative_helps": (
            "No automatic alternative is suggested until a verified "
            "remediation template exists."
        ),
        "recommendation_notice": recommendation_notice,
    }
