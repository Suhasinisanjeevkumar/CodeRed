def _display(value, default="Not provided"):
    if value is None:
        return default
    if isinstance(value, (str, int, float, bool)):
        return str(value)
    return default


def _markdown_text(value):
    text = _display(value).replace("\r", " ").replace("\n", " ")
    special_characters = "\\`*_{}[]<>()#+-.!|"
    escaped = []

    for character in text:
        if character in special_characters:
            escaped.append("\\")
        escaped.append(character)

    return "".join(escaped)


def _longest_backtick_run(text):
    longest_run = 0
    current_run = 0

    for character in text:
        if character == "`":
            current_run += 1
            longest_run = max(longest_run, current_run)
        else:
            current_run = 0

    return longest_run


def _inline_code(value):
    text = _display(value).replace("\r", " ").replace("\n", " ")
    longest_backtick_run = _longest_backtick_run(text)
    delimiter = "`" * (longest_backtick_run + 1)

    if text.startswith("`") or text.endswith("`"):
        text = f" {text} "

    return f"{delimiter}{text}{delimiter}"


def _code_block(value, language=""):
    text = _display(value, default="")
    fence = "`" * max(3, _longest_backtick_run(text) + 1)
    separator = "" if text.endswith(("\n", "\r")) else "\n"
    return f"{fence}{language}\n{text}{separator}{fence}"


def _verification_status_counts(findings):
    counts = {
        "VERIFIED": 0,
        "UNVERIFIED": 0,
        "FALSE_POSITIVE": 0,
    }
    other_count = 0

    for finding in findings:
        if not isinstance(finding, dict):
            other_count += 1
            continue

        status = finding.get("verification_status")
        if isinstance(status, str) and status in counts:
            counts[status] += 1
        else:
            other_count += 1

    return counts, other_count


def _scan_status(analysis, findings_are_valid):
    if "error" in analysis:
        error = analysis.get("error")
        if isinstance(error, str) and error:
            return "FAILED", error
        if error is not None and not isinstance(error, str):
            return "INCOMPLETE", "Scan error data is malformed."
    if not findings_are_valid:
        return "INCOMPLETE", "Findings data is missing or malformed."
    return "COMPLETED", None


def _severity_groups(findings):
    groups = {}

    for finding in findings:
        if isinstance(finding, dict):
            severity = _display(finding.get("severity"))
        else:
            severity = "Invalid finding data"
        groups.setdefault(severity, []).append(finding)

    priority = {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 2,
        "LOW": 3,
        "INFO": 4,
        "NOT PROVIDED": 5,
        "INVALID FINDING DATA": 6,
    }
    return sorted(
        groups.items(),
        key=lambda item: (
            priority.get(item[0].upper(), 7),
            item[0].upper(),
        ),
    )


def _yes_no(value):
    if value is True:
        return "Yes"
    if value is False:
        return "No"
    return "Not reported"


def _format_remediation(finding):
    remediation = finding.get("remediation")
    if not isinstance(remediation, dict):
        return ["- Remediation: Not provided."]

    lines = []
    for label, key in (
        ("Recommendation", "suggested_alternative"),
        ("Why", "why_alternative_helps"),
        ("Notice", "recommendation_notice"),
    ):
        value = remediation.get(key)
        if value is not None:
            lines.append(f"- **{label}:** {_markdown_text(value)}")

    if not lines:
        lines.append("- Remediation: Not provided.")
    return lines


def _format_patch(finding):
    patch = finding.get("patch")
    if not isinstance(patch, dict):
        return ["- Patch status: Not provided."]

    status = _display(patch.get("status"))
    lines = [f"- **Patch status:** {_inline_code(status)}"]

    if status == "UNSUPPORTED":
        syntax_text = "Not attempted"
        rescan_text = "Not run"
        original_finding_text = "Not evaluated"
    else:
        syntax_valid = patch.get("syntax_valid")
        if syntax_valid is True:
            syntax_text = "Passed"
        elif syntax_valid is False:
            syntax_text = "Failed"
        else:
            syntax_text = "Not reported"

        rescan = patch.get("bandit_rescan")
        if not isinstance(rescan, dict):
            rescan_text = "Not run or not reported"
        elif rescan.get("error"):
            rescan_text = (
                "Failed: " + _markdown_text(rescan.get("error"))
            )
        elif isinstance(rescan.get("findings"), list):
            rescan_text = (
                "Completed; "
                f"{len(rescan['findings'])} finding(s) returned by Bandit"
            )
        else:
            rescan_text = "Incomplete result"

        if (
            not isinstance(rescan, dict)
            or rescan.get("error")
            or not isinstance(rescan.get("findings"), list)
            or not isinstance(patch.get("original_finding_removed"), bool)
        ):
            original_finding_text = "Not evaluated"
        else:
            original_finding_text = _yes_no(
                not patch["original_finding_removed"]
            )

    lines.append(f"- **Syntax validation:** {syntax_text}")
    lines.append(f"- **Bandit rescan:** {rescan_text}")
    lines.append(
        "- **Original finding remains after rescan:** "
        f"{original_finding_text}"
    )

    if patch.get("developer_review_required") is True:
        lines.append("- **Developer review:** Required.")
    elif patch.get("developer_review_required") is False:
        lines.append("- **Developer review:** Not flagged by patch result.")
    else:
        lines.append("- **Developer review:** Not reported.")

    if status == "VALIDATED":
        lines.append(
            "- Validation covers syntax and the Bandit rescan only; it "
            "does not establish behavioral correctness or guarantee "
            "security."
        )
    elif status == "PATCH_GENERATED":
        lines.append(
            "- A proposed patch was generated; it has not been behaviorally "
            "validated."
        )
    elif status == "VALIDATION_FAILED":
        lines.append("- Patch validation failed; see the results above.")
    elif status == "UNSUPPORTED":
        lines.append(
            "- No supported patch was generated; this is not a successful "
            "remediation."
        )

    proposed_patch = patch.get("proposed_patch")
    if (
        status != "UNSUPPORTED"
        and isinstance(proposed_patch, str)
        and proposed_patch
    ):
        lines.extend([
            "",
            "**Proposed diff:**",
            "",
            _code_block(proposed_patch, "diff"),
        ])

    return lines


def _format_test_suggestions(finding):
    result = finding.get("test_suggestions")
    if not isinstance(result, dict):
        return ["- Test suggestions: Not provided."]

    status = _display(result.get("status"))
    execution_status = _display(result.get("execution_status"))
    lines = [
        f"- **Suggestion status:** {_inline_code(status)}",
        f"- **Execution status:** {_inline_code(execution_status)}",
    ]

    if result.get("developer_review_required") is True:
        lines.append("- **Developer review:** Required.")

    suggestions = result.get("suggestions")
    if not isinstance(suggestions, list):
        lines.append("- Suggestion details are missing or malformed.")
    elif not suggestions:
        message = result.get("message")
        lines.append(
            "- No test scenarios were provided. "
            + (
                _markdown_text(message)
                if message is not None
                else "No additional details were provided."
            )
        )
    else:
        if execution_status == "NOT_RUN":
            scenario_heading = "- Suggested scenarios (not executed):"
        else:
            scenario_heading = (
                "- Suggested scenarios (execution status: "
                f"{_markdown_text(execution_status)}):"
            )
        lines.append(scenario_heading)
        for suggestion in suggestions:
            if not isinstance(suggestion, dict):
                lines.append("  - Invalid suggestion data.")
                continue
            name = _inline_code(suggestion.get("test_name"))
            lines.append(f"  - {name}")
            for label, key in (
                ("Purpose", "purpose"),
                ("Input/scenario", "input_or_scenario"),
                ("Expected behavior", "expected_behavior"),
                ("Security property", "security_property"),
            ):
                if suggestion.get(key) is not None:
                    lines.append(
                        f"    - **{label}:** "
                        f"{_markdown_text(suggestion.get(key))}"
                    )
            if suggestion.get("developer_review_required") is True:
                lines.append("    - **Developer review:** Required.")

    message = result.get("message")
    if message:
        lines.append(f"- {_markdown_text(message)}")
    return lines


def _format_finding(finding, index):
    if not isinstance(finding, dict):
        return [
            f"### Finding {index} - Invalid finding data",
            "",
            "This finding entry is malformed; its details cannot be "
            "reported reliably.",
        ]

    issue_id = _inline_code(finding.get("issue_id"))
    severity = _inline_code(finding.get("severity"))
    lines = [
        f"### Finding {index} - {severity} - {issue_id}",
        "",
        f"- **Description:** {_markdown_text(finding.get('issue_text'))}",
        f"- **Line number:** {_inline_code(finding.get('line_number'))}",
        "- **Verification status:** "
        f"{_inline_code(finding.get('verification_status'))}",
    ]

    remediation = finding.get("remediation")
    source_line = (
        remediation.get("affected_line")
        if isinstance(remediation, dict)
        else None
    )
    if isinstance(source_line, str):
        lines.extend([
            "- **Source line:**",
            "",
            _code_block(source_line, "python"),
        ])
    else:
        lines.append("- **Source line:** Not provided.")

    lines.extend(["", "#### Remediation", ""])
    lines.extend(_format_remediation(finding))
    lines.extend(["", "#### Patch generation and validation", ""])
    lines.extend(_format_patch(finding))
    lines.extend(["", "#### Suggested security tests", ""])
    lines.extend(_format_test_suggestions(finding))
    return lines


def generate_security_review_report(analysis):
    """Render existing analysis results as a Markdown security report."""
    if not isinstance(analysis, dict):
        analysis = {}
        findings_are_valid = False
        findings = []
        malformed_input = True
    else:
        malformed_input = False
        findings_are_valid = isinstance(analysis.get("findings"), list)
        findings = analysis.get("findings", [])
        if not findings_are_valid:
            findings = []

    scan_status, scan_error = _scan_status(analysis, findings_are_valid)
    status_counts, other_status_count = _verification_status_counts(findings)

    if findings_are_valid:
        if scan_status == "FAILED" and not findings:
            total_findings = "Unavailable (scan failed)"
            verification_counts = {
                key: "Unavailable (scan failed)"
                for key in status_counts
            }
            other_verification_count = "Unavailable (scan failed)"
        else:
            total_findings = str(len(findings))
            verification_counts = {
                key: str(value)
                for key, value in status_counts.items()
            }
            other_verification_count = str(other_status_count)
    else:
        total_findings = "Unavailable"
        verification_counts = {
            key: "Unavailable"
            for key in status_counts
        }
        other_verification_count = "Unavailable"

    lines = [
        "# CodeRed Security Review Report",
        "",
        "## Scan summary",
        "",
        f"- **Scan status:** {_inline_code(scan_status)}",
        f"- **Total findings:** {total_findings}",
        f"- **VERIFIED:** {verification_counts['VERIFIED']}",
        f"- **UNVERIFIED:** {verification_counts['UNVERIFIED']}",
        f"- **FALSE_POSITIVE:** {verification_counts['FALSE_POSITIVE']}",
        "- **Other or missing verification status:** "
        f"{other_verification_count}",
    ]

    if malformed_input:
        lines.append(
            "- Analysis input was invalid; report details are incomplete."
        )
    if scan_error:
        lines.append(f"- **Scan error:** {_markdown_text(scan_error)}")
    if scan_status == "FAILED" and findings:
        lines.append(
            "- Finding data was supplied with a failed scan and may be "
            "partial."
        )
    if scan_status == "COMPLETED" and not findings:
        lines.append(
            "- Bandit reported no findings. This is not a guarantee that "
            "the source is secure."
        )

    lines.extend([
        "",
        "## Findings by severity",
        "",
    ])
    if not findings:
        lines.append("No finding details are available.")
    else:
        for severity, grouped_findings in _severity_groups(findings):
            lines.extend([
                f"### {_markdown_text(severity)}",
                "",
            ])
            for finding_index, finding in enumerate(findings, start=1):
                if (
                    isinstance(finding, dict)
                    and _display(finding.get("severity")) == severity
                ) or (
                    not isinstance(finding, dict)
                    and severity == "Invalid finding data"
                ):
                    lines.extend(_format_finding(finding, finding_index))
                    lines.append("")

    lines.extend([
        "",
        "## Developer review requirements",
        "",
        "- Review every remediation and proposed patch against the "
        "application's behavior and threat model.",
        "- Confirm application-specific input, output, compatibility, and "
        "migration expectations before implementing suggested tests or "
        "hash changes.",
        "- Treat successful syntax and Bandit checks as limited validation, "
        "not proof of behavioral correctness or security.",
        "",
        "## Known limitations",
        "",
        "- Bandit and the independent verifier provide static-analysis "
        "evidence; they do not prove exploitability or the absence of "
        "security issues.",
        "- Verification is limited to the patterns supported by the "
        "verifier; UNVERIFIED means the evidence was inconclusive.",
        "- Patch syntax and Bandit checks do not prove behavioral "
        "correctness or guarantee a secure fix.",
        "- Suggested security tests are scenarios only and are not "
        "executed by CodeRed.",
        "- Remediation and patch suggestions require developer review and "
        "application-specific validation.",
    ])

    return "\n".join(lines)
