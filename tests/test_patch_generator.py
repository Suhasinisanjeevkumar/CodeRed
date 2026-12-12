from unittest.mock import patch

from review_engine.patch_generator import (
    generate_and_validate_patch,
    generate_patch,
    unified_diff,
    validate_patch,
)


def finding(issue_id, line_number, issue_text="Bandit finding"):
    return {
        "issue_id": issue_id,
        "issue_text": issue_text,
        "severity": "HIGH",
        "confidence": "HIGH",
        "line_number": line_number,
    }


def bandit_result(findings=None, error=None):
    return {
        "error": error,
        "findings": findings or [],
    }


def test_unified_diff_separates_single_line_replacement_without_trailing_newline():
    diff = unified_diff("old line", "new line")

    assert diff.endswith(
        "-old line\n"
        "\\ No newline at end of file\n"
        "+new line\n"
        "\\ No newline at end of file\n"
    )


def test_unified_diff_separates_multiline_replacement_without_trailing_newline():
    diff = unified_diff(
        "before\nold first\nold second",
        "before\nnew first\nnew second",
    )

    assert diff.endswith(
        " before\n"
        "-old first\n"
        "-old second\n"
        "\\ No newline at end of file\n"
        "+new first\n"
        "+new second\n"
        "\\ No newline at end of file\n"
    )


def test_unified_diff_handles_trailing_newline_and_preserves_patch_sources():
    source = "import hashlib\nvalue = hashlib.md5(data).hexdigest()\n"
    original_source = source

    result = generate_patch(source, finding("B324", 2))

    assert result["proposed_source"] == (
        "import hashlib\nvalue = hashlib.sha256(data).hexdigest()\n"
    )
    assert result["proposed_patch"].endswith(
        "-value = hashlib.md5(data).hexdigest()\n"
        "+value = hashlib.sha256(data).hexdigest()\n"
    )
    assert "\\ No newline at end of file" not in result["proposed_patch"]
    assert source == original_source


def test_generate_patch_diff_without_trailing_newline_preserves_source():
    source = "import hashlib\nvalue = hashlib.md5(data).hexdigest()"
    original_source = source

    result = generate_patch(source, finding("B324", 2))

    assert result["proposed_source"] == (
        "import hashlib\nvalue = hashlib.sha256(data).hexdigest()"
    )
    assert result["proposed_patch"].endswith(
        "-value = hashlib.md5(data).hexdigest()\n"
        "\\ No newline at end of file\n"
        "+value = hashlib.sha256(data).hexdigest()\n"
        "\\ No newline at end of file\n"
    )
    assert source == original_source


def test_generate_b307_patch():
    source = "value = eval(expression)\n"
    result = generate_patch(
        source,
        finding("B307", 1),
    )

    assert result["status"] == "UNSUPPORTED"
    assert result["proposed_source"] is None
    assert result["developer_review_required"] is True


def test_validate_b307_patch():
    source = 'value = eval("[1, 2]")\n'
    result = validate_patch(
        source,
        finding("B307", 1),
        scanner=lambda _path: bandit_result(),
    )

    assert result["status"] == "PATCH_GENERATED"
    assert result["syntax_valid"] is True
    assert result["original_finding_removed"] is True
    assert "ast.literal_eval" in result["proposed_source"]


def test_b307_dynamic_input_returns_conservative_recommendation():
    source = "def calculate(expression):\n"
    source += "    return eval(expression)\n"

    result = generate_patch(
        source,
        finding("B307", 2),
    )

    assert result["status"] == "UNSUPPORTED"
    assert result["proposed_source"] is None
    assert "developer review" in result["message"].lower()


def test_b307_literal_string_patch_is_generated():
    source = 'value = eval("[1, 2, 3]")\n'
    result = generate_patch(
        source,
        finding("B307", 1),
    )

    assert result["status"] == "PATCH_GENERATED"
    assert "ast.literal_eval" in result["proposed_source"]


def test_b307_arithmetic_expression_is_not_rewritten_as_literal_parsing():
    source = 'value = eval("1 + 2")\n'

    result = generate_patch(source, finding("B307", 1))

    assert result["status"] == "UNSUPPORTED"
    assert result["proposed_source"] is None


def test_b307_shadowed_eval_is_not_rewritten():
    source = (
        "def eval(value):\n"
        "    return value\n"
        'result = eval("[1]")\n'
    )

    result = generate_patch(source, finding("B307", 3))

    assert result["status"] == "UNSUPPORTED"
    assert result["proposed_source"] is None


def test_b307_multiple_calls_on_reported_line_are_not_guessed():
    source = 'first = eval("[1]"); second = eval(expression)\n'

    result = generate_patch(source, finding("B307", 1))

    assert result["status"] == "UNSUPPORTED"
    assert result["proposed_source"] is None


def test_b307_literal_patch_preserves_docstring_and_future_import():
    source = (
        '"""Module documentation."""\n'
        "from __future__ import annotations\n"
        'value = eval("[1, 2]")\n'
    )

    result = generate_patch(source, finding("B307", 3))

    assert result["status"] == "PATCH_GENERATED"
    assert result["proposed_source"].startswith(
        '"""Module documentation."""\n'
        "from __future__ import annotations\n"
        "import ast\n"
    )
    compile(result["proposed_source"], "<proposal>", "exec")


def test_b307_literal_only_intent_patch_is_generated():
    source = 'data = ast.literal_eval("[1, 2, 3]")\n'
    source += 'value = eval(data)\n'

    result = generate_patch(
        source,
        finding("B307", 2),
    )

    assert result["status"] == "UNSUPPORTED"
    assert result["proposed_source"] is None


def test_b307_semantic_behavior_change_requires_review():
    source = "def calculate(expression):\n"
    source += "    return eval(expression)\n"

    original_source = source
    result = generate_and_validate_patch(
        source,
        finding("B307", 2),
        scanner=lambda _path: bandit_result(),
    )

    assert source == original_source
    assert result["status"] == "UNSUPPORTED"
    assert result["proposed_source"] is None


def test_generate_b324_patch():
    source = "import hashlib\nvalue = hashlib.md5(data)\n"
    result = generate_patch(
        source,
        finding("B324", 2),
    )

    assert result["status"] == "PATCH_GENERATED"
    assert "hashlib.sha256" in result["proposed_source"]


def test_generate_b324_patch_for_chained_md5_call():
    source = (
        "import hashlib\n\n"
        "def get_hash(value):\n"
        "    return hashlib.md5(value.encode()).hexdigest()\n"
    )
    original_source = source
    result = generate_patch(
        source,
        finding("B324", 4),
    )

    assert result["status"] == "PATCH_GENERATED"
    assert "hashlib.sha256(value.encode()).hexdigest()" in (
        result["proposed_source"]
    )
    assert source == original_source


def test_generate_b324_patch_for_sha1_call():
    source = "import hashlib\nvalue = hashlib.sha1(data).hexdigest()\n"
    result = generate_patch(
        source,
        finding("B324", 2),
    )

    assert result["status"] == "PATCH_GENERATED"
    assert "hashlib.sha256(data).hexdigest()" in (
        result["proposed_source"]
    )


def test_generate_b324_patch_for_hashlib_new_md5():
    source = 'import hashlib\nvalue = hashlib.new("md5", data)\n'
    result = generate_patch(
        source,
        finding("B324", 2),
    )

    assert result["status"] == "PATCH_GENERATED"
    assert "hashlib.new(" in result["proposed_source"]
    assert "sha256" in result["proposed_source"]


def test_generate_b324_patch_for_hashlib_new_sha1_keyword():
    source = 'import hashlib\nvalue = hashlib.new(name="sha1", data=data)\n'
    result = generate_patch(
        source,
        finding("B324", 2),
    )

    assert result["status"] == "PATCH_GENERATED"
    assert "sha256" in result["proposed_source"]


def test_hashlib_new_usedforsecurity_false_patch():
    source = (
        "import hashlib\n"
        'value = hashlib.new("md5", data, usedforsecurity=False)\n'
    )
    result = generate_patch(
        source,
        finding("B324", 2),
    )

    assert result["status"] == "UNSUPPORTED"
    assert result["proposed_source"] is None


def test_patch_for_shadowed_md5_alias_is_unsupported():
    source = (
        "from hashlib import md5\n"
        "def md5(value):\n"
        "    return value\n"
        "result = md5(data)\n"
    )

    result = generate_patch(source, finding("B324", 4))

    assert result["status"] == "UNSUPPORTED"
    assert result["proposed_source"] is None


def test_b324_patch_preserves_future_import_order():
    source = (
        "from __future__ import annotations\n"
        "from hashlib import md5 as weak_hash\n"
        "result = weak_hash(data)\n"
    )

    result = generate_patch(source, finding("B324", 3))

    assert result["status"] == "PATCH_GENERATED"
    assert result["proposed_source"].startswith(
        "from __future__ import annotations\n"
        "import hashlib\n"
    )
    compile(result["proposed_source"], "<proposal>", "exec")


def test_b324_patch_with_aliased_hashlib_adds_unaliased_import():
    source = "import hashlib as h\nvalue = h.md5(data)\n"

    result = generate_patch(source, finding("B324", 2))

    assert result["status"] == "PATCH_GENERATED"
    assert result["proposed_source"].startswith(
        "import hashlib\nimport hashlib as h\n"
    )
    assert "hashlib.sha256(data)" in result["proposed_source"]


def test_b324_patch_preserves_unicode_before_ast_replacement():
    source = 'import hashlib\nlabel = "é"; value = hashlib.md5(data)\n'

    result = generate_patch(source, finding("B324", 2))

    assert result["status"] == "PATCH_GENERATED"
    assert result["proposed_source"] == (
        'import hashlib\nlabel = "é"; value = hashlib.sha256(data)\n'
    )


def test_patch_rejects_boolean_line_number():
    result = generate_patch(
        'value = eval("[1]")\n',
        finding("B307", True),
    )

    assert result["status"] == "UNSUPPORTED"
    assert result["proposed_source"] is None


def test_validate_unsupported_finding():
    result = generate_patch(
        "value = 1\n",
        finding("B999", 1),
    )

    assert result["status"] == "UNSUPPORTED"
    assert result["proposed_source"] is None


def test_generate_and_validate_unsupported_finding():
    result = generate_and_validate_patch(
        "value = 1\n",
        finding("B999", 1),
    )

    assert result["status"] == "UNSUPPORTED"
    assert result["proposed_source"] is None


def test_invalid_patch_syntax_is_validation_failed():
    source = "value = eval(expression)\n"
    generated = {
        "status": "PATCH_GENERATED",
        "proposed_source": "if True print('broken')\n",
        "proposed_patch": "invalid patch",
        "developer_review_required": True,
        "message": "Generated patch",
    }

    with patch(
        "review_engine.patch_generator.generate_patch",
        return_value=generated,
    ):
        result = validate_patch(
            source,
            finding("B307", 1),
        )

    assert result["status"] == "VALIDATION_FAILED"
    assert result["syntax_valid"] is False
    assert result["original_finding_removed"] is False


def test_validation_failure_when_bandit_still_finds_issue():
    source = 'value = eval("[1, 2]")\n'
    result = validate_patch(
        source,
        finding("B307", 1),
        scanner=lambda _path: bandit_result([
            finding("B307", 1),
        ]),
    )

    assert result["status"] == "VALIDATION_FAILED"
    assert result["syntax_valid"] is True
    assert result["original_finding_removed"] is False


def test_bandit_rescan_error_is_validation_failed():
    source = 'value = eval("[1, 2]")\n'
    result = validate_patch(
        source,
        finding("B307", 1),
        scanner=lambda _path: bandit_result(
            error="Bandit returned invalid JSON",
        ),
    )

    assert result["status"] == "VALIDATION_FAILED"
    assert result["syntax_valid"] is True
    assert result["bandit_rescan"]["error"] is not None
