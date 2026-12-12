import ast
import difflib
import re
from tempfile import TemporaryDirectory
from pathlib import Path

from analyzers.bandit_analyzer import scan_file
from verification.finding_verifier import verify_finding


WEAK_HASH_ALGORITHMS = {"md4", "md5", "sha", "sha1"}


def source_line(source_code, line_number):
    lines = source_code.splitlines()

    if isinstance(line_number, int) and 1 <= line_number <= len(lines):
        return lines[line_number - 1]

    return None


def _ast_column_index(line, byte_column):
    return len(line.encode("utf-8")[:byte_column].decode("utf-8"))


def _module_import_index(lines, syntax_tree):
    insert_at = 1 if lines and lines[0].startswith("#!") else 0

    for index, line in enumerate(lines[:2]):
        if re.search(r"coding[:=]\s*[-\w.]+", line):
            insert_at = max(insert_at, index + 1)

    if syntax_tree.body:
        first_statement = syntax_tree.body[0]
        if (
            isinstance(first_statement, ast.Expr)
            and isinstance(first_statement.value, ast.Constant)
            and isinstance(first_statement.value.value, str)
        ):
            insert_at = max(insert_at, first_statement.end_lineno)

    for node in syntax_tree.body:
        if (
            isinstance(node, ast.ImportFrom)
            and node.module == "__future__"
        ):
            insert_at = max(insert_at, node.end_lineno)

    return min(insert_at, len(lines))


def _has_module_import(syntax_tree, module_name):
    return any(
        isinstance(node, ast.Import)
        and any(
            item.name == module_name
            and item.asname in (None, module_name)
            for item in node.names
        )
        for node in syntax_tree.body
    )


def _insert_module_import(source_code, module_name):
    try:
        syntax_tree = ast.parse(source_code)
    except SyntaxError:
        return source_code

    if _has_module_import(syntax_tree, module_name):
        return source_code

    lines = source_code.splitlines(keepends=True)
    insert_at = _module_import_index(lines, syntax_tree)
    newline = "\r\n" if "\r\n" in source_code else "\n"

    if (
        insert_at > 0
        and not lines[insert_at - 1].endswith(("\n", "\r"))
    ):
        lines[insert_at - 1] += newline

    lines.insert(insert_at, f"import {module_name}{newline}")
    return "".join(lines)


def ensure_ast_import(source_code):
    return _insert_module_import(source_code, "ast")


def ensure_hashlib_import(source_code):
    return _insert_module_import(source_code, "hashlib")


def literal_eval_candidate(source_code, line_number):
    if (
        not isinstance(source_code, str)
        or not isinstance(line_number, int)
        or isinstance(line_number, bool)
    ):
        return None

    try:
        syntax_tree = ast.parse(source_code)
    except SyntaxError:
        return None

    eval_aliases = set()
    builtins_aliases = {"builtins"}

    for node in ast.walk(syntax_tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.name == "builtins":
                    builtins_aliases.add(item.asname or "builtins")
        elif (
            isinstance(node, ast.ImportFrom)
            and node.level == 0
            and node.module == "builtins"
        ):
            for item in node.names:
                if item.name == "eval":
                    eval_aliases.add(item.asname or item.name)

    eval_calls = []
    for node in ast.walk(syntax_tree):
        if not isinstance(node, ast.Call) or node.lineno != line_number:
            continue

        if (
            isinstance(node.func, ast.Name)
            and node.func.id in {"eval"} | eval_aliases
        ) or (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "eval"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in builtins_aliases
        ):
            eval_calls.append(node)

    if len(eval_calls) != 1:
        return None

    candidate = eval_calls[0]
    if (
        len(candidate.args) != 1
        or candidate.keywords
        or not isinstance(candidate.args[0], ast.Constant)
        or not isinstance(candidate.args[0].value, str)
    ):
        return None

    try:
        ast.literal_eval(candidate.args[0].value)
    except (
        ValueError,
        TypeError,
        SyntaxError,
        OverflowError,
        MemoryError,
        RecursionError,
    ):
        return None

    return candidate


def replace_call_function(source_code, call, new_name):
    function = call.func
    if function.lineno != function.end_lineno:
        return None

    lines = source_code.splitlines(keepends=True)
    line_index = function.lineno - 1
    if not 0 <= line_index < len(lines):
        return None

    line = lines[line_index]
    line_without_ending = line.rstrip("\r\n")
    ending = line[len(line_without_ending):]
    start = _ast_column_index(line_without_ending, function.col_offset)
    end = _ast_column_index(line_without_ending, function.end_col_offset)

    lines[line_index] = (
        line_without_ending[:start]
        + new_name
        + line_without_ending[end:]
        + ending
    )
    return "".join(lines)


def replace_call_expression(source_code, line_number, old_name, new_name):
    lines = source_code.splitlines(keepends=True)

    if not isinstance(line_number, int):
        return None

    if not 1 <= line_number <= len(lines):
        return None

    line_index = line_number - 1
    line = lines[line_index]
    line_without_ending = line.rstrip("\r\n")
    ending = line[len(line_without_ending):]

    try:
        line_ast = ast.parse(line_without_ending)
    except SyntaxError:
        return None

    calls = [
        node
        for node in ast.walk(line_ast)
        if isinstance(node, ast.Call)
    ]

    for call in reversed(calls):
        if isinstance(call.func, ast.Name):
            if call.func.id == old_name:
                start = _ast_column_index(
                    line_without_ending,
                    call.func.col_offset,
                )
                end = _ast_column_index(
                    line_without_ending,
                    call.func.end_col_offset,
                )
                replaced = (
                    line_without_ending[:start]
                    + new_name
                    + line_without_ending[end:]
                )
                lines[line_index] = replaced + ending
                return "".join(lines)

        if isinstance(call.func, ast.Attribute):
            if call.func.attr == old_name:
                start = _ast_column_index(
                    line_without_ending,
                    call.func.col_offset,
                )
                end = _ast_column_index(
                    line_without_ending,
                    call.func.end_col_offset,
                )
                replaced = (
                    line_without_ending[:start]
                    + new_name
                    + line_without_ending[end:]
                )
                lines[line_index] = replaced + ending
                return "".join(lines)

    return None


def replace_literal_in_call(source_code, line_number, old_name, new_name):
    lines = source_code.splitlines(keepends=True)

    if not isinstance(line_number, int):
        return None

    if not 1 <= line_number <= len(lines):
        return None

    line_index = line_number - 1
    line = lines[line_index]
    line_without_ending = line.rstrip("\r\n")
    ending = line[len(line_without_ending):]

    try:
        line_ast = ast.parse(line_without_ending)
    except SyntaxError:
        return None

    calls = [
        node
        for node in ast.walk(line_ast)
        if isinstance(node, ast.Call)
    ]

    for call in calls:
        if isinstance(call.func, ast.Attribute):
            if call.func.attr == "new":
                for argument in call.args:
                    if (
                        isinstance(argument, ast.Constant)
                        and isinstance(argument.value, str)
                        and argument.value.lower() in WEAK_HASH_ALGORITHMS
                    ):
                        start = _ast_column_index(
                            line_without_ending,
                            argument.col_offset,
                        )
                        end = _ast_column_index(
                            line_without_ending,
                            argument.end_col_offset,
                        )
                        replaced = (
                            line_without_ending[:start]
                            + repr(new_name)
                            + line_without_ending[end:]
                        )
                        lines[line_index] = replaced + ending
                        return "".join(lines)

                for keyword in call.keywords:
                    if (
                        keyword.arg == "name"
                        and isinstance(keyword.value, ast.Constant)
                        and isinstance(keyword.value.value, str)
                        and keyword.value.value.lower()
                        in WEAK_HASH_ALGORITHMS
                    ):
                        start = _ast_column_index(
                            line_without_ending,
                            keyword.value.col_offset,
                        )
                        end = _ast_column_index(
                            line_without_ending,
                            keyword.value.end_col_offset,
                        )
                        replaced = (
                            line_without_ending[:start]
                            + repr(new_name)
                            + line_without_ending[end:]
                        )
                        lines[line_index] = replaced + ending
                        return "".join(lines)

    return None


def replace_supported_b324_call(source_code, line_number):
    """Replace one exact B324 call using imports visible in the full AST."""
    try:
        syntax_tree = ast.parse(source_code)
    except SyntaxError:
        return None

    hashlib_aliases = set()
    weak_direct_aliases = set()

    for node in ast.walk(syntax_tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.name == "hashlib":
                    hashlib_aliases.add(item.asname or "hashlib")

        if (
            isinstance(node, ast.ImportFrom)
            and node.module == "hashlib"
        ):
            for item in node.names:
                if item.name in WEAK_HASH_ALGORITHMS:
                    weak_direct_aliases.add(
                        item.asname or item.name
                    )

    lines = source_code.splitlines(keepends=True)

    if not isinstance(line_number, int):
        return None

    if not 1 <= line_number <= len(lines):
        return None

    line_index = line_number - 1

    for node in ast.walk(syntax_tree):
        if not isinstance(node, ast.Call):
            continue

        if node.lineno != line_number:
            continue

        if isinstance(node.func, ast.Attribute):
            if (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id in hashlib_aliases
                and node.func.attr in WEAK_HASH_ALGORITHMS
            ):
                if node.func.lineno != node.func.end_lineno:
                    continue
                line = lines[line_index]
                line_without_ending = line.rstrip("\r\n")
                ending = line[len(line_without_ending):]

                start = _ast_column_index(
                    line_without_ending,
                    node.func.col_offset,
                )
                end = _ast_column_index(
                    line_without_ending,
                    node.func.end_col_offset,
                )

                replaced = (
                    line_without_ending[:start]
                    + "hashlib.sha256"
                    + line_without_ending[end:]
                )

                lines[line_index] = replaced + ending
                return ensure_hashlib_import("".join(lines))

            if (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id in hashlib_aliases
                and node.func.attr == "new"
            ):
                for argument in node.args:
                    if (
                        isinstance(argument, ast.Constant)
                        and isinstance(argument.value, str)
                        and argument.value.lower()
                        in WEAK_HASH_ALGORITHMS
                        and argument.lineno == line_number
                    ):
                        if argument.end_lineno != argument.lineno:
                            continue
                        line = lines[line_index]
                        line_without_ending = line.rstrip("\r\n")
                        ending = line[len(line_without_ending):]

                        start = _ast_column_index(
                            line_without_ending,
                            argument.col_offset,
                        )
                        end = _ast_column_index(
                            line_without_ending,
                            argument.end_col_offset,
                        )

                        replaced = (
                            line_without_ending[:start]
                            + repr("sha256")
                            + line_without_ending[end:]
                        )

                        lines[line_index] = replaced + ending
                        return "".join(lines)

                for keyword in node.keywords:
                    if (
                        keyword.arg == "name"
                        and isinstance(keyword.value, ast.Constant)
                        and isinstance(keyword.value.value, str)
                        and keyword.value.value.lower()
                        in WEAK_HASH_ALGORITHMS
                        and keyword.value.lineno == line_number
                    ):
                        if keyword.value.end_lineno != keyword.value.lineno:
                            continue
                        line = lines[line_index]
                        line_without_ending = line.rstrip("\r\n")
                        ending = line[len(line_without_ending):]

                        start = _ast_column_index(
                            line_without_ending,
                            keyword.value.col_offset,
                        )
                        end = _ast_column_index(
                            line_without_ending,
                            keyword.value.end_col_offset,
                        )

                        replaced = (
                            line_without_ending[:start]
                            + repr("sha256")
                            + line_without_ending[end:]
                        )

                        lines[line_index] = replaced + ending
                        return "".join(lines)

        if (
            isinstance(node.func, ast.Name)
            and node.func.id in weak_direct_aliases
        ):
            if node.func.lineno != node.func.end_lineno:
                continue
            line = lines[line_index]
            line_without_ending = line.rstrip("\r\n")
            ending = line[len(line_without_ending):]

            start = _ast_column_index(
                line_without_ending,
                node.func.col_offset,
            )
            end = _ast_column_index(
                line_without_ending,
                node.func.end_col_offset,
            )

            replaced = (
                line_without_ending[:start]
                + "hashlib.sha256"
                + line_without_ending[end:]
            )

            lines[line_index] = replaced + ending
            return ensure_hashlib_import("".join(lines))

    return None


def unified_diff(original_source, proposed_source):
    original_lines = original_source.splitlines(keepends=True)
    proposed_lines = proposed_source.splitlines(keepends=True)

    diff_lines = difflib.unified_diff(
        original_lines,
        proposed_lines,
        fromfile="submitted_code.py",
        tofile="proposed_code.py",
    )
    formatted_lines = []

    for line in diff_lines:
        if line.endswith(("\n", "\r")):
            formatted_lines.append(line)
            continue

        formatted_lines.append(line + "\n")
        if line.startswith((" ", "+", "-")):
            formatted_lines.append("\\ No newline at end of file\n")

    return "".join(formatted_lines)


def generate_patch(source_code, finding):
    if not isinstance(source_code, str):
        return {
            "status": "UNSUPPORTED",
            "proposed_source": None,
            "proposed_patch": None,
            "developer_review_required": True,
            "message": "Submitted source must be text.",
        }

    if not isinstance(finding, dict):
        return {
            "status": "UNSUPPORTED",
            "proposed_source": None,
            "proposed_patch": None,
            "developer_review_required": True,
            "message": "Finding must be a dictionary.",
        }

    issue_id = finding.get("issue_id")
    line_number = finding.get("line_number")

    try:
        syntax_tree = ast.parse(source_code)
    except SyntaxError as error:
        return {
            "status": "UNSUPPORTED",
            "proposed_source": None,
            "proposed_patch": None,
            "developer_review_required": True,
            "message": (
                f"Cannot generate a patch for invalid Python syntax "
                f"at line {error.lineno}: {error.msg}"
            ),
        }

    if (
        not isinstance(line_number, int)
        or isinstance(line_number, bool)
        or line_number < 1
    ):
        return {
            "status": "UNSUPPORTED",
            "proposed_source": None,
            "proposed_patch": None,
            "developer_review_required": True,
            "message": "Finding has no valid line number.",
        }

    if (
        isinstance(issue_id, str)
        and issue_id in {"B307", "B324"}
        and verify_finding(source_code, finding)["status"] != "VERIFIED"
    ):
        return {
            "status": "UNSUPPORTED",
            "proposed_source": None,
            "proposed_patch": None,
            "developer_review_required": True,
            "message": (
                "The finding was not independently verified; no patch "
                "was generated."
            ),
        }

    if issue_id == "B307":
        candidate = literal_eval_candidate(source_code, line_number)
        if candidate is None:
            return {
                "status": "UNSUPPORTED",
                "proposed_source": None,
                "proposed_patch": None,
                "developer_review_required": True,
                "message":
                    "No literal-only eval context can be established. "
                    "Developer review is required.",
            }

        proposed_source = replace_call_function(
            source_code,
            candidate,
            "ast.literal_eval",
        )

        if proposed_source is None:
            return {
                "status": "UNSUPPORTED",
                "proposed_source": None,
                "proposed_patch": None,
                "developer_review_required": True,
                "message":
                    "No exact eval call could be located on the finding line.",
            }

        proposed_source = ensure_ast_import(proposed_source)

        return {
            "status": "PATCH_GENERATED",
            "proposed_source": proposed_source,
            "proposed_patch": unified_diff(
                source_code,
                proposed_source,
            ),
            "developer_review_required": True,
            "message":
                "Proposed replacement uses ast.literal_eval and requires "
                "developer review.",
        }

    if issue_id == "B324":
        proposed_source = replace_supported_b324_call(
            source_code,
            line_number,
        )

        if proposed_source is not None:
            return {
                "status": "PATCH_GENERATED",
                "proposed_source": proposed_source,
                "proposed_patch": unified_diff(
                    source_code,
                    proposed_source,
                ),
                "developer_review_required": True,
                "message":
                    "Proposed replacement uses a stronger hash API "
                    "and requires developer review.",
            }

        proposed_source = replace_literal_in_call(
            source_code,
            line_number,
            "md5",
            "sha256",
        )

        if proposed_source is not None:
            return {
                "status": "PATCH_GENERATED",
                "proposed_source": proposed_source,
                "proposed_patch": unified_diff(
                    source_code,
                    proposed_source,
                ),
                "developer_review_required": True,
                "message":
                    "Proposed replacement changes a literal weak hash "
                    "algorithm to SHA-256 and requires developer review.",
            }

        proposed_source = replace_call_expression(
            source_code,
            line_number,
            "md5",
            "hashlib.sha256",
        )

        if proposed_source is not None:
            proposed_source = ensure_hashlib_import(proposed_source)

            return {
                "status": "PATCH_GENERATED",
                "proposed_source": proposed_source,
                "proposed_patch": unified_diff(
                    source_code,
                    proposed_source,
                ),
                "developer_review_required": True,
                "message":
                    "Proposed replacement uses hashlib.sha256 and requires "
                    "developer review.",
            }

        try:
            syntax_tree = ast.parse(source_code)
        except SyntaxError:
            syntax_tree = None

        if syntax_tree is not None:
            aliases = {
                item.asname or item.name
                for node in syntax_tree.body
                if isinstance(node, ast.ImportFrom)
                and node.module == "hashlib"
                for item in node.names
                if item.name == "md5"
            }

            for alias in aliases:
                proposed_source = replace_call_expression(
                    source_code,
                    line_number,
                    alias,
                    "hashlib.sha256",
                )

                if proposed_source is not None:
                    proposed_source = ensure_hashlib_import(proposed_source)

                    return {
                        "status": "PATCH_GENERATED",
                        "proposed_source": proposed_source,
                        "proposed_patch": unified_diff(
                            source_code,
                            proposed_source,
                        ),
                        "developer_review_required": True,
                        "message":
                            "Proposed replacement uses hashlib.sha256 "
                            "and requires developer review.",
                    }

        proposed_source = replace_call_expression(
            source_code,
            line_number,
            "sha1",
            "hashlib.sha256",
        )

        if proposed_source is not None:
            proposed_source = ensure_hashlib_import(proposed_source)

            return {
                "status": "PATCH_GENERATED",
                "proposed_source": proposed_source,
                "proposed_patch": unified_diff(
                    source_code,
                    proposed_source,
                ),
                "developer_review_required": True,
                "message":
                    "Proposed replacement uses hashlib.sha256 and requires "
                    "developer review.",
            }

        return {
            "status": "UNSUPPORTED",
            "proposed_source": None,
            "proposed_patch": None,
            "developer_review_required": True,
            "message":
                "No exact supported weak-hash call could be located "
                "on the finding line.",
        }

    return {
        "status": "UNSUPPORTED",
        "proposed_source": None,
        "proposed_patch": None,
        "developer_review_required": True,
        "message":
            f"No patch template is available for issue {issue_id}.",
    }


def validate_patch(
    source_code,
    finding,
    scanner=None,
):
    generated = generate_patch(source_code, finding)

    if generated["status"] == "UNSUPPORTED":
        return {
            "status": "UNSUPPORTED",
            "proposed_source": None,
            "proposed_patch": None,
            "syntax_valid": False,
            "bandit_rescan": None,
            "original_finding_removed": False,
            "developer_review_required": True,
            "message": generated["message"],
        }

    proposed_source = generated["proposed_source"]

    try:
        compile(proposed_source, "<proposed_patch>", "exec")
        syntax_valid = True
        syntax_error = None
    except SyntaxError as error:
        syntax_valid = False
        syntax_error = str(error)

    if not syntax_valid:
        return {
            "status": "VALIDATION_FAILED",
            "proposed_source": proposed_source,
            "proposed_patch": generated["proposed_patch"],
            "syntax_valid": False,
            "syntax_error": syntax_error,
            "bandit_rescan": None,
            "original_finding_removed": False,
            "developer_review_required": True,
            "message": "Generated patch has invalid Python syntax.",
        }

    selected_scanner = scanner if scanner is not None else scan_file

    with TemporaryDirectory(prefix="codered-patch-") as temporary_directory:
        temporary_file = (
            Path(temporary_directory) / "proposed_code.py"
        )
        temporary_file.write_text(
            proposed_source,
            encoding="utf-8",
        )
        rescan = selected_scanner(str(temporary_file))

    if rescan["error"] is not None:
        return {
            "status": "VALIDATION_FAILED",
            "proposed_source": proposed_source,
            "proposed_patch": generated["proposed_patch"],
            "syntax_valid": True,
            "bandit_rescan": rescan,
            "original_finding_removed": False,
            "developer_review_required": True,
            "message":
                "Bandit rescan could not be completed.",
        }

    original_issue_id = finding.get("issue_id")
    original_line = finding.get("line_number")

    if isinstance(original_line, int):
        matching_lines = {
            original_line,
            original_line + 1,
            original_line - 1,
        }
    else:
        matching_lines = set()

    original_finding_removed = not any(
        item.get("issue_id") == original_issue_id
        and (
            not matching_lines
            or item.get("line_number") in matching_lines
        )
        for item in rescan["findings"]
    )

    if original_finding_removed:
        if finding.get("issue_id") == "B307":
            status = "PATCH_GENERATED"
            message = (
                "Patch passed syntax and Bandit checks, but semantic behavior "
                "was not validated and developer review is required."
            )
        else:
            status = "VALIDATED"
            message = (
                "Patch passed syntax validation and Bandit no longer reports "
                "the original issue, but developer review is still required."
            )
    else:
        status = "VALIDATION_FAILED"
        message = (
            "Bandit still reports the original issue after the proposed "
            "patch."
        )

    return {
        "status": status,
        "proposed_source": proposed_source,
        "proposed_patch": generated["proposed_patch"],
        "syntax_valid": True,
        "bandit_rescan": rescan,
        "original_finding_removed": original_finding_removed,
        "developer_review_required": True,
        "message": message,
    }


def generate_and_validate_patch(
    source_code,
    finding,
    scanner=None,
):
    generated = generate_patch(source_code, finding)

    if generated["status"] == "UNSUPPORTED":
        return {
            "status": "UNSUPPORTED",
            "proposed_source": None,
            "proposed_patch": None,
            "syntax_valid": False,
            "bandit_rescan": None,
            "original_finding_removed": False,
            "developer_review_required": True,
            "message": generated["message"],
        }

    return validate_patch(
        source_code,
        finding,
        scanner=scanner,
    )
