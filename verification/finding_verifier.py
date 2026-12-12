import ast
from typing import Any


WEAK_HASH_ALGORITHMS = {"md4", "md5", "sha", "sha1"}

SAFE_HASH_ALGORITHMS = {
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "sha3_224",
    "sha3_256",
    "sha3_384",
    "sha3_512",
    "blake2b",
    "blake2s",
}

SUPPORTED_ISSUE_IDS = {"B307", "B324"}


def unverified(issue_id, line_number, explanation, evidence):
    return {
        "status": "UNVERIFIED",
        "issue_id": issue_id,
        "line_number": line_number,
        "explanation": explanation,
        "evidence": evidence,
    }


def source_line(source_code, line_number):
    source_lines = source_code.splitlines()

    if 1 <= line_number <= len(source_lines):
        return f"Line {line_number}: {source_lines[line_number - 1].strip()}"

    return "The reported line is outside the source file."


def assigned_names(target):
    if isinstance(target, ast.Name):
        return {target.id}

    if isinstance(target, (ast.Tuple, ast.List)):
        names = set()
        for item in target.elts:
            names.update(assigned_names(item))
        return names

    if isinstance(target, ast.Starred):
        return assigned_names(target.value)

    return set()


def assigned_attributes(target):
    if isinstance(target, ast.Attribute):
        return {target.attr}

    if isinstance(target, (ast.Tuple, ast.List)):
        names = set()
        for item in target.elts:
            names.update(assigned_attributes(item))
        return names

    if isinstance(target, ast.Starred):
        return assigned_attributes(target.value)

    return set()


def argument_names(arguments):
    names = set()

    for argument in (
        list(arguments.posonlyargs)
        + list(arguments.args)
        + list(arguments.kwonlyargs)
    ):
        names.add(argument.arg)

    if arguments.vararg:
        names.add(arguments.vararg.arg)

    if arguments.kwarg:
        names.add(arguments.kwarg.arg)

    return names


def collect_scope_bindings(scope):
    bindings = {}

    def add(name, value, conditional=False):
        bindings.setdefault(name, set()).add(
            "ambiguous" if conditional else value
        )

    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        for name in argument_names(scope.args):
            add(name, "ambiguous")

    body = scope.body
    if isinstance(scope, ast.Lambda):
        body = [scope.body]

    def walk(nodes, conditional=False):
        for node in nodes:
            if isinstance(node, ast.Import):
                for item in node.names:
                    local_name = item.asname or item.name.split(".")[0]

                    if item.name == "hashlib":
                        add(local_name, "hashlib", conditional)
                    elif item.name == "builtins":
                        add(local_name, "builtins", conditional)
                    else:
                        add(local_name, "ambiguous", conditional)

            elif isinstance(node, ast.ImportFrom):
                for item in node.names:
                    local_name = item.asname or item.name

                    if node.level == 0 and node.module == "hashlib":
                        if item.name in WEAK_HASH_ALGORITHMS:
                            add(
                                local_name,
                                ("weak", item.name),
                                conditional,
                            )
                        elif item.name in SAFE_HASH_ALGORITHMS:
                            add(
                                local_name,
                                ("safe", item.name),
                                conditional,
                            )
                        else:
                            add(local_name, "ambiguous", conditional)
                    elif (
                        node.level == 0
                        and node.module == "builtins"
                        and item.name == "eval"
                    ):
                        add(local_name, "eval", conditional)
                    elif item.name == "*":
                        add(local_name, "ambiguous", conditional)
                    else:
                        add(local_name, "ambiguous", conditional)

            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    for name in assigned_names(target):
                        add(name, "ambiguous", conditional)

            elif isinstance(node, (ast.AugAssign, ast.AnnAssign)):
                for name in assigned_names(node.target):
                    add(name, "ambiguous", conditional)

            elif isinstance(node, ast.NamedExpr):
                for name in assigned_names(node.target):
                    add(name, "ambiguous", conditional)

            elif isinstance(node, ast.Delete):
                for target in node.targets:
                    for name in assigned_names(target):
                        add(name, "ambiguous", conditional)

            elif isinstance(
                node,
                (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef),
            ):
                add(node.name, "ambiguous", conditional)

            elif isinstance(node, (ast.For, ast.AsyncFor)):
                for name in assigned_names(node.target):
                    add(name, "ambiguous", True)
                walk(node.body, True)
                walk(node.orelse, True)

            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars:
                        for name in assigned_names(item.optional_vars):
                            add(name, "ambiguous", True)
                walk(node.body, True)

            elif isinstance(node, ast.If):
                walk(node.body, True)
                walk(node.orelse, True)

            elif isinstance(node, ast.While):
                walk(node.body, True)
                walk(node.orelse, True)

            elif isinstance(node, ast.Try):
                walk(node.body, True)
                walk(node.orelse, True)
                walk(node.finalbody, True)
                for handler in node.handlers:
                    walk([handler], True)

            elif isinstance(node, ast.ExceptHandler):
                if node.name:
                    add(node.name, "ambiguous", True)
                walk(node.body, True)

            elif isinstance(node, ast.Match):
                for case in node.cases:
                    for pattern in ast.walk(case.pattern):
                        if isinstance(pattern, ast.MatchAs) and pattern.name:
                            add(pattern.name, "ambiguous", True)
                        if isinstance(pattern, ast.MatchStar) and pattern.name:
                            add(pattern.name, "ambiguous", True)
                        if (
                            isinstance(pattern, ast.MatchMapping)
                            and pattern.rest
                        ):
                            add(pattern.rest, "ambiguous", True)
                    walk(case.body, True)

    walk(body)
    return bindings


def usedforsecurity_false(node):
    for keyword in node.keywords:
        if (
            keyword.arg == "usedforsecurity"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is False
        ):
            return True
    return False


def get_hashlib_new_algorithm(node):
    if node.args:
        first = node.args[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            return first.value.lower()

    for keyword in node.keywords:
        if keyword.arg == "name":
            if (
                isinstance(keyword.value, ast.Constant)
                and isinstance(keyword.value.value, str)
            ):
                return keyword.value.value.lower()
            return None

    return None


def verify_finding(
    source_code: str,
    finding: dict[str, Any],
) -> dict[str, Any]:
    if not isinstance(finding, dict):
        return unverified(
            None,
            None,
            "Malformed finding.",
            "Finding must be a dictionary.",
        )

    issue_id = finding.get("issue_id")
    line_number = finding.get("line_number")

    if (
        not isinstance(issue_id, str)
        or issue_id not in SUPPORTED_ISSUE_IDS
    ):
        return unverified(
            issue_id,
            line_number,
            "Unsupported or malformed issue ID.",
            "Only B307 and B324 are supported.",
        )

    if (
        not isinstance(line_number, int)
        or isinstance(line_number, bool)
        or line_number < 1
    ):
        return unverified(
            issue_id,
            line_number,
            "Malformed line number.",
            "line_number must be a positive integer.",
        )

    if not isinstance(source_code, str):
        return unverified(
            issue_id,
            line_number,
            "Source is not text.",
            "AST verification requires source text.",
        )

    try:
        syntax_tree = ast.parse(source_code)
    except SyntaxError as error:
        return unverified(
            issue_id,
            line_number,
            "Source could not be parsed.",
            f"Python parser error at line {error.lineno}: {error.msg}",
        )

    reassigned_attributes = set()
    for node in ast.walk(syntax_tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                reassigned_attributes.update(assigned_attributes(target))
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.Delete)):
            targets = (
                node.targets if isinstance(node, ast.Delete) else [node.target]
            )
            for target in targets:
                reassigned_attributes.update(assigned_attributes(target))

    if (
        issue_id == "B307"
        and "eval" in reassigned_attributes
    ):
        return unverified(
            issue_id,
            line_number,
            "The eval attribute is reassigned in the source.",
            "The builtin target cannot be resolved confidently.",
        )

    if (
        issue_id == "B324"
        and reassigned_attributes.intersection(
            WEAK_HASH_ALGORITHMS | {"new"}
        )
    ):
        return unverified(
            issue_id,
            line_number,
            "A weak-hash attribute is reassigned in the source.",
            "The hash implementation cannot be resolved confidently.",
        )

    parent = {
        child: node
        for node in ast.walk(syntax_tree)
        for child in ast.iter_child_nodes(node)
    }

    scopes = {
        node: collect_scope_bindings(node)
        for node in ast.walk(syntax_tree)
        if isinstance(
            node,
            (
                ast.Module,
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.Lambda,
                ast.ClassDef,
            ),
        )
    }

    for node in ast.walk(syntax_tree):
        if isinstance(
            node,
            (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp),
        ):
            target_names = set()
            for generator in node.generators:
                target_names.update(
                    assigned_names(generator.target)
                )
            scopes[node] = {
                name: {"ambiguous"}
                for name in target_names
            }

    first_iterable_nodes = set()

    for node in ast.walk(syntax_tree):
        if isinstance(
            node,
            (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp),
        ):
            if node.generators:
                for child in ast.walk(node.generators[0].iter):
                    first_iterable_nodes.add(child)

    for node in ast.walk(syntax_tree):
        if isinstance(node, ast.Global):
            for name in node.names:
                scopes[syntax_tree].setdefault(name, set()).add("ambiguous")

        if isinstance(node, ast.Nonlocal):
            declaring_scope = node

            while declaring_scope in parent:
                declaring_scope = parent[declaring_scope]

                if isinstance(
                    declaring_scope,
                    (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda),
                ):
                    current = parent.get(declaring_scope)

                    while current is not None:
                        if isinstance(
                            current,
                            (
                                ast.Module,
                                ast.FunctionDef,
                                ast.AsyncFunctionDef,
                                ast.ClassDef,
                            ),
                        ):
                            for name in node.names:
                                scopes.setdefault(current, {})
                                scopes[current].setdefault(name, set()).add(
                                    "ambiguous"
                                )
                            break
                        current = parent.get(current)

                    break

    def get_scope(call_node):
        current = call_node

        while current in parent:
            current = parent[current]

            if current in first_iterable_nodes:
                continue

            if isinstance(
                current,
                (
                    ast.Module,
                    ast.FunctionDef,
                    ast.AsyncFunctionDef,
                    ast.Lambda,
                    ast.ClassDef,
                    ast.ListComp,
                    ast.SetComp,
                    ast.DictComp,
                    ast.GeneratorExp,
                ),
            ):
                if current in scopes:
                    return current

        return syntax_tree

    def resolve(name, scope):
        current = scope

        while current is not None:
            if current in scopes and name in scopes[current]:
                values = scopes[current][name]

                if len(values) == 1:
                    return next(iter(values))

                return "ambiguous"

            if current in scopes and "*" in scopes[current]:
                return "ambiguous"

            if isinstance(
                current,
                (
                    ast.ListComp,
                    ast.SetComp,
                    ast.DictComp,
                    ast.GeneratorExp,
                ),
            ):
                current = parent.get(current)
                continue

            if isinstance(
                current,
                (
                    ast.Lambda,
                    ast.FunctionDef,
                    ast.AsyncFunctionDef,
                ),
            ):
                current = parent.get(current)

                while current is not None:
                    if isinstance(current, ast.ClassDef):
                        current = parent.get(current)
                        continue

                    if isinstance(
                        current,
                        (
                            ast.Module,
                            ast.FunctionDef,
                            ast.AsyncFunctionDef,
                            ast.Lambda,
                            ast.ListComp,
                            ast.SetComp,
                            ast.DictComp,
                            ast.GeneratorExp,
                        ),
                    ):
                        break

                    current = parent.get(current)

            elif isinstance(current, ast.ClassDef):
                current = parent.get(current)

            else:
                current = None

        return None

    comprehension_scopes = (
        ast.ListComp,
        ast.SetComp,
        ast.DictComp,
        ast.GeneratorExp,
    )
    for node in ast.walk(syntax_tree):
        if not isinstance(node, ast.NamedExpr):
            continue

        binding_scope = get_scope(node)
        if isinstance(binding_scope, comprehension_scopes):
            binding_scope = parent.get(binding_scope)
            while binding_scope is not None and binding_scope not in scopes:
                binding_scope = parent.get(binding_scope)
        if binding_scope is None:
            binding_scope = syntax_tree

        for name in assigned_names(node.target):
            scopes.setdefault(binding_scope, {})
            scopes[binding_scope].setdefault(name, set()).add("ambiguous")

    if issue_id == "B307":
        matching_calls = []

        for node in ast.walk(syntax_tree):
            if not isinstance(node, ast.Call):
                continue

            scope = get_scope(node)

            if isinstance(node.func, ast.Name):
                binding = resolve(node.func.id, scope)

                if node.func.id == "eval" and binding is None:
                    matching_calls.append(node)
                elif binding == "eval":
                    matching_calls.append(node)

            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
            ):
                binding = resolve(node.func.value.id, scope)

                if (
                    binding == "builtins"
                    and node.func.attr == "eval"
                ):
                    matching_calls.append(node)

        exact = [
            node
            for node in matching_calls
            if node.lineno == line_number
        ]

        if exact:
            return {
                "status": "VERIFIED",
                "issue_id": "B307",
                "line_number": line_number,
                "explanation":
                    "An eval call was found at the reported line.",
                "evidence": source_line(source_code, line_number),
            }

        return unverified(
            "B307",
            line_number,
            "No reliable exact eval call was found.",
            "The target is absent, shadowed, deleted, or ambiguous.",
        )

    weak_calls = []
    safe_calls = []
    dynamic_calls = []

    for node in ast.walk(syntax_tree):
        if not isinstance(node, ast.Call):
            continue

        scope = get_scope(node)

        if isinstance(node.func, ast.Name):
            binding = resolve(node.func.id, scope)

            if isinstance(binding, tuple) and binding[0] == "weak":
                if usedforsecurity_false(node):
                    if node.lineno == line_number:
                        safe_calls.append((node, binding[1]))
                else:
                    weak_calls.append((node, binding[1]))

            elif (
                isinstance(binding, tuple)
                and binding[0] == "safe"
                and node.lineno == line_number
            ):
                safe_calls.append((node, binding[1]))

        elif (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
        ):
            binding = resolve(node.func.value.id, scope)

            if binding == "hashlib":
                attribute = node.func.attr

                if attribute in WEAK_HASH_ALGORITHMS:
                    if usedforsecurity_false(node):
                        if node.lineno == line_number:
                            safe_calls.append((node, attribute))
                    else:
                        weak_calls.append((node, attribute))

                elif attribute in SAFE_HASH_ALGORITHMS:
                    if node.lineno == line_number:
                        safe_calls.append((node, attribute))

                elif attribute == "new":
                    algorithm = get_hashlib_new_algorithm(node)

                    if algorithm in WEAK_HASH_ALGORITHMS:
                        if usedforsecurity_false(node):
                            if node.lineno == line_number:
                                safe_calls.append((node, algorithm))
                        else:
                            weak_calls.append((node, algorithm))

                    elif (
                        node.lineno == line_number
                        and algorithm in SAFE_HASH_ALGORITHMS
                    ):
                        safe_calls.append((node, algorithm))

                    elif node.lineno == line_number:
                        dynamic_calls.append(node)

    exact_weak = [
        (node, algorithm)
        for node, algorithm in weak_calls
        if node.lineno == line_number
    ]

    if exact_weak:
        algorithm = exact_weak[0][1]
        return {
            "status": "VERIFIED",
            "issue_id": "B324",
            "line_number": line_number,
            "explanation":
                f"A weak {algorithm.upper()} call was found "
                "at the reported line.",
            "evidence": source_line(source_code, line_number),
        }

    if dynamic_calls:
        return unverified(
            "B324",
            line_number,
            "A dynamic weak-hash call shares the line.",
            "The algorithm cannot be established statically.",
        )

    if safe_calls:
        algorithm = safe_calls[0][1]

        exact_used_false_call = None

        for node in ast.walk(syntax_tree):
            if (
                isinstance(node, ast.Call)
                and node.lineno == line_number
                and usedforsecurity_false(node)
            ):
                scope = get_scope(node)

                if isinstance(node.func, ast.Name):
                    binding = resolve(node.func.id, scope)
                    if (
                        isinstance(binding, tuple)
                        and binding[0] == "weak"
                    ):
                        exact_used_false_call = node

                elif (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                ):
                    binding = resolve(node.func.value.id, scope)
                    if (
                        binding == "hashlib"
                        and (
                            node.func.attr in WEAK_HASH_ALGORITHMS
                            or node.func.attr == "new"
                        )
                    ):
                        exact_used_false_call = node

        if exact_used_false_call is not None:
            return {
                "status": "FALSE_POSITIVE",
                "issue_id": "B324",
                "line_number": line_number,
                "explanation":
                    "The exact weak hash call disables security use.",
                "evidence": source_line(source_code, line_number),
            }

        unknown_call = False

        for node in ast.walk(syntax_tree):
            if (
                not isinstance(node, ast.Call)
                or node.lineno != line_number
            ):
                continue

            if isinstance(node.func, ast.Name):
                binding = resolve(
                    node.func.id,
                    get_scope(node),
                )

                if (
                    binding in (None, "ambiguous")
                    and node.func.id
                    not in {"print", "encode", "hexdigest"}
                ):
                    unknown_call = True

            elif isinstance(node.func, ast.Attribute):
                if (
                    node.func.attr in WEAK_HASH_ALGORITHMS
                    or node.func.attr == "new"
                ):
                    unknown_call = True
                elif (
                    node.func.attr not in SAFE_HASH_ALGORITHMS
                    and node.func.attr != "hexdigest"
                ):
                    unknown_call = True

        if unknown_call:
            return unverified(
                issue_id,
                line_number,
                "Safe hash shares line with unresolved call.",
                "No direct false-positive conclusion is safe.",
            )

        return {
            "status": "FALSE_POSITIVE",
            "issue_id": "B324",
            "line_number": line_number,
            "explanation":
                f"The reported line calls {algorithm.upper()}, "
                "not a weak hash.",
            "evidence": source_line(source_code, line_number),
        }

    if not weak_calls:
        return unverified(
            issue_id,
            line_number,
            "No reliable weak hash call was found.",
            "AST evidence is insufficient.",
        )

    return unverified(
        issue_id,
        line_number,
        "Weak call exists elsewhere.",
        "No direct match at the reported line.",
    )
