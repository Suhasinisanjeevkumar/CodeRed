import pytest

from verification.finding_verifier import verify_finding


TESTS = [
    (
        "Lambda parameter eval",
        "value = lambda eval: eval(expression)\n",
        {"issue_id": "B307", "line_number": 1},
        "UNVERIFIED",
    ),
    (
        "Lambda parameter weak_hash",
        "from hashlib import md5 as weak_hash\n"
        "check = lambda weak_hash: weak_hash(data)\n",
        {"issue_id": "B324", "line_number": 2},
        "UNVERIFIED",
    ),
    (
        "Lambda built-in eval",
        "check = lambda expression: eval(expression)\n",
        {"issue_id": "B307", "line_number": 1},
        "VERIFIED",
    ),
    (
        "Nested lambda eval shadow",
        "outer = lambda eval: (lambda expression: eval(expression))\n",
        {"issue_id": "B307", "line_number": 1},
        "UNVERIFIED",
    ),
    (
        "Lambda inside function eval shadow",
        "def check():\n"
        "    fn = lambda eval: eval(expression)\n"
        "    return fn\n",
        {"issue_id": "B307", "line_number": 2},
        "UNVERIFIED",
    ),
    (
        "Comprehension eval target",
        "value = [eval(item) for eval in functions]\n",
        {"issue_id": "B307", "line_number": 1},
        "UNVERIFIED",
    ),
    (
        "Safe and unknown attribute",
        "import hashlib\n"
        "value = (hashlib.sha256(data).hexdigest(), obj.hash(data))\n",
        {"issue_id": "B324", "line_number": 2},
        "UNVERIFIED",
    ),
    (
        "Built-in eval",
        "value = eval(expression)\n",
        {"issue_id": "B307", "line_number": 1},
        "VERIFIED",
    ),
    (
        "Builtins eval alias",
        "import builtins as b\n"
        "value = b.eval(expression)\n",
        {"issue_id": "B307", "line_number": 2},
        "VERIFIED",
    ),
    (
        "Builtins eval overwritten",
        "import builtins\n"
        "builtins.eval = safe_eval\n"
        "value = eval(expression)\n",
        {"issue_id": "B307", "line_number": 3},
        "UNVERIFIED",
    ),
    (
        "Imported eval alias",
        "from builtins import eval as execute_code\n"
        "value = execute_code(expression)\n",
        {"issue_id": "B307", "line_number": 2},
        "VERIFIED",
    ),
    (
        "Direct md5",
        "import hashlib\n"
        "value = hashlib.md5(data).hexdigest()\n",
        {"issue_id": "B324", "line_number": 2},
        "VERIFIED",
    ),
    (
        "Hashlib md5 overwritten",
        "import hashlib\n"
        "hashlib.md5 = replacement\n"
        "value = hashlib.md5(data)\n",
        {"issue_id": "B324", "line_number": 3},
        "UNVERIFIED",
    ),
    (
        "Imported md5 alias",
        "from hashlib import md5 as weak_hash\n"
        "value = weak_hash(data)\n",
        {"issue_id": "B324", "line_number": 2},
        "VERIFIED",
    ),
    (
        "hashlib.new positional",
        "import hashlib\n"
        'value = hashlib.new("md5")\n',
        {"issue_id": "B324", "line_number": 2},
        "VERIFIED",
    ),
    (
        "hashlib.new keyword",
        "import hashlib\n"
        'value = hashlib.new(name="sha1")\n',
        {"issue_id": "B324", "line_number": 2},
        "VERIFIED",
    ),
    (
        "SHA1 direct",
        "import hashlib\n"
        "value = hashlib.sha1(data).hexdigest()\n",
        {"issue_id": "B324", "line_number": 2},
        "VERIFIED",
    ),
    (
        "usedforsecurity false",
        "import hashlib\n"
        "value = hashlib.md5(data, usedforsecurity=False)\n",
        {"issue_id": "B324", "line_number": 2},
        "FALSE_POSITIVE",
    ),
    (
        "Safe SHA alone",
        "import hashlib\n"
        "value = hashlib.sha256(data).hexdigest()\n",
        {"issue_id": "B324", "line_number": 2},
        "FALSE_POSITIVE",
    ),
    (
        "Safe SHA plus weak call",
        "import hashlib\n"
        "value = (hashlib.sha256(data).hexdigest(), "
        "hashlib.md5(data).hexdigest())\n",
        {"issue_id": "B324", "line_number": 2},
        "VERIFIED",
    ),
    (
        "Safe SHA plus dynamic new",
        "import hashlib\n"
        "value = (\n"
        "    hashlib.sha256(data).hexdigest(),\n"
        "    hashlib.new(algorithm).hexdigest(),\n"
        ")\n",
        {"issue_id": "B324", "line_number": 2},
        "UNVERIFIED",
    ),
    (
        "Safe SHA plus unknown md5",
        "import hashlib\n"
        "def md5(value):\n"
        "    return value\n"
        "value = (hashlib.sha256(data).hexdigest(), "
        "md5(data).hexdigest())\n",
        {"issue_id": "B324", "line_number": 4},
        "UNVERIFIED",
    ),
    (
        "Global reassignment",
        "from hashlib import md5 as weak_hash\n"
        "def change():\n"
        "    global weak_hash\n"
        "    weak_hash = other_function\n"
        "change()\n"
        "value = weak_hash(data)\n",
        {"issue_id": "B324", "line_number": 6},
        "UNVERIFIED",
    ),
    (
        "Nonlocal reassignment",
        "def outer():\n"
        "    from hashlib import md5 as weak_hash\n"
        "    def inner():\n"
        "        nonlocal weak_hash\n"
        "        weak_hash = other_function\n"
        "    inner()\n"
        "    value = weak_hash(data)\n",
        {"issue_id": "B324", "line_number": 7},
        "UNVERIFIED",
    ),
    (
        "Deleted alias",
        "from hashlib import md5 as weak_hash\n"
        "del weak_hash\n"
        "value = weak_hash(data)\n",
        {"issue_id": "B324", "line_number": 3},
        "UNVERIFIED",
    ),
    (
        "Named expression shadows eval",
        "value = (eval := safe_eval)\n"
        "result = eval(expression)\n",
        {"issue_id": "B307", "line_number": 2},
        "UNVERIFIED",
    ),
    (
        "Comprehension named expression shadows eval",
        "values = [(eval := safe_eval) for _ in items]\n"
        "value = eval(expression)\n",
        {"issue_id": "B307", "line_number": 2},
        "UNVERIFIED",
    ),
    (
        "Comprehension md5 target",
        "from hashlib import md5 as weak_hash\n"
        "value = [weak_hash(item) for weak_hash in functions]\n",
        {"issue_id": "B324", "line_number": 2},
        "UNVERIFIED",
    ),
    (
        "Match target",
        "match value:\n"
        "    case weak_hash:\n"
        "        weak_hash(data)\n",
        {"issue_id": "B324", "line_number": 3},
        "UNVERIFIED",
    ),
    (
        "Wildcard import",
        "from hashlib import *\n"
        "value = md5(data)\n",
        {"issue_id": "B324", "line_number": 2},
        "UNVERIFIED",
    ),
    (
        "Wildcard import may shadow eval",
        "from custom_module import *\n"
        "value = eval(expression)\n",
        {"issue_id": "B307", "line_number": 2},
        "UNVERIFIED",
    ),
    (
        "Conditional import",
        "if condition:\n"
        "    import hashlib\n"
        "value = hashlib.md5(data)\n",
        {"issue_id": "B324", "line_number": 3},
        "UNVERIFIED",
    ),
    (
        "Malformed finding",
        "value = eval(expression)\n",
        None,
        "UNVERIFIED",
    ),
    (
        "Non-string source",
        None,
        {"issue_id": "B307", "line_number": 1},
        "UNVERIFIED",
    ),
    (
        "Class import without method leak",
        "class Example:\n"
        "    from hashlib import md5 as weak_hash\n"
        "    def run(self, data):\n"
        "        return weak_hash(data)\n",
        {"issue_id": "B324", "line_number": 4},
        "UNVERIFIED",
    ),
    (
        "Safe SHA with unrelated usedforsecurity call",
        "import hashlib\n"
        "value = (\n"
        "    hashlib.sha256(data).hexdigest(),\n"
        "    other(value, usedforsecurity=False),\n"
        ")\n",
        {"issue_id": "B324", "line_number": 2},
        "UNVERIFIED",
    ),
    (
        "hashlib.new usedforsecurity false",
        "import hashlib\n"
        'value = hashlib.new("md5", data, usedforsecurity=False)\n',
        {"issue_id": "B324", "line_number": 2},
        "FALSE_POSITIVE",
    ),
    (
        "Usedforsecurity false on another line",
        "import hashlib\n"
        "digest = hashlib.md5(data, usedforsecurity=False)\n"
        "value = 1\n",
        {"issue_id": "B324", "line_number": 3},
        "UNVERIFIED",
    ),
]


@pytest.mark.parametrize(
    "name, source, finding, expected",
    TESTS,
)
def test_finding_verifier(name, source, finding, expected):
    result = verify_finding(source, finding)
    assert result["status"] == expected, (
        f"{name}: expected {expected}, "
        f"got {result['status']}"
    )
