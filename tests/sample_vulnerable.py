import hashlib


def evaluate_user_expression(expression):
    # Bandit: eval can execute arbitrary code supplied by an attacker.
    return eval(expression)


def get_database_password():
    # Bandit: hardcoded credentials should be loaded from a secure source.
    password = "sample-password"
    return password


def calculate_weak_hash(value):
    # Bandit: MD5 is unsuitable for security-sensitive hashing.
    return hashlib.md5(value.encode("utf-8")).hexdigest()
