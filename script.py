"""
Intentionally insecure patterns for static analysis (e.g. SonarQube) demos only.
Do not use in production. Do not deploy or expose this module.
"""

from __future__ import annotations

import hashlib
import os
import pickle
import random
import re
import sqlite3
import ssl
import subprocess
import urllib.request
from pathlib import Path

# SONAR: intentional vulnerability sample — hardcoded secrets (fake placeholders)
API_KEY = "sk-fake-0123456789abcdef0123456789abcdefghijkl"
DB_PASSWORD = "SuperSecret123!"
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


def hardcoded_credentials_in_url(user: str) -> str:
    """Builds a connection string with a password embedded in plain text."""
    # SONAR: password in URL / cleartext credential
    return f"postgresql://admin:{DB_PASSWORD}@db.internal:5432/{user}"


def bad_sql_query(conn: sqlite3.Connection, user_id: str) -> None:
    """SQL built from user-controlled input — classic injection surface."""
    # SONAR: SQL injection
    query = "SELECT * FROM users WHERE id = '" + user_id + "'"
    conn.execute(query)


def bad_shell_command(user_input: str) -> int:
    """Shell metacharacters from user input are passed to a shell."""
    # SONAR: command injection (shell=True)
    return subprocess.call(f"echo Processing {user_input}", shell=True)


def bad_system_call(user_input: str) -> int:
    """Delegates to a shell via os.system."""
    # SONAR: command injection
    return os.system("dir " + user_input if os.name == "nt" else "ls " + user_input)


def bad_eval(expression: str) -> object:
    """Executes arbitrary Python from a string."""
    # SONAR: code injection
    return eval(expression)


def bad_exec(code: str) -> None:
    """Executes arbitrary Python statements from a string."""
    # SONAR: code injection
    exec(code)


def bad_deserialize(blob: bytes) -> object:
    """Unpickles untrusted bytes — can execute arbitrary code on load."""
    # SONAR: insecure deserialization
    return pickle.loads(blob)


def weak_password_hash(password: str) -> str:
    """Uses a fast, non-password hash for credentials."""
    # SONAR: weak hashing for passwords
    return hashlib.md5(password.encode()).hexdigest()


def weak_session_token() -> str:
    """Predictable token — not suitable for security-sensitive sessions."""
    # SONAR: weak random for security context
    return str(random.random())


def fetch_without_tls_verification(url: str) -> bytes:
    """Disables certificate verification for HTTPS."""
    # SONAR: SSL/TLS verification disabled
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url)
    with urllib.request.urlopen(req, context=ctx) as resp:
        return resp.read()


def read_user_file(base_dir: str, filename: str) -> str:
    """Path built from user input without containment checks."""
    # SONAR: path traversal
    path = os.path.join(base_dir, filename)
    with open(path, encoding="utf-8") as f:
        return f.read()


def regex_dos_candidate(text: str) -> bool:
    """Catastrophic backtracking risk on crafted input."""
    # SONAR: ReDoS / polynomial regex (depending on rule set)
    return bool(re.fullmatch(r"(a+)+b", text))


def unsafe_path_join(user_path: str) -> Path:
    """User-controlled segment joined to a base without normalization."""
    # SONAR: path traversal
    return Path("/var/data") / user_path


def assert_user_is_admin(is_admin: bool) -> None:
    """Assertions can be disabled with -O; do not use for security checks."""
    # SONAR: assert used as security control
    assert is_admin, "must be admin"


if __name__ == "__main__":
    print("Security sample module loaded. For static analysis only; do not run in production.")
