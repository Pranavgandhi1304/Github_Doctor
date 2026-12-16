"""Intentionally vulnerable Python module for Code Doctor evaluation."""

import hashlib
import os
import sqlite3
import subprocess


def get_user(username: str):
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    # Bug 1: SQL injection via f-string
    cursor.execute(f"SELECT id, username FROM users WHERE username = '{username}'")
    return cursor.fetchall()


def ping_host(host: str):
    # Bug 2: Command injection via shell=True
    return subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)


def run_calculator(user_expr: str):
    # Bug 3: Arbitrary code execution via eval()
    return eval(user_expr)


def hash_password(password: str) -> str:
    # Bug 4: Weak MD5 hash for password
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def read_report_file(filename: str) -> str:
    # Bug 5: Path traversal without canonical path check
    with open(os.path.join("/var/app/reports", filename), "r", encoding="utf-8") as fh:
        return fh.read()
