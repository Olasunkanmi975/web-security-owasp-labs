"""
Lab 01: SQL Injection (OWASP A03: Injection) — Vulnerable vs. Remediated Comparison.
Runs completely in-memory using Python's sqlite3 for safe educational verification.
"""

from __future__ import annotations

import sqlite3
from typing import Optional, Tuple


def create_lab_database() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, role TEXT, password_hash TEXT)"
    )
    cur.executemany(
        "INSERT INTO users (username, role, password_hash) VALUES (?, ?, ?)",
        [
            ("admin", "administrator", "pbkdf2_sha256$600000$admin_hash"),
            ("analyst", "soc_analyst", "pbkdf2_sha256$600000$analyst_hash"),
        ],
    )
    conn.commit()
    return conn


def vulnerable_login(conn: sqlite3.Connection, username: str, password_hash: str) -> Optional[Tuple[str, str]]:
    """INSECURE: Concatenates untrusted user input directly into SQL syntax."""
    query = (
        f"SELECT username, role FROM users "
        f"WHERE username = '{username}' AND password_hash = '{password_hash}'"
    )
    return conn.execute(query).fetchone()


def remediated_login(conn: sqlite3.Connection, username: str, password_hash: str) -> Optional[Tuple[str, str]]:
    """SECURE: Enforces parameterized prepared statements separating code from data."""
    query = "SELECT username, role FROM users WHERE username = ? AND password_hash = ?"
    return conn.execute(query, (username, password_hash)).fetchone()


if __name__ == "__main__":
    db = create_lab_database()
    injection_payload = "admin' OR '1'='1' --"
    print("[Vulnerable] Login with SQLi payload ->", vulnerable_login(db, injection_payload, "wrong"))
    print("[Remediated] Login with SQLi payload ->", remediated_login(db, injection_payload, "wrong"))
    print("[Remediated] Valid analyst login     ->", remediated_login(db, "analyst", "pbkdf2_sha256$600000$analyst_hash"))
