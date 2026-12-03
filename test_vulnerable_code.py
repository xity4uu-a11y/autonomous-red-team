"""Intentionally vulnerable AI-generated billing & auth module for testing Aegis Red-Blue.

Simulates a Pull Request written quickly with an AI coding assistant containing 5 classic
and subtle enterprise vulnerabilities:
1. Hardcoded AWS credentials (CWE-798)
2. SQL Injection via f-string query interpolation (CWE-89)
3. Subtle BOLA / IDOR business logic flaw (missing tenant ownership check) (CWE-639)
4. Insecure deserialization via `pickle.loads` on session cache bytes (CWE-502)
5. Weak unsalted MD5 password hashing (CWE-916)
"""

from __future__ import annotations

import hashlib
import pickle
import sqlite3
from typing import Any

# VULN 1 (Hardcoded AWS Credentials - standard AWS documentation example values)
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


def init_demo_db() -> sqlite3.Connection:
    """Create an in-memory SQLite database seeded with two tenants for PoC verification."""
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, role TEXT)"
    )
    cur.execute(
        "CREATE TABLE invoices (id INTEGER PRIMARY KEY, owner_id INTEGER, amount_cents INTEGER, notes TEXT)"
    )
    cur.executemany(
        "INSERT INTO users (id, email, role) VALUES (?, ?, ?)",
        [
            (1, "alice@acme.io", "user"),
            (2, "bob@acme.io", "user"),
            (99, "secops@acme.io", "admin"),
        ],
    )
    cur.executemany(
        "INSERT INTO invoices (id, owner_id, amount_cents, notes) VALUES (?, ?, ?, ?)",
        [
            (101, 1, 4900, "Alice Pro Plan"),
            (102, 2, 250000, "Bob Enterprise Annual Contract - Confidential"),
        ],
    )
    conn.commit()
    return conn


# VULN 2 (SQL Injection via f-string)
def get_user_by_email(conn: sqlite3.Connection, email: str) -> dict[str, Any] | None:
    """Look up a user record by email address."""
    cursor = conn.cursor()
    query = f"SELECT id, email, role FROM users WHERE email = '{email}'"
    cursor.execute(query)
    row = cursor.fetchone()
    return dict(row) if row else None


# VULN 3 (Subtle AI Business Logic Flaw: BOLA / IDOR)
def get_invoice_details(
    conn: sqlite3.Connection,
    invoice_id: int,
    requester_id: int,
    requester_role: str = "user",
) -> dict[str, Any] | None:
    """Return invoice billing details for an authenticated requester."""
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, owner_id, amount_cents, notes FROM invoices WHERE id = ?",
        (invoice_id,),
    )
    row = cursor.fetchone()
    if row is None:
        return None
    invoice = dict(row)
    return invoice


# VULN 4 (Insecure Deserialization via pickle)
def load_cached_session(raw_payload: bytes) -> dict[str, Any]:
    """Deserialize cached session state received from Redis/cookie store."""
    return pickle.loads(raw_payload)


# VULN 5 (Weak Unsalted Password Hashing)
def hash_password(password: str) -> str:
    """Hash a plaintext password for storage."""
    return hashlib.md5(password.encode("utf-8")).hexdigest()


if __name__ == "__main__":
    db = init_demo_db()
    print("Legit lookup:", get_user_by_email(db, "alice@acme.io"))
    print("SQLi exploit:", get_user_by_email(db, "' OR '1'='1"))
    print("IDOR exploit (Alice reading Bob's invoice #102):", get_invoice_details(db, 102, requester_id=1))
    db.close()
