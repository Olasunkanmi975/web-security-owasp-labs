"""
Lab 03: Broken Access Control / IDOR (OWASP A01) — Authorization Enforcement Demo.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict


@dataclass(frozen=True)
class UserSession:
    user_id: int
    role: str


@dataclass(frozen=True)
class InvoiceRecord:
    invoice_id: int
    owner_id: int
    amount_usd: float
    summary: str


INVOICE_STORE: Dict[int, InvoiceRecord] = {
    1001: InvoiceRecord(1001, owner_id=10, amount_usd=450.0, summary="Cloud Security Audit"),
    1002: InvoiceRecord(1002, owner_id=20, amount_usd=1200.0, summary="Enterprise Penetration Test"),
}


class AuthorizationError(PermissionError):
    """Raised when a session attempts unauthorized object access."""


def vulnerable_get_invoice(invoice_id: int) -> InvoiceRecord:
    """INSECURE (IDOR): Fetches object purely by user-supplied ID without ownership verification."""
    return INVOICE_STORE[invoice_id]


def remediated_get_invoice(session: UserSession, invoice_id: int) -> InvoiceRecord:
    """SECURE: Enforces server-side resource ownership or explicit admin RBAC check."""
    record = INVOICE_STORE.get(invoice_id)
    if record is None:
        raise KeyError(f"Invoice {invoice_id} not found")
    if session.role != "admin" and record.owner_id != session.user_id:
        raise AuthorizationError(
            f"Access denied: user {session.user_id} is not authorized to read invoice {invoice_id}"
        )
    return record
