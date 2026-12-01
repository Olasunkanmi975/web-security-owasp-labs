"""
Lab 04: Cross-Site Request Forgery (CSRF) Defense — HMAC-Signed Anti-CSRF Tokens.
Demonstrates session-bound, time-expiring anti-CSRF token generation and constant-time validation.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time


class CSRFTokenManager:
    def __init__(self, secret_key: bytes, ttl_seconds: int = 900) -> None:
        if len(secret_key) < 32:
            raise ValueError("CSRF signing secret must be at least 32 bytes.")
        self._secret = secret_key
        self.ttl_seconds = ttl_seconds

    def _sign(self, session_id: str, nonce: str, issued_at: int) -> str:
        msg = f"{session_id}:{nonce}:{issued_at}".encode("utf-8")
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def generate(self, session_id: str, now: int | None = None) -> str:
        issued_at = int(time.time()) if now is None else now
        nonce = secrets.token_hex(16)
        sig = self._sign(session_id, nonce, issued_at)
        return f"{nonce}.{issued_at}.{sig}"

    def validate(self, session_id: str, token: str, now: int | None = None) -> bool:
        try:
            nonce, issued_str, provided_sig = token.split(".", 2)
            issued_at = int(issued_str)
        except (ValueError, AttributeError):
            return False

        current_time = int(time.time()) if now is None else now
        if current_time < issued_at or (current_time - issued_at) > self.ttl_seconds:
            return False

        expected_sig = self._sign(session_id, nonce, issued_at)
        return hmac.compare_digest(expected_sig, provided_sig)
