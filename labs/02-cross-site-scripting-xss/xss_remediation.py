"""
Lab 02: Cross-Site Scripting (XSS) — Output Encoding & Content-Security-Policy Defense.
"""

from __future__ import annotations

import html
from typing import Dict


def vulnerable_render_search(query: str) -> str:
    """INSECURE: Reflects untrusted query string raw into HTML DOM."""
    return f"<div class='result'>Search results for: {query}</div>"


def remediated_render_search(query: str) -> str:
    """SECURE: Applies strict contextual HTML entity escaping before rendering."""
    safe_query = html.escape(query, quote=True)
    return f"<div class='result'>Search results for: {safe_query}</div>"


def build_hardened_headers() -> Dict[str, str]:
    """Defense-in-depth HTTP response headers mitigating XSS and clickjacking."""
    return {
        "Content-Security-Policy": "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Set-Cookie": "session=redacted; HttpOnly; Secure; SameSite=Strict",
    }


if __name__ == "__main__":
    payload = "<script>alert('xss')</script>"
    print("[Vulnerable]", vulnerable_render_search(payload))
    print("[Remediated]", remediated_render_search(payload))
