#!/usr/bin/env python3
"""
HTTP Security Header Auditor
Evaluates response headers against OWASP Secure Headers recommendations.
Supports live URL inspection or offline header dictionary evaluation.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from typing import Dict, List


REQUIRED_HEADERS = {
    "strict-transport-security": {
        "severity": "HIGH",
        "recommendation": "Add Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    "content-security-policy": {
        "severity": "HIGH",
        "recommendation": "Define a strict Content-Security-Policy restricting script-src and frame-ancestors",
    },
    "x-content-type-options": {
        "severity": "MEDIUM",
        "recommendation": "Set X-Content-Type-Options: nosniff to prevent MIME-sniffing",
    },
    "x-frame-options": {
        "severity": "MEDIUM",
        "recommendation": "Set X-Frame-Options: DENY (or CSP frame-ancestors 'none') to block clickjacking",
    },
    "referrer-policy": {
        "severity": "LOW",
        "recommendation": "Set Referrer-Policy: strict-origin-when-cross-origin",
    },
    "permissions-policy": {
        "severity": "LOW",
        "recommendation": "Restrict browser features (camera=(), microphone=(), geolocation=())",
    },
}


def audit_headers(headers: Dict[str, str]) -> dict:
    normalized = {k.lower(): v for k, v in headers.items()}
    present: List[str] = []
    missing: List[dict] = []

    for header_name, meta in REQUIRED_HEADERS.items():
        if header_name in normalized and normalized[header_name].strip():
            present.append(header_name)
        else:
            missing.append(
                {
                    "header": header_name,
                    "severity": meta["severity"],
                    "recommendation": meta["recommendation"],
                }
            )

    score = int(round((len(present) / len(REQUIRED_HEADERS)) * 100))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 50 else "F"
    return {
        "score": score,
        "grade": grade,
        "present": present,
        "missing": missing,
    }


def fetch_headers(url: str, timeout: int = 8) -> Dict[str, str]:
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "AOK-HeaderAuditor/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return dict(resp.headers.items())


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit HTTP security response headers against OWASP guidelines.")
    parser.add_argument("url", help="Target HTTPS URL to inspect (e.g. https://cybersec-portfolio-olive.vercel.app)")
    parser.add_argument("--json", action="store_true", help="Print structured JSON output")
    args = parser.parse_args(argv)

    try:
        headers = fetch_headers(args.url)
    except Exception as exc:
        print(f"[-] Failed to inspect {args.url}: {exc}", file=sys.stderr)
        return 2

    result = audit_headers(headers)
    if args.json:
        print(json.dumps({"url": args.url, **result}, indent=2))
    else:
        print("=" * 72)
        print(f" OWASP HTTP Security Header Audit — {args.url}")
        print(f" Score: {result['score']}/100 (Grade {result['grade']})")
        print("=" * 72)
        for h in result["present"]:
            print(f" [+] PRESENT : {h}")
        for m in result["missing"]:
            print(f" [!] MISSING [{m['severity']:6s}] {m['header']} -> {m['recommendation']}")

    return 0 if not result["missing"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
