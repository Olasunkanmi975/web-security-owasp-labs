# Hands-On Web Security & OWASP Top 10 Labs

[![CI](https://github.com/Olasunkanmi975/web-security-owasp-labs/actions/workflows/ci.yml/badge.svg)](https://github.com/Olasunkanmi975/web-security-owasp-labs/actions/workflows/ci.yml)
[![OWASP Top 10](https://img.shields.io/badge/Focus-OWASP%20Top%2010-EF4444?style=flat-square)](https://owasp.org/www-project-top-ten/)
[![TryHackMe](https://img.shields.io/badge/TryHackMe-kamzentertainer-212C42?style=flat-square)](https://tryhackme.com/p/kamzentertainer)
[![Python 3.10+](https://img.shields.io/badge/Verification-Python%20Unittest-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)

Structured web application security assessments, Burp Suite HTTP inspection workflows, and verified Python remediation blueprints targeting critical **OWASP Top 10** vulnerabilities practiced across **TryHackMe** and controlled local sandboxes.

![OWASP Web Security Labs Verification Demo](docs/demo.svg)

---

## Included Security Labs & Tools

| Module | OWASP Category | Contents |
| :--- | :--- | :--- |
| [01 — SQL Injection](labs/01-sql-injection/) | A03: Injection | Burp Proxy payload breakdown + in-memory SQLite vulnerable vs. parameterized query verification (`sqli_demo.py`). |
| [02 — Cross-Site Scripting (XSS)](labs/02-cross-site-scripting-xss/) | A03: Injection | Reflected/Stored XSS analysis + contextual HTML escaping & strict CSP defense (`xss_remediation.py`). |
| [03 — Broken Access Control / IDOR](labs/03-broken-access-control-idor/) | A01: Broken Access Control | Burp Repeater horizontal escalation review + server-side ownership & RBAC enforcement (`access_control.py`). |
| [04 — CSRF & Session Protection](labs/04-csrf-protection/) | A01 / Session Security | Session-bound, time-expiring HMAC-SHA256 anti-CSRF token manager (`csrf_defense.py`) & cookie hardening. |
| [HTTP Security Header Auditor](scripts/header_auditor.py) | A05: Security Misconfiguration | CLI auditing `HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`. |

---

## Quick Start & Automated Verification

```bash
git clone https://github.com/Olasunkanmi975/web-security-owasp-labs.git
cd web-security-owasp-labs

# Run automated verification suite proving every remediated control blocks attack payloads
python -m unittest discover -s tests -v

# Audit HTTP security headers on an authorized HTTPS endpoint
python scripts/header_auditor.py https://cybersec-portfolio-olive.vercel.app
```

---

## Methodology & Responsible Ethics

All vulnerability exercises are documented strictly for defensive engineering, secure code review, and authorized sandbox learning (such as [TryHackMe](https://tryhackme.com/p/kamzentertainer)). Every lab pairs a clear root-cause explanation with automated regression tests confirming the fix.

---

## Author

**Abubakar Olasunkanmi Kamarudeen** — Final-Year B.Sc. Cybersecurity Student, AI Engineer & IT Support Specialist  
[Portfolio](https://cybersec-portfolio-olive.vercel.app) · [LinkedIn](https://www.linkedin.com/in/abubakar-kamarudeen-91b06038a/) · [TryHackMe](https://tryhackme.com/p/kamzentertainer)
