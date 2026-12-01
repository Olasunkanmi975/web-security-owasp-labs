# Lab 01 — SQL Injection (OWASP A03: Injection)

## Assessment Overview
SQL Injection occurs when untrusted input from HTTP query parameters, form bodies, or headers is interpolated directly into SQL statements, enabling authentication bypass or unauthorized data extraction.

## Burp Suite Proxy Inspection Pattern
Intercepting a vulnerable login request via Burp Suite Proxy / Repeater:

```http
POST /api/login HTTP/1.1
Host: sandbox.local
Content-Type: application/x-www-form-urlencoded

username=admin'+OR+'1'%3D'1'+--&password=invalid
```

- **Vulnerable Response**: `200 OK` returning an authenticated session for `admin` without knowing the password.
- **Root Cause**: Unsanitized string formatting (`f"... WHERE username = '{username}' ..."`).

## Remediation Controls
1. **Parameterized Queries (Prepared Statements)**: Strictly bind user input as parameters (`?` placeholders) so the database engine treats input strictly as literal data, never executable SQL grammar.
2. **Least-Privilege Database Accounts**: Restrict web application database credentials from `DROP`, `ALTER`, or cross-schema reads.
3. **Structured Input Validation**: Enforce strict allowlists on expected username formats and length limits.

## Verification
Run the in-memory verification script:
```bash
python labs/01-sql-injection/sqli_demo.py
```
