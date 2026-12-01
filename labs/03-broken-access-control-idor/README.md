# Lab 03 — Broken Access Control & IDOR (OWASP A01)

## Assessment Overview
Insecure Direct Object Reference (IDOR) is a Broken Access Control vulnerability where an authenticated user modifies an identifier (e.g., `/api/invoices/1002`) in Burp Repeater and accesses records belonging to another tenant or user.

## Burp Repeater Reproduction Pattern
```http
GET /api/invoices/1002 HTTP/1.1
Host: sandbox.local
Cookie: session=user_10_valid_token
```
- **Vulnerable Behavior**: Server returns `200 OK` with User 20's confidential invoice.
- **Remediated Behavior**: Server validates `record.owner_id == session.user_id` (or explicit RBAC role) and returns `403 Forbidden`.

## Remediation Controls
1. **Deny by Default**: Enforce server-side authorization checks on every object read/write endpoint.
2. **Non-Predictable Identifiers**: Prefer UUIDv4 over sequential integer primary keys in external APIs (as defense-in-depth alongside RBAC).
3. **Automated Authorization Tests**: Include negative-case unit tests proving cross-tenant reads raise `403` / `PermissionError`.
