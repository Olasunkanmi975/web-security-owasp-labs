# Lab 04 — Cross-Site Request Forgery (CSRF) & Session Protection

## Assessment Overview
Cross-Site Request Forgery tricks an authenticated user's browser into submitting an unintended state-changing HTTP request (e.g., password change or funds transfer) because browsers attach session cookies automatically.

## Remediation Controls
1. **Session-Bound HMAC Anti-CSRF Tokens**: Bind a cryptographically signed, time-limited token to the user's active `session_id` and validate it in constant time (`hmac.compare_digest`) on every `POST`/`PUT`/`DELETE` request.
2. **SameSite Cookie Attribute**: Enforce `SameSite=Strict` (or `Lax` where cross-site top-level navigation is required) alongside `HttpOnly; Secure`.
3. **Origin & Referer Verification**: Reject cross-origin state-changing requests lacking a matching `Origin` header.
