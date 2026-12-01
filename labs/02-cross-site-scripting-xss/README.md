# Lab 02 — Cross-Site Scripting (XSS)

## Assessment Overview
Cross-Site Scripting (Reflected & Stored XSS) arises when untrusted data is embedded in HTML responses without contextual output encoding, allowing arbitrary JavaScript execution in a victim's browser session.

## Burp Suite Inspection Checklist
- Inspect reflected query parameters and JSON-to-DOM sinks in Burp Proxy HTTP history.
- Audit response headers for missing `Content-Security-Policy` and cookies missing `HttpOnly` / `Secure` / `SameSite=Strict`.

## Remediation Controls
1. **Context-Aware Output Encoding**: Encode `<`, `>`, `&`, `"`, and `'` using `html.escape(value, quote=True)` (or auto-escaping template engines).
2. **Strict Content-Security-Policy (CSP)**: Disallow inline script execution (`script-src 'self'; object-src 'none'`).
3. **Hardened Session Cookies**: Set `HttpOnly; Secure; SameSite=Strict` so session tokens cannot be exfiltrated via `document.cookie`.

## Verification
```bash
python labs/02-cross-site-scripting-xss/xss_remediation.py
```
