import importlib.util
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def _load_module(rel_path: str, name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class TestOwaspLabs(unittest.TestCase):
    def test_sqli_remediation_blocks_injection(self):
        mod = _load_module("labs/01-sql-injection/sqli_demo.py", "sqli_demo")
        conn = mod.create_lab_database()
        payload = "admin' OR '1'='1' --"
        # Vulnerable version bypassed
        self.assertIsNotNone(mod.vulnerable_login(conn, payload, "invalid"))
        # Remediated parameterized query blocks payload
        self.assertIsNone(mod.remediated_login(conn, payload, "invalid"))
        # Legitimate login succeeds
        self.assertEqual(
            mod.remediated_login(conn, "analyst", "pbkdf2_sha256$600000$analyst_hash"),
            ("analyst", "soc_analyst"),
        )

    def test_xss_remediation_escapes_script_tags(self):
        mod = _load_module("labs/02-cross-site-scripting-xss/xss_remediation.py", "xss_remediation")
        payload = "<script>alert('xss')</script>"
        rendered = mod.remediated_render_search(payload)
        self.assertNotIn("<script>", rendered)
        self.assertIn("&lt;script&gt;", rendered)
        headers = mod.build_hardened_headers()
        self.assertIn("Content-Security-Policy", headers)
        self.assertIn("HttpOnly", headers["Set-Cookie"])

    def test_idor_remediation_blocks_cross_user_access(self):
        mod = _load_module("labs/03-broken-access-control-idor/access_control.py", "access_control")
        user10 = mod.UserSession(user_id=10, role="customer")
        admin = mod.UserSession(user_id=1, role="admin")

        self.assertEqual(mod.remediated_get_invoice(user10, 1001).owner_id, 10)
        with self.assertRaises(mod.AuthorizationError):
            mod.remediated_get_invoice(user10, 1002)
        self.assertEqual(mod.remediated_get_invoice(admin, 1002).owner_id, 20)

    def test_http_header_auditor_scoring(self):
        mod = _load_module("scripts/header_auditor.py", "header_auditor")
        weak = mod.audit_headers({"Server": "nginx"})
        self.assertEqual(weak["score"], 0)
        self.assertEqual(weak["grade"], "F")

        strong = mod.audit_headers(
            {
                "Strict-Transport-Security": "max-age=31536000",
                "Content-Security-Policy": "default-src 'self'",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Permissions-Policy": "camera=()",
            }
        )
        self.assertEqual(strong["score"], 100)
        self.assertEqual(strong["grade"], "A")

    def test_csrf_token_manager_rejects_forgery_and_expiry(self):
        mod = _load_module("labs/04-csrf-protection/csrf_defense.py", "csrf_defense")
        mgr = mod.CSRFTokenManager(b"k" * 32, ttl_seconds=600)
        token = mgr.generate("session_abc", now=1000)

        self.assertTrue(mgr.validate("session_abc", token, now=1200))
        self.assertFalse(mgr.validate("other_session", token, now=1200))
        self.assertFalse(mgr.validate("session_abc", token + "tamper", now=1200))
        self.assertFalse(mgr.validate("session_abc", token, now=1700))


if __name__ == "__main__":
    unittest.main()
