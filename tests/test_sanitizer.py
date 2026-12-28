import unittest

from dlp_proxy.sanitizer import DLPPolicyMode, DLPSanitizer


class TestDLPSanitizer(unittest.TestCase):
    def test_redacts_indonesian_pii_and_secrets_in_balanced_mode(self) -> None:
        sanitizer = DLPSanitizer(mode=DLPPolicyMode.BALANCED)
        prompt = (
            "Tolong cek data nasabah NIK: 3578012345678901, "
            "NPWP 12.345.678.9-012.000, email budi@perusahaan.co.id, "
            "HP 081234567890, key sk-proj1234567890abcdefghij."
        )
        result = sanitizer.scan_and_sanitize(prompt)
        self.assertEqual(result.action, "REDACT")
        self.assertNotIn("3578012345678901", result.sanitized_text)
        self.assertNotIn("12.345.678.9-012.000", result.sanitized_text)
        self.assertNotIn("budi@perusahaan.co.id", result.sanitized_text)
        self.assertNotIn("081234567890", result.sanitized_text)
        self.assertNotIn("sk-proj1234567890abcdefghij", result.sanitized_text)
        self.assertGreaterEqual(len(result.findings), 5)

        restored = sanitizer.restore_placeholders(
            result.sanitized_text, result.token_map
        )
        self.assertEqual(restored, prompt)

    def test_strict_mode_blocks_critical_secret_and_internal_code(self) -> None:
        sanitizer = DLPSanitizer(mode=DLPPolicyMode.STRICT)
        prompt = (
            "CONFIDENTIAL internal payroll module\n"
            "DATABASE_URL=postgres://admin:supersecret@db.internal:5432/prod"
        )
        result = sanitizer.scan_and_sanitize(prompt)
        self.assertEqual(result.action, "BLOCK")
        self.assertTrue(len(result.blocked_reasons) >= 1)

    def test_enterprise_approved_channel_allows_without_redaction(self) -> None:
        sanitizer = DLPSanitizer(mode=DLPPolicyMode.STRICT, enterprise_approved=True)
        prompt = "Contact admin@corp.id with token sk-proj1234567890abcdefghij"
        result = sanitizer.scan_and_sanitize(prompt)
        self.assertEqual(result.action, "ALLOW")
        self.assertEqual(result.sanitized_text, prompt)
        self.assertEqual(len(result.findings), 0)

    def test_audit_only_logs_without_mutating_text(self) -> None:
        sanitizer = DLPSanitizer(mode=DLPPolicyMode.AUDIT_ONLY)
        prompt = "Email: tester@example.com"
        result = sanitizer.scan_and_sanitize(prompt)
        self.assertEqual(result.action, "ALLOW")
        self.assertEqual(result.sanitized_text, prompt)
        self.assertEqual(len(result.findings), 1)


if __name__ == "__main__":
    unittest.main()
