"""Unit tests for the static secrets scanner."""

import tempfile
import unittest
from pathlib import Path

from secaudit.secrets_scanner import Severity, scan_file, scan_path


class TestSecretsScanner(unittest.TestCase):
    def test_detects_known_secret_patterns_and_redacts(self) -> None:
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        fake_db = "postgres://appuser:s3cr3tP@ss@db.internal:5432/prod"
        content = (
            f'AWS_KEY = "{fake_aws}"\n'
            f'GITHUB_TOKEN = "{fake_gh}"\n'
            f'DATABASE_URL = "{fake_db}"\n'
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            file_path = Path(tmpdir) / "config.py"
            file_path.write_text(content, encoding="utf-8")

            findings = scan_file(file_path)
            rule_ids = {f.rule_id for f in findings}
            self.assertIn("AWS_ACCESS_KEY_ID", rule_ids)
            self.assertIn("GITHUB_TOKEN", rule_ids)
            self.assertIn("DB_URI_CREDENTIALS", rule_ids)

            for finding in findings:
                self.assertNotIn(fake_aws, finding.redacted_match)
                self.assertNotIn(fake_gh, finding.redacted_match)
                self.assertIn("*", finding.redacted_match)

    def test_high_entropy_assignment_and_placeholder_skip(self) -> None:
        content = (
            'api_key = "example_placeholder_value_123"\n'
            'service_secret = "xK9#mP2$vL8@qR4!nW7zT3&yB"\n'
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            file_path = Path(tmpdir) / "settings.py"
            file_path.write_text(content, encoding="utf-8")

            findings = scan_file(file_path)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "HIGH_ENTROPY_ASSIGNMENT")
            self.assertEqual(findings[0].line_number, 2)

    def test_ignores_binary_files_and_default_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / ".git").mkdir()
            (root / ".git" / "config").write_text("AKIA" + "IOSFODNN7EXAMPLE", encoding="utf-8")
            (root / "image.bin").write_bytes(b"\x00\x01\x02AKIAIOSFODNN7EXAMPLE")

            findings = scan_path(root)
            self.assertEqual(findings, [])

    def test_min_severity_and_exclude_patterns(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "app.py").write_text(
                'api_secret = "xK9mP2vL8qR4nW7zT3yB5cF"\n',
                encoding="utf-8",
            )
            (root / "ignored.log").write_text(
                "AKIA" + "IOSFODNN7EXAMPLE\n",
                encoding="utf-8",
            )

            high_only = scan_path(root, min_severity=Severity.HIGH, exclude_patterns=["*.log"])
            self.assertEqual(high_only, [])


if __name__ == "__main__":
    unittest.main()
