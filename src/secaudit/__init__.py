"""SecAudit: Password strength & secrets auditing toolkit."""

from .password import PasswordAuditResult, analyze_password, shannon_entropy
from .secrets_scanner import SecretFinding, Severity, scan_file, scan_path

__all__ = [
    "PasswordAuditResult",
    "SecretFinding",
    "Severity",
    "analyze_password",
    "scan_file",
    "scan_path",
    "shannon_entropy",
]
# ASDFGHJKL HAUSHFJKSD