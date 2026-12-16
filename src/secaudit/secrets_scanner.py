"""Static secrets and credential scanner for files and directories."""

from __future__ import annotations

import fnmatch
import math
import re
from collections import Counter
from dataclasses import asdict, dataclass
from enum import IntEnum
from pathlib import Path
from typing import Iterable


class Severity(IntEnum):
    """Finding severity levels ordered from lowest to highest."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def label(self) -> str:
        """Return the uppercase severity name."""
        return self.name


@dataclass(frozen=True)
class SecretRule:
    """Regex-based detection rule for a known secret format."""

    rule_id: str
    description: str
    severity: Severity
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class SecretFinding:
    """A single detected secret or suspicious credential assignment."""

    file_path: str
    line_number: int
    rule_id: str
    description: str
    severity: str
    redacted_match: str

    def to_dict(self) -> dict:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        ".mypy_cache",
        ".pytest_cache",
    }
)

SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        rule_id="PRIVATE_KEY_HEADER",
        description="Private key block header detected",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    SecretRule(
        rule_id="AWS_ACCESS_KEY_ID",
        description="AWS Access Key ID detected",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    SecretRule(
        rule_id="GITHUB_TOKEN",
        description="GitHub personal/OAuth access token detected",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{30,}\b"),
    ),
    SecretRule(
        rule_id="GITHUB_FINE_GRAINED_TOKEN",
        description="GitHub fine-grained personal access token detected",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    ),
    SecretRule(
        rule_id="STRIPE_SECRET_KEY",
        description="Stripe live/restricted secret key detected",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(?:sk_live|rk_live)_[0-9a-zA-Z]{20,}\b"),
    ),
    SecretRule(
        rule_id="SLACK_TOKEN",
        description="Slack API token detected",
        severity=Severity.HIGH,
        pattern=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    ),
    SecretRule(
        rule_id="DB_URI_CREDENTIALS",
        description="Database connection URI with embedded credentials",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/]+:[^@\s]+@[^\s'\"]+"
        ),
    ),
    SecretRule(
        rule_id="JWT_TOKEN",
        description="JSON Web Token (JWT) detected",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
)

_ASSIGNMENT_RE = re.compile(
    r"""(?i)\b([a-z0-9_]*(?:password|passwd|pwd|secret|token|api_?key|access_?key|auth_?key)[a-z0-9_]*)\b\s*[:=]\s*['"]([^\s'"]{12,})['"]"""
)

_PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "example",
    "placeholder",
    "changeme",
    "your_",
    "replace_me",
    "dummy",
    "test_",
    "xxxx",
)


def _shannon_entropy_per_char(value: str) -> float:
    """Return average Shannon entropy per character in bits."""
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _redact_secret(raw: str) -> str:
    """Mask the middle of a secret so logs/reports never expose full credentials."""
    if len(raw) <= 8:
        return "*" * len(raw)
    return f"{raw[:4]}{'*' * min(len(raw) - 8, 12)}{raw[-4:]}"


def _is_binary_file(path: Path) -> bool:
    """Heuristically check if a file is binary by looking for null bytes."""
    try:
        with path.open("rb") as handle:
            chunk = handle.read(4096)
        return b"\x00" in chunk
    except OSError:
        return True


def _is_excluded(path: Path, exclude_patterns: Iterable[str]) -> bool:
    """Return True if any path segment or relative string matches an exclude pattern."""
    path_str = path.as_posix()
    for pattern in exclude_patterns:
        if fnmatch.fnmatch(path.name, pattern) or fnmatch.fnmatch(path_str, pattern):
            return True
    return False


def scan_file(
    file_path: str | Path,
    min_severity: Severity = Severity.LOW,
    entropy_threshold: float = 3.5,
) -> list[SecretFinding]:
    """Scan a single text file for known secret patterns and high-entropy assignments."""
    path = Path(file_path)
    if not path.is_file() or _is_binary_file(path):
        return []

    findings: list[SecretFinding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    for line_num, line in enumerate(text.splitlines(), start=1):
        matched_spans: list[tuple[int, int]] = []

        for rule in SECRET_RULES:
            if rule.severity < min_severity:
                continue
            for match in rule.pattern.finditer(line):
                matched_spans.append(match.span())
                findings.append(
                    SecretFinding(
                        file_path=str(path),
                        line_number=line_num,
                        rule_id=rule.rule_id,
                        description=rule.description,
                        severity=rule.severity.label(),
                        redacted_match=_redact_secret(match.group(0)),
                    )
                )

        if Severity.MEDIUM >= min_severity:
            for match in _ASSIGNMENT_RE.finditer(line):
                val_start, val_end = match.span(2)
                if any(s <= val_start and val_end <= e for s, e in matched_spans):
                    continue
                secret_val = match.group(2)
                lowered = secret_val.lower()
                if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
                    continue
                if _shannon_entropy_per_char(secret_val) >= entropy_threshold:
                    findings.append(
                        SecretFinding(
                            file_path=str(path),
                            line_number=line_num,
                            rule_id="HIGH_ENTROPY_ASSIGNMENT",
                            description=f"High-entropy value assigned to '{match.group(1)}'",
                            severity=Severity.MEDIUM.label(),
                            redacted_match=_redact_secret(secret_val),
                        )
                    )

    return findings


def scan_path(
    target: str | Path,
    min_severity: Severity = Severity.LOW,
    exclude_patterns: Iterable[str] = (),
    entropy_threshold: float = 3.5,
) -> list[SecretFinding]:
    """Recursively scan a file or directory for secrets."""
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target}")

    excludes = tuple(exclude_patterns)
    if root.is_file():
        return scan_file(root, min_severity=min_severity, entropy_threshold=entropy_threshold)

    findings: list[SecretFinding] = []
    for item in sorted(root.rglob("*")):
        if any(part in DEFAULT_IGNORED_DIRS for part in item.parts):
            continue
        if item.is_file() and not _is_excluded(item, excludes):
            findings.extend(
                scan_file(
                    item,
                    min_severity=min_severity,
                    entropy_threshold=entropy_threshold,
                )
            )
    return findings
