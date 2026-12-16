"""Password strength, entropy, and pattern analysis."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import asdict, dataclass

# Small built-in set of frequently breached / weak passwords (lowercase).
COMMON_PASSWORDS: frozenset[str] = frozenset(
    {
        "123456",
        "12345678",
        "123456789",
        "1234567890",
        "password",
        "password1",
        "password123",
        "qwerty",
        "qwerty123",
        "abc123",
        "letmein",
        "admin",
        "admin123",
        "welcome",
        "monkey",
        "dragon",
        "master",
        "iloveyou",
        "trustno1",
        "sunshine",
        "princess",
        "football",
        "baseball",
        "passw0rd",
        "p@ssw0rd",
        "changeme",
        "root",
        "toor",
    }
)

KEYBOARD_WALKS: tuple[str, ...] = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "0987654321",
)


@dataclass(frozen=True)
class PasswordAuditResult:
    """Structured result of a password strength audit."""

    length: int
    pool_size: int
    pool_entropy_bits: float
    shannon_entropy_bits: float
    effective_entropy_bits: float
    strength: str
    score: int
    estimated_crack_time_offline: str
    warnings: list[str]
    recommendations: list[str]

    def to_dict(self) -> dict:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


def shannon_entropy(text: str) -> float:
    """Calculate total Shannon entropy (in bits) across the given string."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy_per_char = -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )
    return round(entropy_per_char * length, 2)


def _character_pool_size(password: str) -> tuple[int, dict[str, bool]]:
    """Determine the character pool size and which character classes are present."""
    classes = {
        "lower": any(c.islower() for c in password),
        "upper": any(c.isupper() for c in password),
        "digits": any(c.isdigit() for c in password),
        "symbols": any(not c.isalnum() for c in password),
    }
    pool = 0
    if classes["lower"]:
        pool += 26
    if classes["upper"]:
        pool += 26
    if classes["digits"]:
        pool += 10
    if classes["symbols"]:
        pool += 33
    return max(pool, 1), classes


def _has_sequential_chars(password: str, min_run: int = 4) -> bool:
    """Detect ascending or descending alphanumeric sequences of length >= min_run."""
    if len(password) < min_run:
        return False
    lowered = password.lower()
    asc_run = 1
    desc_run = 1
    for i in range(1, len(lowered)):
        prev_ord = ord(lowered[i - 1])
        curr_ord = ord(lowered[i])
        if lowered[i].isalnum() and lowered[i - 1].isalnum():
            asc_run = asc_run + 1 if curr_ord == prev_ord + 1 else 1
            desc_run = desc_run + 1 if curr_ord == prev_ord - 1 else 1
            if asc_run >= min_run or desc_run >= min_run:
                return True
        else:
            asc_run = 1
            desc_run = 1
    return False


def _has_keyboard_walk(password: str, min_run: int = 4) -> bool:
    """Detect common keyboard-row walks."""
    lowered = password.lower()
    for row in KEYBOARD_WALKS:
        for i in range(len(row) - min_run + 1):
            chunk = row[i : i + min_run]
            if chunk in lowered or chunk[::-1] in lowered:
                return True
    return False


def _format_crack_time(entropy_bits: float, guesses_per_second: float = 1e10) -> str:
    """Estimate median brute-force crack time at an offline GPU attack rate."""
    if entropy_bits <= 0:
        return "instant"
    # Median guesses = 2^(entropy - 1); cap exponent to avoid OverflowError.
    exponent = min(entropy_bits - 1.0, 200.0)
    seconds = (2.0**exponent) / guesses_per_second
    if seconds < 1:
        return "instant (< 1 second)"
    units = (
        (31_536_000 * 1000, "millennia"),
        (31_536_000, "years"),
        (86_400, "days"),
        (3_600, "hours"),
        (60, "minutes"),
        (1, "seconds"),
    )
    for unit_seconds, label in units:
        if seconds >= unit_seconds:
            value = seconds / unit_seconds
            if value > 1e6:
                return f"> 1 million {label}"
            return f"~{value:.1f} {label}"
    return "instant (< 1 second)"


def _classify_strength(effective_bits: float) -> tuple[str, int]:
    """Map effective entropy bits to a human-readable rating and 0-100 score."""
    score = max(0, min(100, int(round((effective_bits / 85.0) * 100))))
    if effective_bits < 28:
        return "Very Weak", score
    if effective_bits < 40:
        return "Weak", score
    if effective_bits < 60:
        return "Moderate", score
    if effective_bits < 80:
        return "Strong", score
    return "Very Strong", score


def analyze_password(password: str) -> PasswordAuditResult:
    """Audit a password's entropy, weak patterns, and overall strength."""
    if not password:
        return PasswordAuditResult(
            length=0,
            pool_size=0,
            pool_entropy_bits=0.0,
            shannon_entropy_bits=0.0,
            effective_entropy_bits=0.0,
            strength="Very Weak",
            score=0,
            estimated_crack_time_offline="instant",
            warnings=["Password is empty."],
            recommendations=["Provide a non-empty password of at least 12 characters."],
        )

    length = len(password)
    pool_size, classes = _character_pool_size(password)
    pool_entropy = round(length * math.log2(pool_size), 2)
    shannon_bits = shannon_entropy(password)

    # Effective entropy starts conservatively from the smaller of pool/Shannon-adjusted estimates.
    effective = min(pool_entropy, max(shannon_bits * 1.15, 0.0))

    warnings: list[str] = []
    recommendations: list[str] = []

    if password.lower() in COMMON_PASSWORDS:
        warnings.append("Matches a commonly breached password.")
        effective = min(effective, 10.0)

    if length < 12:
        warnings.append(f"Password is short ({length} characters; recommended >= 12).")
        recommendations.append("Increase length to at least 12-16 characters.")

    if re.search(r"(.)\1\1", password):
        warnings.append("Contains 3 or more repeated consecutive characters.")
        effective *= 0.8
        recommendations.append("Avoid repeating the same character consecutively.")

    if _has_sequential_chars(password):
        warnings.append("Contains sequential characters (e.g. 'abcd' or '1234').")
        effective *= 0.8
        recommendations.append("Avoid predictable alphabetical or numeric sequences.")

    if _has_keyboard_walk(password):
        warnings.append("Contains a keyboard-walk pattern (e.g. 'qwerty').")
        effective *= 0.8
        recommendations.append("Avoid keyboard-row patterns.")

    if re.search(r"(19\d\d|20[0-3]\d)", password):
        warnings.append("Contains a year-like 4-digit number.")
        recommendations.append("Avoid using dates or years.")

    missing_classes = [name for name, present in classes.items() if not present]
    if missing_classes:
        recommendations.append(
            f"Consider adding {', '.join(missing_classes)} characters or using a 4+ word passphrase."
        )

    effective = round(max(effective, 0.0), 2)
    strength, score = _classify_strength(effective)

    if not recommendations and strength in {"Very Weak", "Weak"}:
        recommendations.append("Use a longer, randomly generated passphrase or password.")

    return PasswordAuditResult(
        length=length,
        pool_size=pool_size,
        pool_entropy_bits=pool_entropy,
        shannon_entropy_bits=shannon_bits,
        effective_entropy_bits=effective,
        strength=strength,
        score=score,
        estimated_crack_time_offline=_format_crack_time(effective),
        warnings=warnings,
        recommendations=recommendations,
    )
