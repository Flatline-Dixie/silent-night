"""Secret candidate detection, filtering, classification, and masking."""

from dataclasses import dataclass, field
import re

from .config import DetectionPattern
from .entropy import shannon_entropy


@dataclass(frozen=True)
class Candidate:
    """A detected value and its source location, before report masking."""

    line: int
    secret_type: str
    confidence: float
    value: str = field(repr=False)
    start: int
    end: int


_KEYS = (
    r"username|user|login|password|passwd|pwd|"
    r"api[_-]?key|access[_-]?(?:key|token)|refresh[_-]?token|auth(?:entication)?[_-]?"
    r"(?:token|secret|key)|client[_-]?secret|secret|token|"
    r"private[_-]?key|signing[_-]?key"
)
_BUILTIN_PATTERNS = (
    DetectionPattern(
        "database-connection-string",
        "database connection string",
        re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|"
            r"amqp|mssql)://(?P<secret>[^/\s:@]+:[^/\s@]+)@"
        ),
        0.96,
        "secret",
    ),
    DetectionPattern(
        "private-key-header",
        "private key header",
        re.compile(
            r"(?P<secret>-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----)"
        ),
        1.0,
        "secret",
    ),
    DetectionPattern(
        "credential-assignment",
        "credential",
        re.compile(
            rf"(?i)(?<![A-Za-z0-9])(?P<key>{_KEYS})(?![A-Za-z0-9])\s*(?:=|:|=>)\s*[\"']"
            r"(?P<secret>[^\"'\r\n]{1,512})[\"']"
        ),
        0.88,
        "secret",
    ),
    DetectionPattern(
        "credential-assignment-unquoted",
        "credential",
        re.compile(
            rf"(?i)(?<![A-Za-z0-9])(?P<key>{_KEYS})(?![A-Za-z0-9])\s*(?:=|:|=>)\s*"
            r"(?P<secret>[^\s\"'`#;,}\]]{4,512})"
        ),
        0.84,
        "secret",
    ),
)
_ENTROPY_PATTERN = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9_+/=-]{20,}(?![A-Za-z0-9])")
_PLACEHOLDERS = {
    "123456",
    "abc123",
    "changeme",
    "default",
    "dummy",
    "example",
    "foo",
    "password",
    "placeholder",
    "sample",
    "secret",
    "test",
    "testing",
    "token",
    "your_api_key",
    "your_password",
    "your_secret",
}
_PLACEHOLDER_PREFIXES = ("<", "${", "your_", "replace_", "insert_", "example_", "test_")
_PLACEHOLDER_MARKERS = ("placeholder", "changeme", "notasecret", "redacted", "xxxx")


def is_placeholder(value: str) -> bool:
    """Return whether a candidate looks like an example or conventional dummy."""
    normalized = value.strip().lower()
    compact = re.sub(r"[^a-z0-9]", "", normalized)
    return (
        not normalized
        or normalized in _PLACEHOLDERS
        or normalized.startswith(_PLACEHOLDER_PREFIXES)
        or any(marker in compact for marker in _PLACEHOLDER_MARKERS)
        or (len(set(normalized)) <= 2 and len(normalized) >= 4)
    )


def mask_secret(value: str) -> str:
    """Mask a value so no complete secret is present in a report."""
    if len(value) <= 6:
        return "*" * max(4, len(value))
    return f"{value[:2]}{'*' * min(12, len(value) - 4)}{value[-2:]}"


def _classify_key(key: str) -> str:
    normalized = key.lower().replace("-", "_")
    if normalized in {"username", "user", "login"}:
        return "hardcoded username"
    if normalized in {"password", "passwd", "pwd"}:
        return "hardcoded password"
    if ("api" in normalized or "access" in normalized) and "key" in normalized:
        return "API key"
    if "token" in normalized:
        return "access token"
    if "secret" in normalized:
        return "authentication secret"
    if "private" in normalized or "signing" in normalized:
        return "private key"
    return "credential"


def find_candidates(
    line_text: str,
    line_number: int,
    custom_patterns: list[DetectionPattern] | None = None,
) -> list[Candidate]:
    """Find non-placeholder secret candidates on one source line."""
    candidates: list[Candidate] = []
    occupied: list[tuple[int, int]] = []
    for pattern in (*_BUILTIN_PATTERNS, *(custom_patterns or [])):
        for match in pattern.regex.finditer(line_text):
            value = match.group(pattern.secret_group)
            if not value or is_placeholder(value):
                continue
            start, end = match.span(pattern.secret_group)
            if any(start < right and end > left for left, right in occupied):
                continue
            secret_type = pattern.secret_type
            if pattern.name.startswith("credential-assignment"):
                secret_type = _classify_key(match.group("key"))
            candidates.append(
                Candidate(line_number, secret_type, pattern.confidence, value, start, end)
            )
            occupied.append((start, end))

    for match in _ENTROPY_PATTERN.finditer(line_text):
        value = match.group()
        start, end = match.span()
        if is_placeholder(value) or any(start < right and end > left for left, right in occupied):
            continue
        entropy = shannon_entropy(value)
        if entropy < 4.2:
            continue
        confidence = min(0.95, 0.65 + (entropy - 4.0) * 0.12)
        candidates.append(Candidate(line_number, "high-entropy string", confidence, value, start, end))
        occupied.append((start, end))

    return candidates
