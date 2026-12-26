"""Secret and sensitive-comment detection for retrieved website sources."""

import hashlib
import re

from .config import DetectionPattern
from .detection import Candidate, find_candidates, mask_secret
from .web_models import SourceResource, WebFinding


_SENSITIVE_COMMENT = re.compile(
    r"\b(?:password|passwd|credential|api[\s_-]*key|access[\s_-]*token|"
    r"auth(?:entication)?[\s_-]*(?:secret|token|key)|secret|token|private[\s_-]*key|"
    r"sensitive|confidential)\b",
    re.IGNORECASE,
)


def _comment_segments(
    line: str,
    comment_state: str | None = None,
) -> tuple[list[tuple[str, int, int]], str | None]:
    comments: list[tuple[str, int, int]] = []
    index = 0
    quote: str | None = None
    escaped = False
    while index < len(line):
        if comment_state:
            comment_kind = comment_state.removeprefix("sensitive_")
            terminator = "-->" if comment_kind == "html" else "*/"
            end = line.find(terminator, index)
            if end < 0:
                comments.append((line[index:], index, len(line)))
                return comments, comment_state
            finish = end + len(terminator)
            comments.append((line[index:finish], index, finish))
            comment_state = None
            index = finish
            continue

        character = line[index]
        if quote:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = None
            index += 1
            continue
        if character in {"'", '"', "`"}:
            quote = character
            index += 1
            continue

        if line.startswith("<!--", index):
            comment_state = "html"
            index += 4
        elif line.startswith("/*", index):
            comment_state = "block"
            index += 2
        elif line.startswith("//", index):
            comments.append((line[index:], index, len(line)))
            break
        elif character == "#" and not line[:index].strip():
            comments.append((line[index:], index, len(line)))
            break
        else:
            index += 1
    return comments, comment_state


def find_sensitive_comment_candidates(
    line: str,
    line_number: int,
    comment_state: str | None = None,
) -> tuple[list[Candidate], str | None]:
    """Find potentially sensitive comment text on one source line."""
    comments, next_state = _comment_segments(line, comment_state)
    already_sensitive = bool(comment_state and comment_state.startswith("sensitive_"))
    contains_sensitive_marker = any(_SENSITIVE_COMMENT.search(text) for text, _, _ in comments)
    candidates = _comment_candidates_from_segments(
        [
            item for item in comments
            if _comment_payload(item[0])
            and (already_sensitive or _SENSITIVE_COMMENT.search(item[0]))
        ],
        line_number,
    )
    if next_state and (already_sensitive or contains_sensitive_marker):
        if not next_state.startswith("sensitive_"):
            next_state = f"sensitive_{next_state}"
    return candidates, next_state


def scan_resources(
    resources: list[SourceResource],
    *,
    custom_patterns: list[DetectionPattern] | None = None,
    min_confidence: float = 0.0,
) -> list[WebFinding]:
    """Scan source resources, deduplicating findings and masking all evidence."""
    findings: list[WebFinding] = []
    seen: set[tuple[str, int, str, bytes]] = set()
    for resource in resources:
        comment_state: str | None = None
        for line_number, line in enumerate(resource.content.splitlines(), start=1):
            comment_candidates, comment_state = find_sensitive_comment_candidates(
                line,
                line_number,
                comment_state,
            )
            candidates = [
                *find_candidates(line, line_number, custom_patterns),
                *comment_candidates,
            ]
            for candidate in candidates:
                if candidate.confidence < min_confidence:
                    continue
                masked = mask_secret(candidate.value)
                evidence_digest = hashlib.sha256(candidate.value.encode("utf-8")).digest()
                key = (resource.url, line_number, candidate.secret_type, evidence_digest)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    WebFinding(
                        resource.url,
                        line_number,
                        candidate.secret_type,
                        candidate.confidence,
                        masked,
                        _remediation(candidate.secret_type),
                    )
                )
    return findings


def _comment_candidates_from_segments(
    comments: list[tuple[str, int, int]],
    line_number: int,
) -> list[Candidate]:
    return [
        Candidate(
            line_number,
            "potentially sensitive comment",
            0.72,
            text,
            start,
            end,
        )
        for text, start, end in comments
    ]


def _comment_payload(text: str) -> str:
    return (
        text.replace("<!--", "")
        .replace("-->", "")
        .replace("/*", "")
        .replace("*/", "")
        .removeprefix("//")
        .removeprefix("#")
        .strip()
    )


def _remediation(finding_type: str) -> str:
    if finding_type in {"hardcoded password", "hardcoded username"}:
        return "Remove the hardcoded credential; rotate it and load it from a secret manager."
    if finding_type == "database connection string":
        return "Rotate the database credential and inject the connection string securely at runtime."
    if finding_type == "private key header":
        return "Remove the private key, revoke or rotate it, and store key material outside public assets."
    if finding_type == "potentially sensitive comment":
        return "Review and remove sensitive details from the public comment."
    if finding_type == "high-entropy string":
        return "Verify whether this value is a secret; if so, rotate it and move it to a secret manager."
    return "Revoke or rotate the exposed value and load it from a secret manager."
