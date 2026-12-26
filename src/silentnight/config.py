"""Loading and validation of user-defined detection patterns."""

from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Pattern


@dataclass(frozen=True)
class DetectionPattern:
    """A regular expression that extracts a value to inspect and mask."""

    name: str
    secret_type: str
    regex: Pattern[str]
    confidence: float
    secret_group: str


def load_custom_patterns(path: Path | None) -> list[DetectionPattern]:
    """Load additional patterns from a JSON config file."""
    if path is None:
        return []

    raw_config = _read_config(path)
    if not isinstance(raw_config, dict) or not isinstance(raw_config.get("patterns", []), list):
        raise ValueError("config must be a JSON object containing a 'patterns' array")

    patterns: list[DetectionPattern] = []
    for index, item in enumerate(raw_config.get("patterns", [])):
        if not isinstance(item, dict):
            raise ValueError(f"pattern {index + 1} must be an object")

        name = item.get("name")
        secret_type = item.get("secret_type")
        expression = item.get("regex")
        confidence = item.get("confidence", 0.8)
        secret_group = item.get("secret_group", "secret")
        if not isinstance(name, str) or not name:
            raise ValueError(f"pattern {index + 1} requires a non-empty name")
        if not isinstance(secret_type, str) or not secret_type:
            raise ValueError(f"pattern {index + 1} requires a non-empty secret_type")
        if not isinstance(expression, str) or not expression:
            raise ValueError(f"pattern {index + 1} requires non-empty name, secret_type, and regex")
        if not isinstance(secret_group, str) or not secret_group:
            raise ValueError(f"pattern {index + 1} secret_group must be a non-empty string")
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= confidence <= 1:
            raise ValueError(f"pattern {index + 1} confidence must be between 0 and 1")

        try:
            compiled = re.compile(expression)
        except re.error as exc:
            raise ValueError(f"pattern {index + 1} has an invalid regex: {exc}") from exc
        if secret_group not in compiled.groupindex:
            raise ValueError(
                f"pattern {index + 1} regex must contain a named '{secret_group}' capture group"
            )

        patterns.append(
            DetectionPattern(name, secret_type, compiled, float(confidence), secret_group)
        )
    return patterns


def load_allowed_hosts(path: Path | None) -> set[str]:
    """Load explicitly authorized additional host names from the scanner config."""
    if path is None:
        return set()
    raw_config = _read_config(path)
    if not isinstance(raw_config, dict):
        raise ValueError("config must be a JSON object")
    hosts = raw_config.get("allowed_hosts", [])
    if not isinstance(hosts, list) or any(not isinstance(host, str) or not host for host in hosts):
        raise ValueError("'allowed_hosts' must be an array of non-empty host names")
    return set(hosts)


def _read_config(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"could not read config file {path}: {exc}") from exc
