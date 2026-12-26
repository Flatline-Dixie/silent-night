"""Read-only recursive traversal and source-file scanning."""

from dataclasses import dataclass, field
import os
import fnmatch
from pathlib import Path

from .config import DetectionPattern
from .detection import find_candidates, mask_secret


SUPPORTED_EXTENSIONS = {
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts",
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hxx", ".java", ".go",
    ".php", ".rb", ".sh", ".bash", ".ps1", ".psm1", ".json", ".yaml",
    ".yml", ".toml", ".xml", ".ini", ".cfg", ".conf",
}
DEFAULT_EXCLUDED_DIRS = {".git", "node_modules", ".venv", "venv", "build"}
MAX_FILE_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class Finding:
    """A report-safe finding; the unmasked value is never stored here."""

    filename: str
    line: int
    secret_type: str
    confidence: float
    masked_value: str


@dataclass
class ScanResult:
    """Findings and safe diagnostics produced by a scan."""

    findings: list[Finding] = field(default_factory=list)
    skipped_files: list[dict[str, str]] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)


def _is_supported(path: Path) -> bool:
    return path.suffix.lower() in SUPPORTED_EXTENSIONS or path.name == ".env" or path.name.startswith(".env.")


def _excluded(relative_path: str, patterns: set[str]) -> bool:
    return any(
        fnmatch.fnmatch(part, pattern) or fnmatch.fnmatch(relative_path, pattern)
        for part in Path(relative_path).parts
        for pattern in patterns
    )


def scan_directory(
    directory: Path,
    *,
    exclusions: set[str] | None = None,
    custom_patterns: list[DetectionPattern] | None = None,
    max_file_bytes: int = MAX_FILE_BYTES,
) -> ScanResult:
    """Scan supported text files under *directory* without executing them."""
    root = directory.expanduser().resolve()
    result = ScanResult()
    excluded_names = DEFAULT_EXCLUDED_DIRS | (exclusions or set())

    if not root.is_dir():
        result.errors.append({"path": str(root), "reason": "not a readable directory"})
        return result

    def on_walk_error(error: OSError) -> None:
        result.errors.append({"path": str(error.filename or root), "reason": error.strerror or "access error"})

    for current, dirs, filenames in os.walk(root, onerror=on_walk_error, followlinks=False):
        current_path = Path(current)
        relative_directory = current_path.relative_to(root).as_posix()
        dirs[:] = sorted(
            name for name in dirs
            if name not in excluded_names
            and not _excluded(
                (Path(relative_directory) / name).as_posix().lstrip("./"),
                excluded_names,
            )
        )
        for filename in sorted(filenames):
            path = current_path / filename
            relative = path.relative_to(root).as_posix()
            if not _is_supported(path) or _excluded(relative, excluded_names):
                continue
            try:
                with path.open("rb") as stream:
                    content_bytes = stream.read(max_file_bytes + 1)
                if len(content_bytes) > max_file_bytes:
                    result.skipped_files.append({"path": relative, "reason": "file exceeds size limit"})
                    continue
                if b"\0" in content_bytes[:8192]:
                    result.skipped_files.append({"path": relative, "reason": "binary file"})
                    continue
                content = content_bytes.decode("utf-8")
            except UnicodeDecodeError:
                result.skipped_files.append({"path": relative, "reason": "not valid UTF-8 text"})
                continue
            except OSError as exc:
                result.errors.append({"path": relative, "reason": exc.strerror or "access error"})
                continue

            for line_number, line_text in enumerate(content.splitlines(), start=1):
                for candidate in find_candidates(line_text, line_number, custom_patterns):
                    result.findings.append(
                        Finding(
                            relative,
                            candidate.line,
                            candidate.secret_type,
                            candidate.confidence,
                            mask_secret(candidate.value),
                        )
                    )
    return result
