"""Safe terminal source display, search, formatting, and local saving."""

from dataclasses import dataclass
import hashlib
from pathlib import Path, PurePosixPath
import re
import sys
from urllib.parse import unquote, urlsplit

from .config import DetectionPattern
from .detection import Candidate, find_candidates, mask_secret
from .web_models import SourceResource, WebFinding
from .web_scanner import find_sensitive_comment_candidates


@dataclass(frozen=True)
class DisplayLine:
    """A formatted view line mapped to its original response line."""

    original_line: int
    text: str


_ANSI = {
    "reset": "\033[0m",
    "blue": "\033[34m",
    "cyan": "\033[36m",
    "green": "\033[32m",
    "magenta": "\033[35m",
}
_JS_SYNTAX_PATTERN = re.compile(r"(?P<comment>//.*|/\*.*?\*/)|(?P<string>'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`)|(?P<keyword>\b(?:async|await|const|let|var|function|return|class|new|throw|try|catch|if|else|for|while|import|from|export|default|true|false|null|undefined)\b)")
_HTML_SYNTAX_PATTERN = re.compile(r"(?P<comment><!--.*?-->)|(?P<tag></?[A-Za-z][^>]*>)|(?P<string>\"[^\"]*\"|'[^']*')")
_CSS_SYNTAX_PATTERN = re.compile(r"(?P<comment>/\*.*?\*/)|(?P<string>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')|(?P<at_rule>@[A-Za-z-]+)|(?P<property>[A-Za-z-]+(?=\s*:))")


def _line_candidates(
    line: str,
    line_number: int,
    custom_patterns: list[DetectionPattern] | None,
) -> list[Candidate]:
    return [
        *find_candidates(line, line_number, custom_patterns),
    ]


def mask_source_line(
    line: str,
    line_number: int,
    custom_patterns: list[DetectionPattern] | None = None,
    comment_state: str | None = None,
) -> tuple[str, list[Candidate], str | None]:
    """Return a source line with all detected candidate spans masked."""
    comments, next_comment_state = find_sensitive_comment_candidates(
        line,
        line_number,
        comment_state,
    )
    candidates = sorted(
        [*_line_candidates(line, line_number, custom_patterns), *comments],
        key=lambda item: (item.start, item.end),
    )
    output: list[str] = []
    position = 0
    for candidate in candidates:
        if candidate.start < position:
            continue
        output.extend((line[position:candidate.start], mask_secret(candidate.value)))
        position = candidate.end
    output.append(line[position:])
    return "".join(output), candidates, next_comment_state


def _highlight(line: str, kind: str, enabled: bool) -> str:
    if not enabled:
        return line
    if kind == "html":
        pattern = _HTML_SYNTAX_PATTERN
        colors = {"comment": _ANSI["green"], "tag": _ANSI["cyan"], "string": _ANSI["magenta"]}
    elif kind == "css":
        pattern = _CSS_SYNTAX_PATTERN
        colors = {
            "comment": _ANSI["green"],
            "string": _ANSI["magenta"],
            "at_rule": _ANSI["cyan"],
            "property": _ANSI["blue"],
        }
    else:
        pattern = _JS_SYNTAX_PATTERN
        colors = {
            "comment": _ANSI["green"],
            "string": _ANSI["magenta"],
            "keyword": _ANSI["blue"],
        }
    return pattern.sub(
        lambda match: f"{colors[match.lastgroup or 'keyword']}{match.group()}{_ANSI['reset']}",
        line,
    )


def is_minified(resource: SourceResource) -> bool:
    """Use a conservative line-length heuristic to identify minified assets."""
    if resource.kind not in {"javascript", "css"}:
        return False
    lines = resource.content.splitlines()
    return bool(lines) and len(lines) <= 8 and max(map(len, lines), default=0) > 200


def pretty_format(source: str) -> list[DisplayLine]:
    """Split common JS/CSS block and statement boundaries while preserving source lines."""
    output: list[DisplayLine] = []
    buffer: list[str] = []
    indent = 0
    original_line = 1
    buffer_line = 1
    quote: str | None = None
    escaped = False
    line_comment = False
    block_comment = False
    parentheses = 0

    def flush() -> None:
        nonlocal buffer
        text = "".join(buffer).strip()
        if text:
            output.append(DisplayLine(buffer_line, "    " * max(0, indent) + text))
        buffer = []

    index = 0
    while index < len(source):
        character = source[index]
        following = source[index + 1] if index + 1 < len(source) else ""
        if character == "\n":
            flush()
            original_line += 1
            buffer_line = original_line
            line_comment = False
            index += 1
            continue

        if line_comment:
            buffer.append(character)
        elif block_comment:
            buffer.append(character)
            if character == "*" and following == "/":
                buffer.append(following)
                block_comment = False
                index += 1
        elif quote:
            buffer.append(character)
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = None
        elif character in {"'", '"', "`"}:
            quote = character
            buffer.append(character)
        elif character == "/" and following == "/":
            line_comment = True
            buffer.extend((character, following))
            index += 1
        elif character == "/" and following == "*":
            block_comment = True
            buffer.extend((character, following))
            index += 1
        elif character == "(":
            parentheses += 1
            buffer.append(character)
        elif character == ")":
            parentheses = max(0, parentheses - 1)
            buffer.append(character)
        elif character == "{":
            buffer.append(character)
            flush()
            indent += 1
            buffer_line = original_line
        elif character == "}":
            flush()
            indent = max(0, indent - 1)
            buffer_line = original_line
            buffer.append("}")
            flush()
            buffer_line = original_line
        elif character == ";" and parentheses == 0:
            buffer.append(character)
            flush()
            buffer_line = original_line
        else:
            buffer.append(character)
        index += 1
    flush()
    return output


def _visible_lines(
    resource: SourceResource,
    *,
    search: str | None,
    pretty: bool,
    custom_patterns: list[DetectionPattern] | None,
) -> tuple[list[DisplayLine], bool]:
    raw_lines = resource.content.splitlines()
    should_pretty = pretty and is_minified(resource)
    if should_pretty:
        display_lines = pretty_format(resource.content)
    else:
        display_lines = [
            DisplayLine(index, text)
            for index, text in enumerate(raw_lines, start=1)
        ]

    visible: list[DisplayLine] = []
    comment_state: str | None = None
    for item in display_lines:
        safe_text, _, comment_state = mask_source_line(
            item.text,
            item.original_line,
            custom_patterns,
            comment_state,
        )
        if not search or search.casefold() in item.text.casefold():
            visible.append(DisplayLine(item.original_line, safe_text))
    return visible, should_pretty


def render_sources(
    resources: list[SourceResource],
    *,
    search: str | None = None,
    pretty: bool = True,
    custom_patterns: list[DetectionPattern] | None = None,
    stream=None,
) -> None:
    """Display masked source lines, optionally filtered by a literal keyword."""
    if stream is None:
        stream = sys.stdout
    use_color = bool(getattr(stream, "isatty", lambda: False)())
    any_matches = False
    for resource in resources:
        lines, formatted = _visible_lines(
            resource,
            search=search,
            pretty=pretty,
            custom_patterns=custom_patterns,
        )
        if search and not lines:
            continue
        any_matches = True
        label = (
            "formatted view; numbers refer to original response lines; detected values masked"
            if formatted
            else "raw response view; detected values masked"
        )
        print(f"\n{resource.url} [{resource.kind}; {label}]", file=stream)
        for item in lines:
            safe_terminal_text = re.sub(
                r"[\x00-\x08\x0b-\x1f\x7f]",
                lambda match: f"\\x{ord(match.group()):02x}",
                item.text,
            )
            highlighted = _highlight(safe_terminal_text, resource.kind, use_color)
            print(f"{item.original_line:5d} | {highlighted}", file=stream)
    if not any_matches:
        print("No source lines matched." if search else "No source resources were retrieved.", file=stream)


def render_findings(findings: list[WebFinding], stream=None) -> None:
    """Display findings with source coordinates and masked line context."""
    if stream is None:
        stream = sys.stdout
    if not findings:
        print("No findings detected.", file=stream)
        return
    for item in findings:
        print(
            f"{item.resource_url}#L{item.line}: {item.finding_type} "
            f"(confidence {item.confidence:.2f}) {item.masked_evidence}\n"
            f"  Remediation: {item.remediation}",
            file=stream,
        )


def save_public_sources(resources: list[SourceResource], destination: Path) -> list[Path]:
    """Save fetched public resources unchanged under a traversal-safe directory."""
    root = destination.expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    used: set[Path] = set()
    for resource in resources:
        if not resource.saveable:
            continue
        parts = urlsplit(resource.fetch_url)
        hostname = parts.hostname or "resource"
        folder = re.sub(r"[^A-Za-z0-9._-]", "_", hostname)
        raw_segments = [
            segment for segment in PurePosixPath(unquote(parts.path)).parts
            if segment not in {"", "/", ".", ".."}
        ]
        safe_segments = [
            re.sub(r"[^A-Za-z0-9._-]", "_", segment).strip(".") or "resource"
            for segment in raw_segments
        ]
        if not safe_segments or parts.path.endswith("/"):
            safe_segments.append("index.html")
        target = root / folder / Path(*safe_segments)
        if parts.query:
            digest = hashlib.sha256(parts.query.encode("utf-8")).hexdigest()[:8]
            target = target.with_name(f"{target.stem}-{digest}{target.suffix}")
        counter = 1
        base_target = target
        while target in used or target.exists():
            target = base_target.with_name(f"{base_target.stem}-{counter}{base_target.suffix}")
            counter += 1
        if not target.resolve().is_relative_to(root):
            raise OSError(f"refusing to save a source file outside {root}")
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as output:
            output.write(
                resource.raw_bytes
                if resource.raw_bytes is not None
                else resource.content.encode("utf-8")
            )
        used.add(target)
        written.append(target)
    return written

